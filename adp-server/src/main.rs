use adp_server::announcement::build_server_announcement_event;
use adp_server::config::Config;
use adp_server::integrity::spawn_file_hash_reverification;
use adp_server::keystore::KeyStore;
use adp_server::relay::{Relay, RelayClient};
use adp_server::routes;
use adp_server::state::AppState;
use adp_server::storage::Storage;
use nostr_sdk::Keys;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env();
    let min_replica_operators = adp_server::config::parse_min_replica_operators(
        std::env::var("ADP_FRESHNESS_MIN_REPLICA_OPERATORS")
            .ok()
            .as_deref(),
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    tokio::fs::create_dir_all(&config.files_dir).await?;
    if let Some(parent) = std::path::Path::new(&config.db_path).parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let operator_keys = Keys::parse(&config.operator_nsec)
        .map_err(|e| anyhow::anyhow!("failed to parse ADP_OPERATOR_NSEC: {e}"))?;
    tracing::info!(
        pubkey = %operator_keys.public_key().to_hex(),
        "loaded operator identity key for announcements and provisioning attestations"
    );

    let storage = Storage::connect(&config.db_path).await?;
    let keystore = KeyStore::new(storage.pool(), config.master_key);
    let relay = RelayClient::connect(
        operator_keys.clone(),
        &config.relays,
        config.server_url.clone(),
    )
    .await?
    .with_min_replica_operators(min_replica_operators);
    // Freshness needs replicas from independent operators; URLs of one
    // operator (same host, address or domain) count once.
    let operators = relay.configured_operator_count();
    if operators < min_replica_operators {
        anyhow::bail!(
            "ADP_RELAYS has {operators} independent relay operator(s); listing freshness needs at least {min_replica_operators}. Add relays run by different operators."
        );
    }
    // ADP-01 §Relay selection (gap S8). Off by default: only operator-approved
    // relays are used. See docs/outbound-relay-policy.md before enabling.
    let relay = match std::env::var("ADP_PUBLISHER_RELAYS").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("disabled") => relay,
        Ok("enabled") => {
            tracing::info!("publisher-preferred relays enabled under the outbound relay policy");
            relay.with_publisher_relays(adp_server::publisher_relays::PublisherRelays::new())
        }
        _ => anyhow::bail!("ADP_PUBLISHER_RELAYS must be enabled or disabled"),
    };

    tracing::info!(relays = ?config.relays, "connected to relays");

    let announcement = build_server_announcement_event(
        &operator_keys,
        "adp-reference-server",
        "ADP Reference Server",
        &config.server_url,
        "",
    )
    .map_err(|e| anyhow::anyhow!("failed to build server announcement: {e}"))?;
    relay
        .publish(&announcement)
        .await
        .map_err(|e| anyhow::anyhow!("failed to publish server announcement: {e}"))?;
    tracing::info!(event_id = %announcement.id.to_hex(), "published server announcement");

    let bind_addr = config.bind_addr.clone();
    let reverify_interval = std::time::Duration::from_secs(config.file_reverify_interval_secs);

    let state = AppState {
        config: std::sync::Arc::new(config),
        storage,
        relay: std::sync::Arc::new(relay),
        keystore: std::sync::Arc::new(keystore),
        operator_keys,
    };

    spawn_file_hash_reverification(state.storage.clone(), reverify_interval);
    spawn_settlement_deadline_worker(state.storage.clone(), std::time::Duration::from_secs(30));

    let app = routes::router(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(addr = %bind_addr, "ADP server listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

fn spawn_settlement_deadline_worker(storage: Storage, interval: std::time::Duration) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                Ok(duration) => duration.as_secs(),
                Err(error) => {
                    tracing::error!(%error, "settlement deadline worker clock error");
                    continue;
                }
            };
            match storage.process_all_settlement_deadlines(now).await {
                Ok(processed) if processed > 0 => {
                    tracing::info!(processed, "processed settlement deadlines");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::error!(%error, "settlement deadline worker failed");
                }
            }
        }
    });
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
