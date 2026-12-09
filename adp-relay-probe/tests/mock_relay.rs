//! Runs the probe against local mock relays (127.0.0.1 only, no network).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use adp_relay_probe::classify::{Capability, ReadbackState};
use adp_relay_probe::nip11::Nip11Status;
use adp_relay_probe::probe::{probe_all, Coordinate, ProbeConfig};
use adp_relay_probe::report::{render_markdown, ProbeReport, RelayReport, ReplacementState};
use futures_util::{SinkExt, StreamExt};
use nostr_sdk::{EventBuilder, Keys, Kind, Tag, ToBech32};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::{accept_async, tungstenite::Message};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behavior {
    /// Stores and serves events; addressable events are replaced.
    StoreAndServe,
    /// EOSE for every REQ; never answers EVENT.
    EmptyEose,
    /// AUTH challenge on connect; CLOSED/OK `auth-required:`.
    AuthRequired,
    /// `OK true` but nothing is stored.
    ShadowReject,
    /// `OK false "blocked: kind not allowed"`.
    Blocked,
}

type Store = Arc<Mutex<Vec<Value>>>;

fn tag_value<'a>(event: &'a Value, name: &str) -> Option<&'a str> {
    event["tags"].as_array()?.iter().find_map(|tag| {
        let tag = tag.as_array()?;
        if tag.first()?.as_str()? == name {
            tag.get(1)?.as_str()
        } else {
            None
        }
    })
}

fn contains(list: &Value, value: &Value) -> bool {
    list.as_array().is_some_and(|items| items.contains(value))
}

fn matches(filter: &Value, event: &Value) -> bool {
    if filter.get("ids").is_some() && !contains(&filter["ids"], &event["id"]) {
        return false;
    }
    if filter.get("kinds").is_some() && !contains(&filter["kinds"], &event["kind"]) {
        return false;
    }
    if filter.get("authors").is_some() && !contains(&filter["authors"], &event["pubkey"]) {
        return false;
    }
    if filter.get("#d").is_some() {
        let d = json!(tag_value(event, "d").unwrap_or_default());
        if !contains(&filter["#d"], &d) {
            return false;
        }
    }
    true
}

fn is_addressable(event: &Value) -> bool {
    event["kind"]
        .as_u64()
        .is_some_and(|kind| (30_000..40_000).contains(&kind))
}

fn same_address(a: &Value, b: &Value) -> bool {
    a["kind"] == b["kind"] && a["pubkey"] == b["pubkey"] && tag_value(a, "d") == tag_value(b, "d")
}

/// Stores `event`, applying NIP-01 addressable replacement.
fn store_event(store: &Store, event: Value) {
    let mut events = store.lock().expect("store lock");
    if events.iter().any(|e| e["id"] == event["id"]) {
        return;
    }
    if is_addressable(&event) {
        let created_at = event["created_at"].as_u64();
        let newer_exists = events
            .iter()
            .any(|e| same_address(e, &event) && e["created_at"].as_u64() >= created_at);
        if newer_exists {
            return;
        }
        events.retain(|e| !same_address(e, &event));
    }
    events.push(event);
}

fn query(store: &Store, filters: &[Value]) -> Vec<Value> {
    let events = store.lock().expect("store lock");
    events
        .iter()
        .filter(|event| filters.iter().any(|filter| matches(filter, event)))
        .cloned()
        .collect()
}

/// Relay responses to one client message.
fn respond(behavior: Behavior, store: &Store, message: &[Value]) -> Vec<Value> {
    match message.first().and_then(Value::as_str) {
        Some("REQ") => {
            let sub = message.get(1).cloned().unwrap_or(Value::Null);
            match behavior {
                Behavior::AuthRequired => {
                    vec![json!(["CLOSED", sub, "auth-required: members only"])]
                }
                Behavior::StoreAndServe => {
                    let mut out: Vec<Value> = query(store, &message[2..])
                        .into_iter()
                        .map(|event| json!(["EVENT", sub, event]))
                        .collect();
                    out.push(json!(["EOSE", sub]));
                    out
                }
                _ => vec![json!(["EOSE", sub])],
            }
        }
        Some("EVENT") => {
            let event = message.get(1).cloned().unwrap_or(Value::Null);
            let id = event["id"].clone();
            match behavior {
                Behavior::StoreAndServe => {
                    store_event(store, event);
                    vec![json!(["OK", id, true, ""])]
                }
                Behavior::EmptyEose => Vec::new(),
                Behavior::AuthRequired => {
                    vec![json!([
                        "OK",
                        id,
                        false,
                        "auth-required: please authenticate"
                    ])]
                }
                Behavior::ShadowReject => vec![json!(["OK", id, true, ""])],
                Behavior::Blocked => vec![json!(["OK", id, false, "blocked: kind not allowed"])],
            }
        }
        _ => Vec::new(),
    }
}

async fn serve_connection(stream: tokio::net::TcpStream, behavior: Behavior, store: Store) {
    // NIP-11 HTTP requests fail the WebSocket handshake; that is expected.
    let Ok(mut socket) = accept_async(stream).await else {
        return;
    };
    if behavior == Behavior::AuthRequired {
        let challenge = json!(["AUTH", "challenge-123"]).to_string();
        if socket.send(Message::Text(challenge.into())).await.is_err() {
            return;
        }
    }
    while let Some(Ok(frame)) = socket.next().await {
        let Message::Text(text) = frame else {
            continue;
        };
        let Ok(Value::Array(message)) = serde_json::from_str::<Value>(text.as_str()) else {
            continue;
        };
        // The store lock is released inside `respond`, before any await.
        for reply in respond(behavior, &store, &message) {
            if socket
                .send(Message::Text(reply.to_string().into()))
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

async fn spawn_relay(behavior: Behavior, seed: Vec<Value>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local addr");
    let store: Store = Arc::new(Mutex::new(seed));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_connection(stream, behavior, store.clone()));
        }
    });
    format!("ws://127.0.0.1:{}", address.port())
}

fn relay<'a>(report: &'a ProbeReport, url: &str) -> &'a RelayReport {
    report
        .relays
        .iter()
        .find(|r| r.url == url)
        .expect("relay in report")
}

fn capability(report: &ProbeReport, url: &str, kind: u16) -> Capability {
    relay(report, url)
        .capabilities
        .get(&kind)
        .cloned()
        .expect("capability present")
}

#[tokio::test]
async fn probe_derives_capabilities_from_mock_relays() {
    // A pre-existing listing on the normal relay, for coordinate comparison.
    let developer = Keys::generate();
    let seed = EventBuilder::new(Kind::from(30402), "seed listing")
        .tags([Tag::parse(["d", "seed-game"]).expect("tag")])
        .sign_with_keys(&developer)
        .expect("sign seed");
    let seed_json = serde_json::to_value(&seed).expect("seed json");

    let normal = spawn_relay(Behavior::StoreAndServe, vec![seed_json]).await;
    let empty = spawn_relay(Behavior::EmptyEose, Vec::new()).await;
    let auth = spawn_relay(Behavior::AuthRequired, Vec::new()).await;
    let shadow = spawn_relay(Behavior::ShadowReject, Vec::new()).await;
    let blocked = spawn_relay(Behavior::Blocked, Vec::new()).await;
    let urls = vec![
        normal.clone(),
        empty.clone(),
        auth.clone(),
        shadow.clone(),
        blocked.clone(),
    ];

    let test_keys = Keys::generate();
    let secret_hex = test_keys.secret_key().to_secret_hex();
    let nsec = test_keys.secret_key().to_bech32().expect("nsec");
    let address = format!("30402:{}:seed-game", developer.public_key().to_hex());
    let coordinate = Coordinate::parse(&address).expect("coordinate");

    let mut config = ProbeConfig::new(Duration::from_millis(400));
    config.kinds = vec![30402, 1035, 1020];
    config.coordinates = vec![coordinate];
    config.publish = Some(test_keys);
    config.readback_delay = Duration::from_millis(50);

    let report = probe_all(&urls, &config).await.expect("probe report");

    // Normal relay: stored and served, addressable replacement verified.
    assert_eq!(
        capability(&report, &normal, 30402),
        Capability::StoredAndServed
    );
    assert_eq!(
        capability(&report, &normal, 1035),
        Capability::StoredAndServed
    );
    assert_eq!(capability(&report, &normal, 1020), Capability::Queryable);
    let publication = relay(&report, &normal)
        .publication
        .as_ref()
        .expect("publication ran");
    assert_eq!(
        publication.replacement.state,
        ReplacementState::ReplacementVerified,
        "{:?}",
        publication.replacement
    );
    assert_eq!(
        publication.addressable.as_ref().map(|t| t.readback.state),
        Some(ReadbackState::RetrievableAfterPublication)
    );
    assert!(publication.deletion.is_some());

    // EOSE-only relay with no OK: inconclusive publication, queryable only.
    for kind in [30402, 1035, 1020] {
        assert_eq!(capability(&report, &empty, kind), Capability::Queryable);
    }
    let empty_publication = relay(&report, &empty)
        .publication
        .as_ref()
        .expect("publication ran");
    assert_eq!(
        empty_publication
            .addressable
            .as_ref()
            .map(|t| t.readback.state),
        Some(ReadbackState::Unconfirmed)
    );

    // Auth-required relay.
    for kind in [30402, 1035, 1020] {
        assert_eq!(capability(&report, &auth, kind), Capability::AuthRequired);
    }
    assert!(relay(&report, &auth).auth_challenge);

    // Shadow reject: OK true but never stored.
    assert_eq!(
        capability(&report, &shadow, 30402),
        Capability::AcceptedNotServed
    );
    assert_eq!(
        capability(&report, &shadow, 1035),
        Capability::AcceptedNotServed
    );
    assert_eq!(capability(&report, &shadow, 1020), Capability::Queryable);

    // Blocked kinds.
    let blocked_reason = Capability::Rejected("blocked: kind not allowed".into());
    assert_eq!(capability(&report, &blocked, 30402), blocked_reason);
    assert_eq!(capability(&report, &blocked, 1035), blocked_reason);
    assert_eq!(capability(&report, &blocked, 1020), Capability::Queryable);

    // NIP-11 cannot be served by the mock: recorded as unknown, no crash.
    for relay in &report.relays {
        assert_eq!(relay.nip11.status, Nip11Status::Unknown, "{}", relay.url);
        assert!(relay.nip11.error.is_some());
        assert_eq!(relay.nip66_source, "none");
    }

    // Coordinate comparison: only the normal relay holds the seed listing.
    let comparison = report
        .coordinate_comparison
        .first()
        .expect("coordinate comparison");
    assert!(comparison.divergent);
    assert!(!comparison.conflict);
    let state = |url: &str| {
        comparison
            .relays
            .iter()
            .find(|r| r.url == url)
            .map(|r| r.state.clone())
            .unwrap_or_default()
    };
    assert_eq!(state(&normal), "current");
    assert_eq!(state(&shadow), "missing");
    assert!(state(&auth).starts_with("query_failed"));

    // The secret test key never appears in the outputs.
    let json = report.to_json().expect("json");
    let markdown = render_markdown(&report);
    for output in [&json, &markdown] {
        assert!(!output.contains(&secret_hex));
        assert!(!output.contains(&nsec));
    }
    let normal_row = format!("| {normal} | stored_and_served | stored_and_served | queryable |");
    assert!(markdown.contains(&normal_row));
    let rejected = "rejected(blocked: kind not allowed)";
    let blocked_row = format!("| {blocked} | {rejected} | {rejected} | queryable |");
    assert!(markdown.contains(&blocked_row));
}
