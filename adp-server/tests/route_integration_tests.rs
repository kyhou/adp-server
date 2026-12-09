use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use adp_server::config::Config;
use adp_server::keystore::KeyStore;
use adp_server::relay::{Relay, RelayLookup, RelayResult, MIN_SUCCESSFUL_RELAYS};
use adp_server::routes;
use adp_server::state::AppState;
use adp_server::storage::Storage;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use http_body_util::BodyExt;
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use nostr_sdk::{Event, EventBuilder, Keys, Kind, PublicKey, Tag, Timestamp};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

#[derive(Clone)]
struct MockRelay {
    server_url: String,
    listings: Arc<Mutex<HashMap<(PublicKey, String), Event>>>,
    published: Arc<Mutex<Vec<Event>>>,
    fail_publish: Arc<std::sync::atomic::AtomicBool>,
    stale_current_listing: Arc<std::sync::atomic::AtomicBool>,
    listing_lookup: Arc<Mutex<Option<RelayLookup<Event>>>>,
    receipts_lookup: Arc<Mutex<Option<RelayLookup<Vec<Event>>>>>,
    authorizations: Arc<Mutex<Vec<Event>>>,
}

impl MockRelay {
    fn new(server_url: &str) -> Self {
        Self {
            server_url: server_url.to_string(),
            listings: Arc::new(Mutex::new(HashMap::new())),
            published: Arc::new(Mutex::new(Vec::new())),
            fail_publish: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stale_current_listing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            listing_lookup: Arc::new(Mutex::new(None)),
            receipts_lookup: Arc::new(Mutex::new(None)),
            authorizations: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn add_listing(&self, event: Event, d_tag: &str) {
        self.listings
            .lock()
            .expect("lock listings")
            .insert((event.pubkey, d_tag.to_string()), event);
    }

    fn add_authorization(&self, event: Event) {
        self.authorizations
            .lock()
            .expect("lock authorizations")
            .push(event);
    }
}

#[async_trait]
impl Relay for MockRelay {
    fn server_url(&self) -> &str {
        &self.server_url
    }

    async fn publish(&self, event: &Event) -> RelayResult<()> {
        if self.fail_publish.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("simulated relay outage".into());
        }
        self.published
            .lock()
            .expect("lock published")
            .push(event.clone());
        Ok(())
    }

    async fn fetch_listing(
        &self,
        developer_pubkey: PublicKey,
        d_tag: &str,
    ) -> RelayResult<Option<Event>> {
        Ok(self
            .listings
            .lock()
            .expect("lock listings")
            .get(&(developer_pubkey, d_tag.to_string()))
            .cloned())
    }

    async fn fetch_receipts(
        &self,
        _buyer_pubkey: PublicKey,
        _game_coordinate: &str,
    ) -> RelayResult<Vec<Event>> {
        Ok(Vec::new())
    }

    async fn lookup_current_listing(
        &self,
        developer_pubkey: PublicKey,
        d_tag: &str,
    ) -> RelayLookup<Event> {
        if self
            .stale_current_listing
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return RelayLookup::Unavailable {
                successful_relays: 1,
                failed_relays: 1,
            };
        }
        self.lookup_listing(developer_pubkey, d_tag).await
    }

    async fn lookup_listing(&self, developer_pubkey: PublicKey, d_tag: &str) -> RelayLookup<Event> {
        if let Some(outcome) = self
            .listing_lookup
            .lock()
            .expect("lock listing lookup")
            .clone()
        {
            return outcome;
        }
        self.listings
            .lock()
            .expect("lock listings")
            .get(&(developer_pubkey, d_tag.to_string()))
            .cloned()
            .map(RelayLookup::Found)
            .unwrap_or(RelayLookup::ConfirmedAbsent {
                successful_relays: MIN_SUCCESSFUL_RELAYS,
            })
    }

    async fn lookup_receipts(
        &self,
        buyer_pubkey: PublicKey,
        game_coordinate: &str,
    ) -> RelayLookup<Vec<Event>> {
        if let Some(outcome) = self
            .receipts_lookup
            .lock()
            .expect("lock receipts lookup")
            .clone()
        {
            return outcome;
        }
        // Like the relay client: return the published receipts naming this
        // buyer and coordinate, merged by event ID.
        let tagged = |event: &Event, name: &str, value: &str| {
            event.tags.iter().any(|tag| {
                let values = tag.as_slice();
                values.first().map(String::as_str) == Some(name)
                    && values.get(1).map(String::as_str) == Some(value)
            })
        };
        let events = self
            .published
            .lock()
            .expect("lock published")
            .iter()
            .filter(|event| {
                event.kind == Kind::Custom(1020)
                    && tagged(event, "p", &buyer_pubkey.to_hex())
                    && tagged(event, "a", game_coordinate)
            })
            .map(|event| (event.id, event.clone()))
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_values()
            .collect::<Vec<_>>();
        if events.is_empty() {
            RelayLookup::ConfirmedAbsent {
                successful_relays: MIN_SUCCESSFUL_RELAYS,
            }
        } else {
            RelayLookup::Found(events)
        }
    }

    async fn lookup_event(&self, event_id: nostr_sdk::EventId) -> RelayLookup<Event> {
        self.authorizations
            .lock()
            .expect("lock authorizations")
            .iter()
            .find(|event| event.id == event_id)
            .cloned()
            .map(RelayLookup::Found)
            .unwrap_or(RelayLookup::ConfirmedAbsent {
                successful_relays: MIN_SUCCESSFUL_RELAYS,
            })
    }

    async fn lookup_authorizations(
        &self,
        developer: PublicKey,
        coordinate: &str,
    ) -> RelayLookup<Vec<Event>> {
        let events = self
            .authorizations
            .lock()
            .expect("lock authorizations")
            .iter()
            .filter(|event| {
                event.pubkey == developer
                    && event.tags.iter().any(|tag| {
                        let values = tag.clone().to_vec();
                        values.first().map(String::as_str) == Some("a")
                            && values.get(1).map(String::as_str) == Some(coordinate)
                    })
            })
            .cloned()
            .collect::<Vec<_>>();
        if events.is_empty() {
            RelayLookup::ConfirmedAbsent {
                successful_relays: MIN_SUCCESSFUL_RELAYS,
            }
        } else {
            RelayLookup::Found(events)
        }
    }

    async fn lookup_authorization_successors(
        &self,
        _developer: PublicKey,
        _event_id: nostr_sdk::EventId,
    ) -> RelayLookup<Vec<Event>> {
        RelayLookup::ConfirmedAbsent {
            successful_relays: MIN_SUCCESSFUL_RELAYS,
        }
    }
}

fn tag(values: Vec<&str>) -> Tag {
    Tag::parse(values).expect("valid tag")
}

fn auth_header(keys: &Keys, method: &str, url: &str) -> String {
    let event = EventBuilder::new(Kind::Custom(27235), "")
        .tags(vec![tag(vec!["u", url]), tag(vec!["method", method])])
        .custom_created_at(Timestamp::now())
        .sign_with_keys(keys)
        .expect("sign nip98");
    let json = serde_json::to_vec(&event).expect("serialize nip98");
    format!(
        "Nostr {}",
        base64::engine::general_purpose::STANDARD.encode(json)
    )
}

fn listing_event(
    developer: &Keys,
    server_url: &str,
    fulfillment_pubkey: &str,
    authorization_root: nostr_sdk::EventId,
    file_hash: &str,
) -> Event {
    EventBuilder::new(Kind::Custom(30402), "")
        .tags(vec![
            tag(vec!["d", "game-1"]),
            tag(vec!["server", server_url]),
            tag(vec!["platform", "linux-x86_64"]),
            tag(vec!["artifact", "linux", file_hash, "zip", "linux-x86_64"]),
            tag(vec!["price", "1", "SATS"]),
            tag(vec![
                "fulfillment_authorization",
                &authorization_root.to_hex(),
                fulfillment_pubkey,
            ]),
            tag(vec!["fulfillment_authorization", "malformed", "entry"]),
        ])
        .custom_created_at(Timestamp::from(1_700_000_000))
        .sign_with_keys(developer)
        .expect("sign listing")
}

fn bolt11_for_preimage(preimage: &[u8; 32]) -> String {
    let payment_hash = sha256::Hash::hash(preimage);
    let private_key = SecretKey::from_slice(&[1u8; 32]).expect("secret key");
    let secp = Secp256k1::new();
    InvoiceBuilder::new(Currency::Bitcoin)
        .amount_milli_satoshis(1_000)
        .description("ADP test".to_string())
        .payment_hash(payment_hash)
        .payment_secret(PaymentSecret([2u8; 32]))
        .duration_since_epoch(std::time::Duration::from_secs(1_700_000_000))
        .min_final_cltv_expiry_delta(144)
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &private_key))
        .expect("build invoice")
        .to_string()
}

async fn response_json(response: axum::response::Response) -> Value {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

/// Generated chunks exercise the real router without allocating an archive-sized buffer.
async fn upload_route_case(bytes: usize, limit: u64, corrupt: bool) {
    use axum::body::Bytes;
    use futures_util::{stream, StreamExt};
    let dir = tempfile::tempdir().expect("tempdir");
    let files_dir = dir.path().join("files");
    let server_url = "http://localhost:8080";
    let developer = Keys::generate();
    let relay = MockRelay::new(server_url);
    let storage = Storage::connect(dir.path().join("adp.db").to_str().expect("path"))
        .await
        .expect("storage");
    let config = Config {
        server_url: server_url.into(),
        bind_addr: "127.0.0.1:0".into(),
        db_path: String::new(),
        files_dir: files_dir.to_string_lossy().into(),
        max_upload_bytes: limit,
        relays: vec![],
        operator_nsec: developer.secret_key().to_secret_hex(),
        master_key: [9; 32],
        allow_insecure_lnurl: false,
        download_token_ttl_secs: 900,
        quote_deadlines: Default::default(),
        file_reverify_interval_secs: 3600,
    };
    let app = routes::router(AppState {
        config: Arc::new(config),
        storage: storage.clone(),
        relay: Arc::new(relay.clone()),
        keystore: Arc::new(KeyStore::new(storage.pool(), [9; 32])),
        operator_keys: developer.clone(),
    });
    let chunk = Bytes::from(vec![42; 64 * 1024]);
    let mut hash = Sha256::new();
    for offset in (0..bytes).step_by(chunk.len()) {
        hash.update(&chunk[..(bytes - offset).min(chunk.len())]);
    }
    let expected_hash = hex::encode(hash.finalize());
    let declared_hash = if corrupt {
        "00".repeat(32)
    } else {
        expected_hash.clone()
    };
    let listing = listing_event(
        &developer,
        server_url,
        &developer.public_key().to_hex(),
        nostr_sdk::EventId::all_zeros(),
        &declared_hash,
    );
    relay.add_listing(listing.clone(), "game-1");
    let prefix = Bytes::from(format!("--test\r\nContent-Disposition: form-data; name=\"listing_event\"\r\n\r\n{}\r\n--test\r\nContent-Disposition: form-data; name=\"file\"; filename=\"game.zip\"\r\n\r\n", serde_json::to_string(&listing).expect("json")));
    let chunks = stream::iter((0..bytes).step_by(chunk.len()).map(move |offset| {
        Ok::<_, std::io::Error>(chunk.slice(..(bytes - offset).min(chunk.len())))
    }));
    let body = stream::once(async { Ok::<_, std::io::Error>(prefix) })
        .chain(chunks)
        .chain(stream::once(async {
            Ok::<_, std::io::Error>(Bytes::from_static(b"\r\n--test--\r\n"))
        }));
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header("content-type", "multipart/form-data; boundary=test")
                .header(
                    "authorization",
                    auth_header(&developer, "POST", &format!("{server_url}/upload")),
                )
                .body(Body::from_stream(body))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let json = response_json(response).await;
    let expected_status = if bytes as u64 > limit {
        StatusCode::PAYLOAD_TOO_LARGE
    } else if corrupt {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    assert_eq!(status, expected_status, "{json}");
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files")
        .fetch_one(&storage.pool())
        .await
        .expect("count");
    let success = expected_status == StatusCode::OK;
    assert_eq!(stored, i64::from(success));
    assert_eq!(
        std::fs::read_dir(&files_dir).expect("directory").count(),
        usize::from(success)
    );
    if success {
        assert_eq!(
            std::fs::metadata(files_dir.join(expected_hash))
                .expect("file")
                .len(),
            bytes as u64
        );
    }
    let metadata = response_json(
        app.oneshot(
            Request::builder()
                .uri("/.well-known/adp")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("metadata"),
    )
    .await;
    assert_eq!(metadata["max_upload_bytes"], limit);
}

#[tokio::test]
async fn upload_router_streams_and_persists_exact_limit() {
    upload_route_case(3 * 1024 * 1024, 3 * 1024 * 1024, false).await;
}

#[tokio::test]
async fn upload_router_rejects_oversized_without_persistence() {
    upload_route_case(1025, 1024, false).await;
}

#[tokio::test]
async fn upload_router_hash_mismatch_cleans_staging() {
    upload_route_case(1024, 1024, true).await;
}

#[tokio::test]
#[ignore = "writes and hashes over 1 GiB; run explicitly for the historical upload regression"]
async fn upload_router_above_historical_one_gib_limit() {
    upload_route_case(1024 * 1024 * 1024 + 1, 1024 * 1024 * 1024 + 1, false).await;
}

#[tokio::test]
async fn provision_confirm_download_revoke_confirm_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("adp.db");
    let files_dir = dir.path().join("files");
    tokio::fs::create_dir_all(&files_dir)
        .await
        .expect("files dir");
    let server_url = "http://localhost:8080";
    let operator = Keys::generate();
    let developer = Keys::generate();
    let buyer = Keys::generate();
    let relay = MockRelay::new(server_url);
    let storage = Storage::connect(db_path.to_str().expect("utf8 db path"))
        .await
        .expect("connect storage");
    let keystore = KeyStore::new(storage.pool(), [9u8; 32]);
    let config = Config {
        server_url: server_url.to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        db_path: db_path.to_string_lossy().to_string(),
        files_dir: files_dir.to_string_lossy().to_string(),
        max_upload_bytes: 8 * 1024 * 1024 * 1024,
        relays: vec!["ws://relay-a".to_string(), "ws://relay-b".to_string()],
        operator_nsec: operator.secret_key().to_secret_hex(),
        master_key: [9u8; 32],
        allow_insecure_lnurl: false,
        download_token_ttl_secs: 900,
        quote_deadlines: Default::default(),
        file_reverify_interval_secs: 3600,
    };
    let state = AppState {
        config: Arc::new(config),
        storage: storage.clone(),
        relay: Arc::new(relay.clone()),
        keystore: Arc::new(keystore),
        operator_keys: operator.clone(),
    };
    let app = routes::router(state);

    let provision_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/provision")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(&developer, "POST", &format!("{server_url}/provision")),
                )
                .body(Body::from(r#"{"scope":"game-1"}"#))
                .expect("request"),
        )
        .await
        .expect("provision response");
    assert_eq!(provision_response.status(), StatusCode::OK);
    let provision_json = response_json(provision_response).await;
    let fulfillment_pubkey = provision_json["fulfillment_pubkey"]
        .as_str()
        .expect("fulfillment pubkey")
        .to_string();
    let attestation: Event = serde_json::from_value(provision_json["attestation"].clone())
        .expect("signed attestation evidence");
    attestation.verify().expect("attestation signature");
    assert_eq!(attestation.pubkey, operator.public_key());
    assert_eq!(
        provision_json["attestation_event_id"]
            .as_str()
            .expect("attestation event ID"),
        attestation.id.to_hex()
    );
    let repeated_provision = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/provision")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(&developer, "POST", &format!("{server_url}/provision")),
                )
                .body(Body::from(r#"{"scope":"game-1"}"#))
                .expect("request"),
        )
        .await
        .expect("repeated provision response");
    assert_eq!(repeated_provision.status(), StatusCode::OK);
    let repeated_json = response_json(repeated_provision).await;
    let repeated_attestation: Event = serde_json::from_value(repeated_json["attestation"].clone())
        .expect("reconstructed signed attestation evidence");
    repeated_attestation
        .verify()
        .expect("reconstructed attestation signature");
    assert_eq!(repeated_attestation.id, attestation.id);

    let file_bytes = b"game archive bytes";
    let file_hash = hex::encode(Sha256::digest(file_bytes));
    let file_path = files_dir.join(&file_hash);
    tokio::fs::write(&file_path, file_bytes)
        .await
        .expect("write file");
    storage
        .record_file(
            &file_hash,
            "30402:placeholder:game-1",
            file_path.to_str().expect("utf8 path"),
        )
        .await
        .expect("record file");

    let coordinate = format!("30402:{}:game-1", developer.public_key().to_hex());
    storage
        .record_file(
            &file_hash,
            &coordinate,
            file_path.to_str().expect("utf8 path"),
        )
        .await
        .expect("record coordinate file");
    let authorization_time = Timestamp::now().as_secs();
    let authorization = build_authorization_root_event_builder(&AuthorizationTerms {
        authorization_id: "game-1-authorization".into(),
        coordinate: coordinate.clone(),
        operator_pubkey: operator.public_key(),
        fulfillment_pubkey: PublicKey::from_hex(&fulfillment_pubkey).expect("fulfillment pubkey"),
        capabilities: BTreeSet::from([adp_core::CAPABILITY_ISSUE_RECEIPT.into()]),
        valid_from: authorization_time,
    })
    .expect("authorization builder")
    .custom_created_at(Timestamp::from_secs(authorization_time))
    .sign_with_keys(&developer)
    .expect("authorization signature");
    let listing = listing_event(
        &developer,
        server_url,
        &fulfillment_pubkey,
        authorization.id,
        &file_hash,
    );
    relay.add_listing(listing.clone(), "game-1");
    relay.add_authorization(authorization);

    let preimage = [42u8; 32];
    let bolt11 = bolt11_for_preimage(&preimage);
    let incomplete_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/purchase/confirm")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(&buyer, "POST", &format!("{server_url}/purchase/confirm")),
                )
                .body(Body::from(
                    serde_json::json!({
                        "game_coordinate": coordinate.clone(),
                        "listing_event": listing.clone(),
                        "bolt11": bolt11.clone(),
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("incomplete proof response");
    assert_eq!(incomplete_response.status(), StatusCode::BAD_REQUEST);

    let confirm_body = serde_json::json!({
        "game_coordinate": coordinate,
        "listing_event": listing,
        "bolt11": bolt11,
        "preimage": hex::encode(preimage),
    });
    let confirm_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/purchase/confirm")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(&buyer, "POST", &format!("{server_url}/purchase/confirm")),
                )
                .body(Body::from(confirm_body.to_string()))
                .expect("request"),
        )
        .await
        .expect("confirm response");
    assert_eq!(confirm_response.status(), StatusCode::OK);
    let confirm_json = response_json(confirm_response).await;
    assert_eq!(
        confirm_json["receipt"]["pubkey"].as_str(),
        Some(fulfillment_pubkey.as_str())
    );
    let token = confirm_json["download_token"]
        .as_str()
        .expect("download token");
    let stored_proofs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_proofs")
        .fetch_one(&storage.pool())
        .await
        .expect("payment proof count");
    assert_eq!(stored_proofs, 1);
    let stored_key: String = sqlx::query_scalar("SELECT proof_key FROM payment_proofs")
        .fetch_one(&storage.pool())
        .await
        .expect("stored payment proof");
    // ADP-01 §Replay protection: the key is the canonical payment hash,
    // never the raw preimage.
    assert_eq!(stored_key, hex::encode(Sha256::digest(preimage)));
    let stored_order: String = sqlx::query_scalar("SELECT order_id FROM purchases")
        .fetch_one(&storage.pool())
        .await
        .expect("stored order");
    assert!(
        sqlx::query("INSERT INTO payment_proofs (proof_key, order_id) VALUES (?, ?)")
            .bind(&stored_key)
            .bind(&stored_order)
            .execute(&storage.pool())
            .await
            .is_err()
    );

    let game_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/game/{coordinate}/{file_hash}?token={token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("game response");
    let game_status = game_response.status();
    let game_body = game_response
        .into_body()
        .collect()
        .await
        .expect("collect game body")
        .to_bytes();
    assert_eq!(
        game_status,
        StatusCode::OK,
        "game response body: {}",
        String::from_utf8_lossy(&game_body)
    );
    assert_eq!(game_body.as_ref(), file_bytes);

    let revoke_body = serde_json::json!({ "fulfillment_pubkey": fulfillment_pubkey });
    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/provision/revoke")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(
                        &developer,
                        "POST",
                        &format!("{server_url}/provision/revoke"),
                    ),
                )
                .body(Body::from(revoke_body.to_string()))
                .expect("request"),
        )
        .await
        .expect("revoke response");
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let historical_token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/game/{coordinate}/{file_hash}?token={token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("historical token response");
    assert_eq!(historical_token_response.status(), StatusCode::OK);

    let second_confirm_body = serde_json::json!({
        "game_coordinate": coordinate,
        "listing_event": listing,
        "bolt11": bolt11_for_preimage(&[43u8; 32]),
        "preimage": hex::encode([43u8; 32]),
    });
    let second_confirm_response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/purchase/confirm")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(&buyer, "POST", &format!("{server_url}/purchase/confirm")),
                )
                .body(Body::from(second_confirm_body.to_string()))
                .expect("request"),
        )
        .await
        .expect("second confirm response");
    assert_eq!(
        second_confirm_response.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[tokio::test]
async fn mock_relay_supports_configurable_unavailable_lookups() {
    let relay = MockRelay::new("http://localhost:8080");
    let listing_unavailable = RelayLookup::Unavailable {
        successful_relays: 1,
        failed_relays: 1,
    };
    let receipts_unavailable = RelayLookup::Unavailable {
        successful_relays: 1,
        failed_relays: 1,
    };
    *relay.listing_lookup.lock().expect("lock listing lookup") = Some(listing_unavailable.clone());
    *relay.receipts_lookup.lock().expect("lock receipts lookup") =
        Some(receipts_unavailable.clone());
    let key = Keys::generate().public_key();

    assert_eq!(relay.lookup_listing(key, "game").await, listing_unavailable);
    assert_eq!(
        relay.lookup_receipts(key, "coordinate").await,
        receipts_unavailable
    );
}
use adp_core::{build_authorization_root_event_builder, AuthorizationTerms};

// --- ADP-01 §Replay protection (gap S3) -------------------------------------

struct PurchaseFixture {
    app: axum::Router,
    relay: MockRelay,
    storage: Storage,
    server_url: String,
    coordinate: String,
    listing: Event,
    developer: Keys,
    _dir: tempfile::TempDir,
}

/// A server whose operator key is also the developer key, so receipts are
/// signed directly without provisioning or a kind:30406 authorization.
async fn purchase_fixture() -> PurchaseFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("adp.db");
    let files_dir = dir.path().join("files");
    tokio::fs::create_dir_all(&files_dir)
        .await
        .expect("files dir");
    let server_url = "http://localhost:8080".to_string();
    let developer = Keys::generate();
    let relay = MockRelay::new(&server_url);
    let storage = Storage::connect(db_path.to_str().expect("utf8 db path"))
        .await
        .expect("connect storage");
    let file_bytes = b"replay fixture archive";
    let file_hash = hex::encode(Sha256::digest(file_bytes));
    let file_path = files_dir.join(&file_hash);
    tokio::fs::write(&file_path, file_bytes)
        .await
        .expect("write file");
    let coordinate = format!("30402:{}:game-1", developer.public_key().to_hex());
    storage
        .record_file(
            &file_hash,
            &coordinate,
            file_path.to_str().expect("utf8 path"),
        )
        .await
        .expect("record file");
    let listing = EventBuilder::new(Kind::Custom(30402), "")
        .tags(vec![
            tag(vec!["d", "game-1"]),
            tag(vec!["server", &server_url]),
            tag(vec!["platform", "linux-x86_64"]),
            tag(vec!["artifact", "linux", &file_hash, "zip", "linux-x86_64"]),
            tag(vec!["price", "1", "SATS"]),
        ])
        .custom_created_at(Timestamp::from(1_700_000_000))
        .sign_with_keys(&developer)
        .expect("sign listing");
    relay.add_listing(listing.clone(), "game-1");
    let config = Config {
        server_url: server_url.clone(),
        bind_addr: "127.0.0.1:0".to_string(),
        db_path: db_path.to_string_lossy().to_string(),
        files_dir: files_dir.to_string_lossy().to_string(),
        max_upload_bytes: 1024 * 1024,
        relays: vec!["ws://relay-a".to_string(), "ws://relay-b".to_string()],
        operator_nsec: developer.secret_key().to_secret_hex(),
        master_key: [9u8; 32],
        allow_insecure_lnurl: false,
        download_token_ttl_secs: 900,
        quote_deadlines: Default::default(),
        file_reverify_interval_secs: 3600,
    };
    let state = AppState {
        config: Arc::new(config),
        storage: storage.clone(),
        relay: Arc::new(relay.clone()),
        keystore: Arc::new(KeyStore::new(storage.pool(), [9u8; 32])),
        operator_keys: developer.clone(),
    };
    PurchaseFixture {
        app: routes::router(state),
        relay,
        storage,
        server_url,
        coordinate,
        listing,
        developer,
        _dir: dir,
    }
}

impl PurchaseFixture {
    async fn confirm(&self, buyer: &Keys, preimage: &[u8; 32]) -> StatusCode {
        let body = serde_json::json!({
            "game_coordinate": self.coordinate,
            "listing_event": self.listing,
            "bolt11": bolt11_for_preimage(preimage),
            "preimage": hex::encode(preimage),
        });
        self.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/purchase/confirm")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        auth_header(
                            buyer,
                            "POST",
                            &format!("{}/purchase/confirm", self.server_url),
                        ),
                    )
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("confirm response")
            .status()
    }

    async fn confirm_json(&self, buyer: &Keys, preimage: &[u8; 32]) -> (StatusCode, Value) {
        let body = serde_json::json!({
            "game_coordinate": self.coordinate,
            "listing_event": self.listing,
            "bolt11": bolt11_for_preimage(preimage),
            "preimage": hex::encode(preimage),
        });
        self.confirm_body(buyer, body).await
    }

    async fn confirm_body(&self, buyer: &Keys, body: Value) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/purchase/confirm")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        auth_header(
                            buyer,
                            "POST",
                            &format!("{}/purchase/confirm", self.server_url),
                        ),
                    )
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("confirm response");
        let status = response.status();
        (status, response_json(response).await)
    }

    fn published_receipt_ids(&self) -> Vec<String> {
        let mut ids = self
            .relay
            .published
            .lock()
            .expect("lock published")
            .iter()
            .filter(|event| event.kind == Kind::Custom(1020))
            .map(|event| event.id.to_hex())
            .collect::<Vec<_>>();
        ids.dedup();
        ids
    }

    fn published_receipts(&self) -> usize {
        self.relay
            .published
            .lock()
            .expect("lock published")
            .iter()
            .filter(|event| event.kind == Kind::Custom(1020))
            .count()
    }

    async fn stored_replay_keys(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT proof_key FROM payment_proofs ORDER BY proof_key")
            .fetch_all(&self.storage.pool())
            .await
            .expect("replay keys")
    }
}

#[tokio::test]
async fn purchase_replay_is_keyed_by_payment_hash_across_buyers() {
    let fixture = purchase_fixture().await;
    let preimage = [7u8; 32];
    assert_eq!(
        fixture.confirm(&Keys::generate(), &preimage).await,
        StatusCode::OK
    );
    assert_eq!(
        fixture.stored_replay_keys().await,
        vec![hex::encode(Sha256::digest(preimage))],
        "the replay key must be the canonical payment hash, not the preimage"
    );
    // The same payment from a different buyer is a replay.
    assert_eq!(
        fixture.confirm(&Keys::generate(), &preimage).await,
        StatusCode::CONFLICT
    );
    assert_eq!(fixture.published_receipts(), 1);
}

#[tokio::test]
async fn concurrent_submissions_of_one_payment_publish_one_receipt() {
    let fixture = purchase_fixture().await;
    let preimage = [8u8; 32];
    let (first_buyer, second_buyer) = (Keys::generate(), Keys::generate());
    let (first, second) = tokio::join!(
        fixture.confirm(&first_buyer, &preimage),
        fixture.confirm(&second_buyer, &preimage)
    );
    let mut statuses = [first, second];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(
        fixture.published_receipts(),
        1,
        "the losing submission must not publish a receipt"
    );
    assert_eq!(fixture.stored_replay_keys().await.len(), 1);
}

#[tokio::test]
async fn a_retry_after_failed_publication_republishes_the_same_receipt() {
    let fixture = purchase_fixture().await;
    let preimage = [9u8; 32];
    let buyer = Keys::generate();
    fixture
        .relay
        .fail_publish
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        fixture.confirm(&buyer, &preimage).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // The signed receipt stays reserved; it is not released or re-signed.
    let reserved: String = sqlx::query_scalar("SELECT receipt_event_id FROM purchases")
        .fetch_one(&fixture.storage.pool())
        .await
        .expect("reserved receipt");

    fixture
        .relay
        .fail_publish
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = fixture.confirm_json(&buyer, &preimage).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["receipt"]["id"].as_str(), Some(reserved.as_str()));
    assert!(body["download_token"].as_str().is_some());
    assert_eq!(fixture.published_receipt_ids(), vec![reserved.clone()]);

    // A different buyer presenting the same payment is still a replay.
    assert_eq!(
        fixture.confirm(&Keys::generate(), &preimage).await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn a_retry_after_a_lost_response_returns_the_same_receipt() {
    let fixture = purchase_fixture().await;
    let preimage = [10u8; 32];
    let buyer = Keys::generate();
    let (first_status, first) = fixture.confirm_json(&buyer, &preimage).await;
    assert_eq!(first_status, StatusCode::OK);
    // The client never saw the first response and retries.
    let (second_status, second) = fixture.confirm_json(&buyer, &preimage).await;
    assert_eq!(second_status, StatusCode::OK);
    assert_eq!(first["receipt"]["id"], second["receipt"]["id"]);
    assert_ne!(first["download_token"], second["download_token"]);
    // Re-publication of one event ID; relays deduplicate it.
    let ids = fixture.published_receipt_ids();
    assert!(ids
        .iter()
        .all(|id| Some(id.as_str()) == first["receipt"]["id"].as_str()));
    let purchases: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM purchases")
        .fetch_one(&fixture.storage.pool())
        .await
        .expect("purchase count");
    assert_eq!(purchases, 1);
}

#[tokio::test]
async fn concurrent_retries_by_one_buyer_yield_one_receipt() {
    let fixture = purchase_fixture().await;
    let preimage = [11u8; 32];
    let buyer = Keys::generate();
    let ((first_status, first), (second_status, second)) = tokio::join!(
        fixture.confirm_json(&buyer, &preimage),
        fixture.confirm_json(&buyer, &preimage)
    );
    assert_eq!(
        (first_status, second_status),
        (StatusCode::OK, StatusCode::OK)
    );
    assert_eq!(first["receipt"]["id"], second["receipt"]["id"]);
    let purchases: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM purchases")
        .fetch_one(&fixture.storage.pool())
        .await
        .expect("purchase count");
    assert_eq!(purchases, 1, "one payment yields exactly one receipt");
}

#[tokio::test]
async fn a_reservation_left_by_an_interrupted_request_is_recoverable() {
    // Simulates a crash after the reservation committed but before publication:
    // the reservation exists and nothing was published.
    let fixture = purchase_fixture().await;
    let preimage = [12u8; 32];
    let buyer = Keys::generate();
    fixture
        .relay
        .fail_publish
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        fixture.confirm(&buyer, &preimage).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(fixture.published_receipt_ids().is_empty());
    fixture
        .relay
        .fail_publish
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(fixture.confirm(&buyer, &preimage).await, StatusCode::OK);
    assert_eq!(fixture.published_receipt_ids().len(), 1);
}

// --- ADP-01 §HTTP errors (gaps S6, S7) -------------------------------------

#[tokio::test]
async fn failed_attestation_publication_returns_503() {
    let fixture = purchase_fixture().await;
    fixture
        .relay
        .fail_publish
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let developer = Keys::generate();
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/provision")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(
                        &developer,
                        "POST",
                        &format!("{}/provision", fixture.server_url),
                    ),
                )
                .body(Body::from(r#"{"scope":"game-1"}"#))
                .expect("request"),
        )
        .await
        .expect("provision response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn an_uploader_without_upload_authority_gets_403() {
    let dir = tempfile::tempdir().expect("tempdir");
    let files_dir = dir.path().join("files");
    std::fs::create_dir_all(&files_dir).expect("files dir");
    let server_url = "http://localhost:8080";
    let developer = Keys::generate();
    let stranger = Keys::generate();
    let relay = MockRelay::new(server_url);
    let storage = Storage::connect(dir.path().join("adp.db").to_str().expect("path"))
        .await
        .expect("storage");
    let config = Config {
        server_url: server_url.into(),
        bind_addr: "127.0.0.1:0".into(),
        db_path: String::new(),
        files_dir: files_dir.to_string_lossy().into(),
        max_upload_bytes: 1024,
        relays: vec![],
        operator_nsec: developer.secret_key().to_secret_hex(),
        master_key: [9; 32],
        allow_insecure_lnurl: false,
        download_token_ttl_secs: 900,
        quote_deadlines: Default::default(),
        file_reverify_interval_secs: 3600,
    };
    let app = routes::router(AppState {
        config: Arc::new(config),
        storage: storage.clone(),
        relay: Arc::new(relay.clone()),
        keystore: Arc::new(KeyStore::new(storage.pool(), [9; 32])),
        operator_keys: developer.clone(),
    });
    let bytes = b"archive";
    let listing = listing_event(
        &developer,
        server_url,
        &developer.public_key().to_hex(),
        nostr_sdk::EventId::all_zeros(),
        &hex::encode(Sha256::digest(bytes)),
    );
    relay.add_listing(listing.clone(), "game-1");
    let body = format!(
        "--test\r\nContent-Disposition: form-data; name=\"listing_event\"\r\n\r\n{}\r\n--test\r\nContent-Disposition: form-data; name=\"file\"; filename=\"game.zip\"\r\n\r\n{}\r\n--test--\r\n",
        serde_json::to_string(&listing).expect("json"),
        String::from_utf8_lossy(bytes)
    );
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header("content-type", "multipart/form-data; boundary=test")
                .header(
                    "authorization",
                    auth_header(&stranger, "POST", &format!("{server_url}/upload")),
                )
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files")
        .fetch_one(&storage.pool())
        .await
        .expect("count");
    assert_eq!(stored, 0, "an unauthorized upload must not be stored");
}

// --- ADP-01 §Canonical Hex Encoding (gap S10) ---------------------------------

#[tokio::test]
async fn revoke_rejects_an_uppercase_fulfillment_pubkey() {
    let fixture = purchase_fixture().await;
    let developer = Keys::generate();
    let body = serde_json::json!({
        "fulfillment_pubkey": Keys::generate().public_key().to_hex().to_uppercase()
    });
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/provision/revoke")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    auth_header(
                        &developer,
                        "POST",
                        &format!("{}/provision/revoke", fixture.server_url),
                    ),
                )
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("revoke response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_rejects_a_listing_with_an_uppercase_artifact_digest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let files_dir = dir.path().join("files");
    std::fs::create_dir_all(&files_dir).expect("files dir");
    let server_url = "http://localhost:8080";
    let developer = Keys::generate();
    let relay = MockRelay::new(server_url);
    let storage = Storage::connect(dir.path().join("adp.db").to_str().expect("path"))
        .await
        .expect("storage");
    let config = Config {
        server_url: server_url.into(),
        bind_addr: "127.0.0.1:0".into(),
        db_path: String::new(),
        files_dir: files_dir.to_string_lossy().into(),
        max_upload_bytes: 1024,
        relays: vec![],
        operator_nsec: developer.secret_key().to_secret_hex(),
        master_key: [9; 32],
        allow_insecure_lnurl: false,
        download_token_ttl_secs: 900,
        quote_deadlines: Default::default(),
        file_reverify_interval_secs: 3600,
    };
    let app = routes::router(AppState {
        config: Arc::new(config),
        storage: storage.clone(),
        relay: Arc::new(relay.clone()),
        keystore: Arc::new(KeyStore::new(storage.pool(), [9; 32])),
        operator_keys: developer.clone(),
    });
    let bytes = b"archive";
    // The uppercase spelling of the correct digest: same bytes, wrong encoding.
    let listing = listing_event(
        &developer,
        server_url,
        &developer.public_key().to_hex(),
        nostr_sdk::EventId::all_zeros(),
        &hex::encode(Sha256::digest(bytes)).to_uppercase(),
    );
    relay.add_listing(listing.clone(), "game-1");
    let body = format!(
        "--test\r\nContent-Disposition: form-data; name=\"listing_event\"\r\n\r\n{}\r\n--test\r\nContent-Disposition: form-data; name=\"file\"; filename=\"game.zip\"\r\n\r\n{}\r\n--test--\r\n",
        serde_json::to_string(&listing).expect("json"),
        String::from_utf8_lossy(bytes)
    );
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header("content-type", "multipart/form-data; boundary=test")
                .header(
                    "authorization",
                    auth_header(&developer, "POST", &format!("{server_url}/upload")),
                )
                .body(Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let json = response_json(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    // The uppercase artifact is individually invalid, so the listing declares
    // no artifact at all; the digest is never normalized to lowercase.
    assert!(json.to_string().contains("no valid artifact"), "{json}");
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files")
        .fetch_one(&storage.pool())
        .await
        .expect("count");
    assert_eq!(stored, 0);
}

// --- ADP-01 §Freshness-sensitive operations (gap S9) --------------------------

#[tokio::test]
async fn freshness_sensitive_routes_return_503_without_current_listing_evidence() {
    let fixture = purchase_fixture().await;
    fixture
        .relay
        .stale_current_listing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    // Purchase: receipt issuance.
    assert_eq!(
        fixture.confirm(&Keys::generate(), &[13u8; 32]).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(fixture.published_receipts(), 0);
    // Download: distribution authorization.
    let buyer = Keys::generate();
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/game/{}/{}", fixture.coordinate, "ab".repeat(32)))
                .header(
                    "authorization",
                    auth_header(
                        &buyer,
                        "GET",
                        &format!(
                            "{}/game/{}/{}",
                            fixture.server_url,
                            fixture.coordinate,
                            "ab".repeat(32)
                        ),
                    ),
                )
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("download response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

// ADP-01 §Replay protection (Retry), gaps S12 and S13. A retry of an accepted
// purchase returns the original signed receipt regardless of the current
// listing, price, settlement policy, or relay evidence. A fresh token is added
// only when current distribution authorization and entitlement are both
// established; failing either withholds the token, never the receipt.

impl PurchaseFixture {
    /// Replaces the current listing with a newer revision carrying `tags`.
    fn republish_listing(&self, tags: Vec<Tag>) -> Event {
        let listing = EventBuilder::new(Kind::Custom(30402), "")
            .tags(tags)
            .custom_created_at(Timestamp::from(1_700_000_100))
            .sign_with_keys(&self.developer)
            .expect("sign revised listing");
        self.relay.add_listing(listing.clone(), "game-1");
        listing
    }

    fn listing_tags_except(&self, dropped: &str) -> Vec<Tag> {
        self.listing
            .tags
            .iter()
            .filter(|tag| tag.as_slice().first().map(String::as_str) != Some(dropped))
            .cloned()
            .collect()
    }

    async fn download_token_count(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM download_tokens")
            .fetch_one(&self.storage.pool())
            .await
            .expect("token count")
    }

    async fn purchase_count(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM purchases")
            .fetch_one(&self.storage.pool())
            .await
            .expect("purchase count")
    }
}

/// Buys once and returns the accepted response.
async fn accepted(fixture: &PurchaseFixture, buyer: &Keys, preimage: &[u8; 32]) -> Value {
    let (status, body) = fixture.confirm_json(buyer, preimage).await;
    assert_eq!(status, StatusCode::OK, "original purchase: {body}");
    assert!(body["download_token"].as_str().is_some());
    body
}

/// Asserts a retry returned exactly the original receipt and no new purchase.
async fn assert_original_receipt(fixture: &PurchaseFixture, original: &Value, retry: &Value) {
    assert_eq!(
        retry["receipt"], original["receipt"],
        "exact original receipt"
    );
    assert_eq!(fixture.purchase_count().await, 1, "no second purchase");
    assert_eq!(
        fixture.published_receipt_ids(),
        vec![original["receipt"]["id"].as_str().expect("id").to_string()],
        "only the original receipt is ever published"
    );
}

/// Buys, applies `change`, retries, and asserts the original receipt is
/// recovered without a token or any new token row.
async fn assert_recovered_without_token(
    preimage: [u8; 32],
    change: impl FnOnce(&PurchaseFixture),
) -> PurchaseFixture {
    let fixture = purchase_fixture().await;
    let buyer = Keys::generate();
    let original = accepted(&fixture, &buyer, &preimage).await;
    let tokens = fixture.download_token_count().await;
    change(&fixture);
    let (status, retry) = fixture.confirm_json(&buyer, &preimage).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "receipt recovery must succeed: {retry}"
    );
    assert_original_receipt(&fixture, &original, &retry).await;
    assert!(
        retry.get("download_token").is_none(),
        "token withheld: {retry}"
    );
    assert!(retry.get("token_expires_at").is_none());
    assert_eq!(
        fixture.download_token_count().await,
        tokens,
        "no token issued"
    );
    fixture
}

/// Buys, applies `change`, retries, and asserts the original receipt comes
/// back with a fresh token because entitlement and distribution still hold.
async fn assert_recovered_with_token(
    preimage: [u8; 32],
    change: impl FnOnce(&PurchaseFixture),
) -> PurchaseFixture {
    let fixture = purchase_fixture().await;
    let buyer = Keys::generate();
    let original = accepted(&fixture, &buyer, &preimage).await;
    change(&fixture);
    let (status, retry) = fixture.confirm_json(&buyer, &preimage).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "receipt recovery must succeed: {retry}"
    );
    assert_original_receipt(&fixture, &original, &retry).await;
    let token = retry["download_token"].as_str().expect("fresh token");
    assert_ne!(Some(token), original["download_token"].as_str());
    assert!(retry["token_expires_at"].as_i64().is_some());
    fixture
}

#[tokio::test]
async fn a_retry_after_listing_removal_returns_the_receipt_without_a_token() {
    assert_recovered_without_token([40u8; 32], |fixture| {
        *fixture.relay.listing_lookup.lock().expect("lock") = Some(RelayLookup::ConfirmedAbsent {
            successful_relays: MIN_SUCCESSFUL_RELAYS,
        });
    })
    .await;
}

#[tokio::test]
async fn a_retry_after_distribution_removal_returns_the_receipt_without_a_token() {
    let fixture = assert_recovered_without_token([41u8; 32], |fixture| {
        let mut tags = fixture.listing_tags_except("server");
        tags.push(tag(vec!["server", "https://other.example"]));
        fixture.republish_listing(tags);
    })
    .await;
    // A new purchase is still refused by distribution authorization.
    assert_eq!(
        fixture.confirm(&Keys::generate(), &[42u8; 32]).await,
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
}

#[tokio::test]
async fn a_retry_after_a_price_increase_returns_the_receipt_with_a_token() {
    let fixture = assert_recovered_with_token([43u8; 32], |fixture| {
        let mut tags = fixture.listing_tags_except("price");
        tags.push(tag(vec!["price", "1000", "SATS"]));
        fixture.republish_listing(tags);
    })
    .await;
    // A new purchase still has to pay the current price.
    assert_eq!(
        fixture.confirm(&Keys::generate(), &[44u8; 32]).await,
        StatusCode::PAYMENT_REQUIRED
    );
}

#[tokio::test]
async fn a_retry_after_a_settlement_policy_change_returns_the_receipt_with_a_token() {
    let fixture = assert_recovered_with_token([45u8; 32], |fixture| {
        let mut tags = fixture.listing_tags_except("adp_terms");
        tags.push(tag(vec![
            "adp_terms",
            &Keys::generate().public_key().to_hex(),
            &"ab".repeat(32),
        ]));
        fixture.republish_listing(tags);
    })
    .await;
    // A new legacy purchase is refused under the new settlement policy.
    assert_eq!(
        fixture.confirm(&Keys::generate(), &[46u8; 32]).await,
        StatusCode::PAYMENT_REQUIRED
    );
}

#[tokio::test]
async fn a_retry_after_a_refund_returns_the_receipt_without_a_token() {
    assert_recovered_without_token([47u8; 32], |fixture| {
        let published = fixture.relay.published.lock().expect("lock").clone();
        let root = published
            .iter()
            .find(|event| event.kind == Kind::Custom(1020))
            .expect("original receipt")
            .clone();
        let buyer = root
            .tags
            .iter()
            .find_map(|tag| match tag.as_slice() {
                [name, value, ..] if name == "p" => PublicKey::from_hex(value).ok(),
                _ => None,
            })
            .expect("buyer tag");
        let mut tags = root
            .tags
            .iter()
            .filter(|tag| {
                matches!(
                    tag.as_slice().first().map(String::as_str),
                    Some("order" | "a" | "p")
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        tags.extend([
            tag(vec!["e", &root.id.to_hex()]),
            tag(vec!["status", "refunded"]),
        ]);
        let refunded = EventBuilder::new(
            Kind::Custom(1020),
            adp_core::encrypt_receipt_content(&fixture.developer, &buyer, "{}")
                .expect("status body"),
        )
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(root.created_at.as_secs() + 1))
        .sign_with_keys(&fixture.developer)
        .expect("developer refund status");
        *fixture.relay.receipts_lookup.lock().expect("lock") =
            Some(RelayLookup::Found(vec![root, refunded]));
    })
    .await;
}

#[tokio::test]
async fn a_retry_with_unavailable_listing_evidence_returns_the_receipt_without_a_token() {
    assert_recovered_without_token([48u8; 32], |fixture| {
        fixture
            .relay
            .stale_current_listing
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
}

#[tokio::test]
async fn a_retry_with_unavailable_receipt_evidence_returns_the_receipt_without_a_token() {
    assert_recovered_without_token([49u8; 32], |fixture| {
        *fixture.relay.receipts_lookup.lock().expect("lock") = Some(RelayLookup::Unavailable {
            successful_relays: 1,
            failed_relays: 1,
        });
    })
    .await;
}

#[tokio::test]
async fn a_retry_whose_republication_fails_is_503_and_stays_recoverable() {
    let fixture = purchase_fixture().await;
    let buyer = Keys::generate();
    let preimage = [50u8; 32];
    let original = accepted(&fixture, &buyer, &preimage).await;
    fixture
        .relay
        .fail_publish
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, failed) = fixture.confirm_json(&buyer, &preimage).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(failed.get("receipt").is_none());
    fixture
        .relay
        .fail_publish
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, retry) = fixture.confirm_json(&buyer, &preimage).await;
    assert_eq!(status, StatusCode::OK);
    assert_original_receipt(&fixture, &original, &retry).await;
}

#[tokio::test]
async fn a_removed_listing_never_discloses_the_receipt_to_another_buyer() {
    let fixture = purchase_fixture().await;
    let preimage = [51u8; 32];
    let original = accepted(&fixture, &Keys::generate(), &preimage).await;
    *fixture.relay.listing_lookup.lock().expect("lock") = Some(RelayLookup::ConfirmedAbsent {
        successful_relays: MIN_SUCCESSFUL_RELAYS,
    });
    let (status, body) = fixture.confirm_json(&Keys::generate(), &preimage).await;
    assert_ne!(status, StatusCode::OK);
    assert!(body.get("receipt").is_none());
    assert!(!body
        .to_string()
        .contains(original["receipt"]["id"].as_str().expect("id")));
    // With the listing present, the same reuse is the documented conflict.
    *fixture.relay.listing_lookup.lock().expect("lock") = None;
    assert_eq!(
        fixture.confirm(&Keys::generate(), &preimage).await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn a_retry_must_prove_possession_of_the_payment() {
    let fixture = purchase_fixture().await;
    let buyer = Keys::generate();
    let preimage = [52u8; 32];
    accepted(&fixture, &buyer, &preimage).await;
    *fixture.relay.listing_lookup.lock().expect("lock") = Some(RelayLookup::ConfirmedAbsent {
        successful_relays: MIN_SUCCESSFUL_RELAYS,
    });
    // The right invoice with a wrong preimage is not a retry of the purchase.
    let (status, body) = fixture
        .confirm_body(
            &buyer,
            serde_json::json!({
                "game_coordinate": fixture.coordinate,
                "listing_event": fixture.listing,
                "bolt11": bolt11_for_preimage(&preimage),
                "preimage": hex::encode([53u8; 32]),
            }),
        )
        .await;
    assert_ne!(status, StatusCode::OK);
    assert!(body.get("receipt").is_none());
}
