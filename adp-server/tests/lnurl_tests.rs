use adp_server::lnurl::{request_exact_invoice, resolve_lud16_lsp_pubkey_with_base};
use bitcoin::hashes::{sha256, Hash};
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use secp256k1::{Secp256k1, SecretKey};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn resolves_lud16_to_nostr_pubkey() {
    let server = MockServer::start().await;
    let lsp = nostr_sdk::Keys::generate();
    Mock::given(method("GET"))
        .and(path("/.well-known/lnurlp/studio"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "nostrPubkey": lsp.public_key().to_hex()
        })))
        .mount(&server)
        .await;

    let resolved = resolve_lud16_lsp_pubkey_with_base("studio@example.com", &server.uri())
        .await
        .expect("resolve lud16");

    assert_eq!(resolved, lsp.public_key());
}

#[tokio::test]
async fn rejects_malformed_lud16() {
    let server = MockServer::start().await;

    assert!(
        resolve_lud16_lsp_pubkey_with_base("not-an-address", &server.uri())
            .await
            .is_err()
    );
}

fn invoice(amount_msat: u64, issued_at: u64) -> String {
    invoice_with_expiry(amount_msat, issued_at, 600)
}

fn invoice_with_expiry(amount_msat: u64, issued_at: u64, expiry_secs: u64) -> String {
    let secp = Secp256k1::new();
    let private_key = SecretKey::from_slice(&[3; 32]).expect("secret key");
    InvoiceBuilder::new(Currency::Bitcoin)
        .amount_milli_satoshis(amount_msat)
        .description("ADP settlement leg".into())
        .payment_hash(sha256::Hash::hash(&[4; 32]))
        .payment_secret(PaymentSecret([5; 32]))
        .duration_since_epoch(std::time::Duration::from_secs(issued_at))
        .expiry_time(std::time::Duration::from_secs(expiry_secs))
        .min_final_cltv_expiry_delta(144)
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &private_key))
        .expect("invoice")
        .to_string()
}

#[tokio::test]
async fn requests_and_validates_exact_invoice() {
    let server = MockServer::start().await;
    let lsp = nostr_sdk::Keys::generate();
    let buyer = nostr_sdk::Keys::generate();
    let recipient = nostr_sdk::Keys::generate();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    Mock::given(method("GET"))
        .and(path("/pay"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "callback": format!("{}/invoice", server.uri()),
            "minSendable": 1000,
            "maxSendable": 5000,
            "nostrPubkey": lsp.public_key().to_hex(),
            "allowsNostr": false
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/invoice"))
        .and(query_param("amount", "2000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "pr": invoice(2000, now)
        })))
        .mount(&server)
        .await;

    let exact = request_exact_invoice(
        &format!("{}/pay", server.uri()),
        2000,
        buyer.public_key(),
        recipient.public_key(),
        None,
        None,
        now + 3600,
        true,
    )
    .await
    .expect("exact invoice");

    assert_eq!(exact.provenance.lsp_pubkey, lsp.public_key().to_hex());
    assert_eq!(exact.expires_at, now + 600);
}

async fn exact_invoice_with_lifetime(
    expiry_secs: u64,
    max_expires_at_offset: u64,
) -> Result<adp_server::lnurl::ExactInvoice, adp_server::lnurl::LnurlError> {
    let server = MockServer::start().await;
    let lsp = nostr_sdk::Keys::generate();
    let keys = nostr_sdk::Keys::generate();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    Mock::given(method("GET"))
        .and(path("/pay"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "callback": format!("{}/invoice", server.uri()),
            "minSendable": 1000,
            "maxSendable": 5000,
            "nostrPubkey": lsp.public_key().to_hex(),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/invoice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "pr": invoice_with_expiry(2000, now, expiry_secs)
        })))
        .mount(&server)
        .await;
    request_exact_invoice(
        &format!("{}/pay", server.uri()),
        2000,
        keys.public_key(),
        keys.public_key(),
        None,
        None,
        now + max_expires_at_offset,
        true,
    )
    .await
}

#[tokio::test]
async fn accepts_day_long_wallet_invoice_within_processor_maximum() {
    // Wallets that issue 24h invoices must fit a 7-day processor maximum.
    let exact = exact_invoice_with_lifetime(86_400, 604_800)
        .await
        .expect("24h invoice accepted");
    assert!(exact.bolt11.starts_with("lnbc"));
}

#[tokio::test]
async fn rejects_wallet_invoice_beyond_processor_maximum() {
    let error = exact_invoice_with_lifetime(86_401, 86_400)
        .await
        .expect_err("too-long invoice rejected");
    assert!(error.to_string().contains("lifetime too long"), "{error}");
}

#[tokio::test]
async fn rejects_already_expired_wallet_invoice() {
    let error = exact_invoice_with_lifetime(0, 86_400)
        .await
        .expect_err("expired invoice rejected");
    assert!(error.to_string().contains("already expired"), "{error}");
}

#[tokio::test]
async fn rejects_out_of_bounds_before_requesting_invoice() {
    let server = MockServer::start().await;
    let lsp = nostr_sdk::Keys::generate();
    Mock::given(method("GET"))
        .and(path("/pay"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "callback": format!("{}/invoice", server.uri()),
            "minSendable": 2000,
            "maxSendable": 5000,
            "nostrPubkey": lsp.public_key().to_hex()
        })))
        .mount(&server)
        .await;

    let keys = nostr_sdk::Keys::generate();
    let result = request_exact_invoice(
        &format!("{}/pay", server.uri()),
        1000,
        keys.public_key(),
        keys.public_key(),
        None,
        None,
        u64::MAX,
        true,
    )
    .await;

    assert!(result.is_err());
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}
