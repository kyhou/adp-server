use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

use adp_core::{decode_authorization_header, verify_nip98, AcquisitionPolicy, AdpListing};
use nostr_sdk::PublicKey;

use super::auth::request_url as download_auth_url;
use crate::error::{ApiError, ApiResult};
use crate::ownership::{
    verify_ownership_via_entitlements, verify_ownership_via_receipts, AccessBasis, CredentialCheck,
};
use crate::relay::RelayLookup;
use crate::state::AppState;

#[derive(serde::Deserialize)]
pub struct DownloadQuery {
    token: Option<String>,
}

/// `GET /game/:game_coordinate/:digest` serves one artifact of the current
/// listing. It keeps current distribution and artifact policy separate from
/// token, durable credential, and explicit acquisition authorization. Access is
/// per coordinate: an entitled buyer may download any declared artifact.
pub async fn download_handler(
    State(state): State<AppState>,
    Path((game_coordinate, digest)): Path<(String, String)>,
    Query(query): Query<DownloadQuery>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let (developer_pubkey, d_tag) = parse_coordinate(&game_coordinate)?;
    // ADP-01 §Canonical Hex Encoding: rejected, never normalized.
    if !adp_core::is_canonical_sha256(&digest) {
        return Err(ApiError::BadRequest(
            "artifact digest must be 64 lowercase hex characters".into(),
        ));
    }

    let listing_event = match state
        .relay
        .lookup_current_listing(developer_pubkey, &d_tag)
        .await
    {
        RelayLookup::Found(event) => event,
        RelayLookup::ConfirmedAbsent { .. } => {
            return Err(ApiError::NotFound("listing not found on relays".into()))
        }
        RelayLookup::Unavailable { .. } => {
            return Err(ApiError::ServiceUnavailable(
                "listing lookup unavailable".into(),
            ))
        }
    };
    listing_event
        .verify()
        .map_err(|_| ApiError::BadRequest("invalid listing signature".into()))?;
    let listing = AdpListing::from_event(listing_event)?;
    if listing.developer_pubkey != developer_pubkey || listing.coordinate() != game_coordinate {
        return Err(ApiError::BadRequest(
            "listing does not match requested coordinate".into(),
        ));
    }
    if !listing.distributes_via(state.relay.server_url()) {
        return Err(ApiError::DistributionUnauthorized(
            "this server is not named in the listing's server tags for this game".into(),
        ));
    }
    // Only a digest the current listing declares is served, even when this
    // server still stores bytes for a digest a later revision dropped.
    if !listing.declares_artifact_digest(&digest) {
        return Err(ApiError::NotFound(
            "artifact is not declared by the current listing".into(),
        ));
    }
    let file_hash = digest.as_str();
    let file_path = state
        .storage
        .file_path_for_hash(file_hash)
        .await?
        .ok_or_else(|| ApiError::NotFound("file not hosted on this server".into()))?;

    // ADP-01 §Access evaluation. Distribution authorization and the hosted
    // file were checked above against the current signed listing; they apply
    // to every access basis below, including anonymous policy access.
    let token_valid = match &query.token {
        Some(token) => state
            .storage
            .resolve_download_token(token, &game_coordinate)
            .await?
            .is_some(),
        None => false,
    };
    let access_basis = if token_valid {
        AccessBasis::DownloadToken
    } else if let Some(auth_header) = headers.get("Authorization") {
        // A presented NIP-98 token must be valid. An invalid one is rejected
        // with 401 and never downgraded to an anonymous request.
        let auth_header = auth_header
            .to_str()
            .map_err(|_| ApiError::Unauthorized("malformed Authorization header".into()))?;
        let token_event = decode_authorization_header(auth_header)
            .map_err(|e| ApiError::Unauthorized(e.to_string()))?;
        let expected_url = download_auth_url(&state.config.server_url, &uri)?;
        let buyer = verify_nip98(&token_event, method.as_str(), &expected_url)
            .map_err(|e| ApiError::Unauthorized(e.to_string()))?
            .pubkey;
        // Defense in depth: retain the exact first-valued u tag comparison.
        let signed_url = token_event.tags.iter().find_map(|tag| {
            let values = tag.as_slice();
            (values.first().map(String::as_str) == Some("u"))
                .then(|| values.get(1).map(String::as_str))
                .flatten()
        });
        if signed_url != Some(expected_url.as_str()) {
            return Err(ApiError::Unauthorized(
                "u tag does not match the exact requested URL".into(),
            ));
        }
        let entitlement =
            verify_ownership_via_entitlements(&state, buyer, &game_coordinate, developer_pubkey)
                .await;
        let receipt = verify_ownership_via_receipts(
            &state,
            buyer,
            &game_coordinate,
            developer_pubkey,
            &listing,
        )
        .await;
        match (&entitlement, &receipt) {
            (CredentialCheck::Valid(basis), _) | (_, CredentialCheck::Valid(basis)) => *basis,
            _ => match policy_access(&listing.acquisition_policy, unix_now()) {
                Some(basis) => basis,
                None if matches!(entitlement, CredentialCheck::Unavailable { .. })
                    || matches!(receipt, CredentialCheck::Unavailable { .. }) =>
                {
                    return Err(ApiError::ServiceUnavailable(
                        "durable ownership lookup unavailable".into(),
                    ));
                }
                None => {
                    return Err(ApiError::Forbidden(
                        "no valid ownership credential or explicit acquisition policy".into(),
                    ))
                }
            },
        }
    } else {
        // Anonymous: only the current signed listing's explicit public or
        // active timed-access policy can authorize. Zero price never does.
        policy_access(&listing.acquisition_policy, unix_now()).ok_or_else(|| {
            ApiError::Unauthorized(
                "authentication required: no valid download token or NIP-98 token, \
                 and the listing grants no public or active timed access"
                    .into(),
            )
        })?
    };
    tracing::debug!(?access_basis, game_coordinate, "download authorized");

    verify_file_hash(&file_path, file_hash).await?;
    if if_none_match_matches(&headers, file_hash) {
        return Ok(not_modified_response(file_hash));
    }

    let bytes = tokio::fs::read(&file_path)
        .await
        .map_err(|_| ApiError::NotFound("stored file is missing on disk".into()))?;
    Ok(ok_file_response(file_hash, bytes))
}

/// Access granted by the current listing's acquisition policy alone
/// (ADP-01 §Acquisition policy). Gated and invalid policies grant nothing.
fn policy_access(policy: &AcquisitionPolicy, now: u64) -> Option<AccessBasis> {
    match policy {
        AcquisitionPolicy::Public => Some(AccessBasis::PublicPolicy),
        AcquisitionPolicy::TimedAccess { .. } if policy.allows_at(now) => {
            Some(AccessBasis::TimedAccessPolicy)
        }
        _ => None,
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

fn ok_file_response(file_hash: &str, bytes: Vec<u8>) -> Response {
    let mut response = bytes.into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag_value(file_hash)).expect("valid file_hash etag"),
    );
    response
}

fn not_modified_response(file_hash: &str) -> Response {
    let mut response = StatusCode::NOT_MODIFIED.into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag_value(file_hash)).expect("valid file_hash etag"),
    );
    response
}

fn etag_value(file_hash: &str) -> String {
    format!("\"{file_hash}\"")
}

fn if_none_match_matches(headers: &HeaderMap, file_hash: &str) -> bool {
    let expected = etag_value(file_hash);
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(',').any(|etag| etag.trim() == expected))
        .unwrap_or(false)
}

pub(crate) async fn verify_file_hash(file_path: &str, expected_hash: &str) -> ApiResult<()> {
    let bytes = tokio::fs::read(file_path)
        .await
        .map_err(|_| ApiError::NotFound("stored file is missing on disk".into()))?;
    let computed = hex::encode(Sha256::digest(&bytes));
    if computed != expected_hash {
        return Err(ApiError::Internal(
            "stored file's SHA-256 does not match its artifact digest".into(),
        ));
    }
    Ok(())
}

pub(super) fn parse_coordinate(coordinate: &str) -> ApiResult<(PublicKey, String)> {
    let parts: Vec<&str> = coordinate.splitn(3, ':').collect();
    if parts.len() != 3 || parts[0] != "30402" {
        return Err(ApiError::BadRequest(
            "malformed game_coordinate — expected 30402:<pubkey>:<d-tag>".into(),
        ));
    }
    let developer_pubkey = PublicKey::from_hex(parts[1])
        .map_err(|_| ApiError::BadRequest("malformed developer pubkey in coordinate".into()))?;
    Ok((developer_pubkey, parts[2].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Uri;
    use sha2::Digest;

    #[test]
    fn download_url_uses_only_configured_origin_and_raw_target() {
        let uri: Uri = "/game/30402%3Aabc%3Agame?x=%2f&y=+&x=/"
            .parse()
            .expect("uri");
        for origin in [
            "http://localhost:8080",
            "https://example.com:443",
            "http://[::1]:80",
        ] {
            let configured = format!("{origin}/ignored/path?ignored=yes");
            assert_eq!(
                download_auth_url(&configured, &uri).expect("url"),
                format!("{origin}{uri}")
            );
        }
    }

    #[test]
    fn download_url_rejects_invalid_configured_origins() {
        let uri = "/game/test".parse().expect("uri");
        for configured in [
            "",
            "/relative",
            "localhost:8080",
            "ftp://example.com",
            "http://",
            "http://user@example.com",
            "http://example.com:99999",
            "http://example.com:bad",
        ] {
            assert!(download_auth_url(configured, &uri).is_err(), "{configured}");
        }
    }

    #[test]
    fn if_none_match_accepts_quoted_file_hash_etag() {
        let headers = HeaderMap::from_iter([(
            axum::http::header::IF_NONE_MATCH,
            axum::http::HeaderValue::from_static("\"abc123\""),
        )]);

        assert!(if_none_match_matches(&headers, "abc123"));
    }

    #[test]
    fn if_none_match_rejects_different_etag() {
        let headers = HeaderMap::from_iter([(
            axum::http::header::IF_NONE_MATCH,
            axum::http::HeaderValue::from_static("\"other\""),
        )]);

        assert!(!if_none_match_matches(&headers, "abc123"));
    }

    #[tokio::test]
    async fn verify_file_hash_accepts_matching_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("game.bin");
        tokio::fs::write(&path, b"game bytes")
            .await
            .expect("write file");
        let hash = hex::encode(sha2::Sha256::digest(b"game bytes"));

        verify_file_hash(path.to_str().expect("utf8 path"), &hash)
            .await
            .expect("hash verifies");
    }

    #[tokio::test]
    async fn verify_file_hash_rejects_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("game.bin");
        tokio::fs::write(&path, b"tampered bytes")
            .await
            .expect("write file");

        assert!(
            verify_file_hash(path.to_str().expect("utf8 path"), "abc123")
                .await
                .is_err()
        );
    }
}
