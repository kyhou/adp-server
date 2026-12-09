//! NIP-11 relay information document. Advertisement only: a relay may
//! behave differently from what it advertises.

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Limitation {
    pub auth_required: Option<bool>,
    pub payment_required: Option<bool>,
    pub restricted_writes: Option<bool>,
    pub max_limit: Option<u64>,
    pub max_message_length: Option<u64>,
    pub max_subscriptions: Option<u64>,
    pub created_at_lower_limit: Option<u64>,
    pub created_at_upper_limit: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Nip11Status {
    Ok,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Nip11Report {
    pub status: Nip11Status,
    pub error: Option<String>,
    pub software: Option<String>,
    pub version: Option<String>,
    pub supported_nips: Option<Vec<u64>>,
    pub limitation: Option<Limitation>,
}

impl Nip11Report {
    pub fn unknown(error: impl Into<String>) -> Self {
        Self {
            status: Nip11Status::Unknown,
            error: Some(error.into()),
            software: None,
            version: None,
            supported_nips: None,
            limitation: None,
        }
    }
}

/// Maps a relay WebSocket URL to its NIP-11 HTTP URL (`wss`→`https`,
/// `ws`→`http`).
pub fn info_url(relay: &str) -> Result<String, String> {
    let mut url = url::Url::parse(relay).map_err(|e| format!("invalid relay url: {e}"))?;
    let scheme = match url.scheme() {
        "wss" => "https",
        "ws" => "http",
        other => return Err(format!("unsupported relay scheme: {other}")),
    };
    url.set_scheme(scheme)
        .map_err(|()| "could not rewrite relay url scheme".to_string())?;
    Ok(url.to_string())
}

/// Leniently parses a NIP-11 document; unexpected field types become `None`.
pub fn parse_document(doc: &Value) -> Nip11Report {
    let text = |key: &str| doc.get(key).and_then(Value::as_str).map(str::to_string);
    let supported_nips = doc
        .get("supported_nips")
        .and_then(Value::as_array)
        .map(|nips| {
            nips.iter()
                .filter_map(|nip| {
                    nip.as_u64()
                        .or_else(|| nip.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .collect()
        });
    let limitation = doc.get("limitation").filter(|v| v.is_object()).map(|l| {
        let flag = |key: &str| l.get(key).and_then(Value::as_bool);
        let number = |key: &str| l.get(key).and_then(Value::as_u64);
        Limitation {
            auth_required: flag("auth_required"),
            payment_required: flag("payment_required"),
            restricted_writes: flag("restricted_writes"),
            max_limit: number("max_limit"),
            max_message_length: number("max_message_length"),
            max_subscriptions: number("max_subscriptions"),
            created_at_lower_limit: number("created_at_lower_limit"),
            created_at_upper_limit: number("created_at_upper_limit"),
        }
    });
    Nip11Report {
        status: Nip11Status::Ok,
        error: None,
        software: text("software"),
        version: text("version"),
        supported_nips,
        limitation,
    }
}

/// Fetches the NIP-11 document. Never fails: errors produce an `unknown`
/// report carrying the error text.
pub async fn fetch(client: &reqwest::Client, relay: &str, timeout: Duration) -> Nip11Report {
    let url = match info_url(relay) {
        Ok(url) => url,
        Err(error) => return Nip11Report::unknown(error),
    };
    let request = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/nostr+json")
        .timeout(timeout)
        .send();
    let response = match tokio::time::timeout(timeout, request).await {
        Err(_) => return Nip11Report::unknown("timed out"),
        Ok(Err(error)) => return Nip11Report::unknown(format!("request failed: {error}")),
        Ok(Ok(response)) => response,
    };
    if !response.status().is_success() {
        return Nip11Report::unknown(format!("http status {}", response.status()));
    }
    match tokio::time::timeout(timeout, response.json::<Value>()).await {
        Err(_) => Nip11Report::unknown("timed out reading body"),
        Ok(Err(error)) => Nip11Report::unknown(format!("invalid json: {error}")),
        Ok(Ok(doc)) if doc.is_object() => parse_document(&doc),
        Ok(Ok(_)) => Nip11Report::unknown("document is not a JSON object"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn maps_scheme() {
        assert_eq!(
            info_url("wss://nos.lol").ok().as_deref(),
            Some("https://nos.lol/")
        );
        assert_eq!(
            info_url("ws://127.0.0.1:7777").ok().as_deref(),
            Some("http://127.0.0.1:7777/")
        );
        assert!(info_url("https://nos.lol").is_err());
    }

    #[test]
    fn parses_document_leniently() {
        let doc = json!({
            "software": "git+https://example/strfry",
            "version": "1.0",
            "supported_nips": [1, "11", 40, "x"],
            "limitation": {"auth_required": false, "max_limit": 500, "restricted_writes": "no"}
        });
        let report = parse_document(&doc);
        assert_eq!(report.status, Nip11Status::Ok);
        assert_eq!(report.supported_nips, Some(vec![1, 11, 40]));
        let limitation = report.limitation.unwrap_or_default();
        assert_eq!(limitation.auth_required, Some(false));
        assert_eq!(limitation.max_limit, Some(500));
        assert_eq!(limitation.restricted_writes, None);
    }
}
