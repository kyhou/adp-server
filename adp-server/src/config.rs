use std::env;

fn upload_limit_from_env() -> u64 {
    match env::var("ADP_MAX_UPLOAD_BYTES") {
        Ok(value) => match value.parse::<u64>() {
            Ok(limit) if limit > 0 => limit,
            _ => panic!("ADP_MAX_UPLOAD_BYTES must be a positive integer"),
        },
        Err(env::VarError::NotPresent) => 8 * 1024 * 1024 * 1024,
        Err(_) => panic!("ADP_MAX_UPLOAD_BYTES must be valid Unicode"),
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyPaidSalesPolicy {
    AcceptFeeFree,
    Decline,
}

/// Typed configuration for the experimental split-settlement profile.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SettlementConfig {
    pub version: u16,
    pub fee: adp_core::FeePolicy,
    pub payment_destination: Option<String>,
    pub terms_event_id: Option<String>,
    pub legacy_paid_sales: LegacyPaidSalesPolicy,
}

impl SettlementConfig {
    pub fn from_env() -> Self {
        let fee = env::var("ADP_FEE_POLICY")
            .ok()
            .map(|value| {
                serde_json::from_str(&value).expect("ADP_FEE_POLICY must be valid FeePolicy JSON")
            })
            .unwrap_or(adp_core::FeePolicy::None);
        let legacy_paid_sales = match env::var("ADP_LEGACY_PAID_SALES").as_deref() {
            Ok("decline") => LegacyPaidSalesPolicy::Decline,
            Ok("accept_fee_free") | Err(_) => LegacyPaidSalesPolicy::AcceptFeeFree,
            Ok(_) => panic!("ADP_LEGACY_PAID_SALES must be accept_fee_free or decline"),
        };
        Self {
            version: adp_core::SETTLEMENT_VERSION,
            fee,
            payment_destination: env::var("ADP_PAYMENT_DESTINATION").ok(),
            terms_event_id: env::var("ADP_TERMS_EVENT_ID").ok(),
            legacy_paid_sales,
        }
    }

    pub fn split_enabled(&self) -> bool {
        self.payment_destination.is_some() && self.terms_event_id.is_some()
    }
}

#[derive(Clone)]
pub struct Config {
    /// This server's own public base URL — MUST exactly match the value used in the
    /// `server` tags of listings this instance is authorized to distribute, and is
    /// used to construct the exact `u` tag expected on inbound NIP-98 tokens.
    pub server_url: String,
    pub bind_addr: String,
    pub db_path: String,
    pub files_dir: String,
    /// Maximum archive bytes accepted by POST /upload (multipart metadata excluded).
    pub max_upload_bytes: u64,
    pub relays: Vec<String>,
    /// bech32 `nsec1...` or hex secret key for the operator identity that signs
    /// server announcements and provisioning attestations.
    pub operator_nsec: String,
    pub master_key: [u8; 32],
    pub allow_insecure_lnurl: bool,
    pub download_token_ttl_secs: i64,
    pub file_reverify_interval_secs: u64,
    /// Split-settlement quote deadlines (`ADP_PAYMENT_WINDOW_SECS`,
    /// `ADP_MIN_CONFIRMATION_WINDOW_SECS`, `ADP_MAX_CONFIRMATION_WINDOW_SECS`).
    pub quote_deadlines: adp_core::QuoteDeadlinePolicy,
}

/// Default operator-configured relays. Diverse operators that accepted and
/// served ADP kinds in the 2026-12 compatibility probe
/// (`docs/relay-compatibility-report.md`). `relay.arcadestr.com` is a
/// bootstrap, not a requirement: operators may replace the whole list.
pub const DEFAULT_RELAYS: &str = "wss://relay.damus.io,wss://nos.lol,wss://relay.primal.net,wss://nostr.bitcoiner.social,wss://relay.arcadestr.com";

impl Config {
    pub fn from_env() -> Self {
        Self {
            server_url: env::var("ADP_SERVER_URL")
                .unwrap_or_else(|_| "http://localhost:8080".to_string()),
            bind_addr: env::var("ADP_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string()),
            db_path: env::var("ADP_DB_PATH").unwrap_or_else(|_| "./data/adp.db".to_string()),
            files_dir: env::var("ADP_FILES_DIR").unwrap_or_else(|_| "./data/files".to_string()),
            max_upload_bytes: upload_limit_from_env(),
            relays: env::var("ADP_RELAYS")
                .unwrap_or_else(|_| DEFAULT_RELAYS.to_string())
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            operator_nsec: env::var("ADP_OPERATOR_NSEC").expect(
                "ADP_OPERATOR_NSEC must be set to the operator identity key \
                 (bech32 nsec or hex)",
            ),
            master_key: decode_master_key(),
            allow_insecure_lnurl: env::var("ADP_ALLOW_INSECURE_LNURL")
                .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            download_token_ttl_secs: env::var("ADP_DOWNLOAD_TOKEN_TTL_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(900),
            file_reverify_interval_secs: env::var("ADP_FILE_REVERIFY_INTERVAL_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(3600),
            quote_deadlines: parse_quote_deadlines(
                env::var("ADP_PAYMENT_WINDOW_SECS").ok().as_deref(),
                env::var("ADP_MIN_CONFIRMATION_WINDOW_SECS").ok().as_deref(),
                env::var("ADP_MAX_CONFIRMATION_WINDOW_SECS").ok().as_deref(),
            )
            .unwrap_or_else(|error| panic!("{error}")),
        }
    }
}

/// Parses the quote deadline overrides. Unset values use the protocol
/// defaults; the combined policy must pass [`adp_core::QuoteDeadlinePolicy::validate`].
pub fn parse_quote_deadlines(
    payment_window: Option<&str>,
    min_confirmation_window: Option<&str>,
    max_confirmation_window: Option<&str>,
) -> Result<adp_core::QuoteDeadlinePolicy, String> {
    fn seconds(name: &str, raw: Option<&str>, default: u64) -> Result<u64, String> {
        match raw {
            None => Ok(default),
            Some(value) => value
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("{name} must be a non-negative integer number of seconds")),
        }
    }
    let defaults = adp_core::QuoteDeadlinePolicy::default();
    let policy = adp_core::QuoteDeadlinePolicy {
        payment_window_secs: seconds(
            "ADP_PAYMENT_WINDOW_SECS",
            payment_window,
            defaults.payment_window_secs,
        )?,
        min_confirmation_window_secs: seconds(
            "ADP_MIN_CONFIRMATION_WINDOW_SECS",
            min_confirmation_window,
            defaults.min_confirmation_window_secs,
        )?,
        max_confirmation_window_secs: seconds(
            "ADP_MAX_CONFIRMATION_WINDOW_SECS",
            max_confirmation_window,
            defaults.max_confirmation_window_secs,
        )?,
    };
    policy.validate().map_err(|error| error.to_string())?;
    Ok(policy)
}

#[cfg(test)]
mod quote_deadline_config_tests {
    use super::parse_quote_deadlines;

    #[test]
    fn defaults_and_overrides_parse() {
        let defaults = parse_quote_deadlines(None, None, None).expect("defaults");
        assert_eq!(defaults, adp_core::QuoteDeadlinePolicy::default());
        let custom =
            parse_quote_deadlines(Some("600"), Some(" 3600 "), Some("1209600")).expect("custom");
        assert_eq!(custom.payment_window_secs, 600);
        assert_eq!(custom.min_confirmation_window_secs, 3_600);
        assert_eq!(custom.max_confirmation_window_secs, 1_209_600);
    }

    #[test]
    fn malformed_or_incoherent_values_are_refused() {
        assert!(parse_quote_deadlines(Some("soon"), None, None).is_err());
        assert!(parse_quote_deadlines(Some("-1"), None, None).is_err());
        assert!(parse_quote_deadlines(Some("0"), None, None).is_err());
        assert!(parse_quote_deadlines(None, Some("700000"), None).is_err());
        assert!(parse_quote_deadlines(None, None, Some("3600")).is_err());
        assert!(parse_quote_deadlines(None, None, Some("2592001")).is_err());
    }
}

fn decode_master_key() -> [u8; 32] {
    let value = env::var("ADP_MASTER_KEY")
        .expect("ADP_MASTER_KEY must be set to 32 raw bytes encoded as 64 hex characters");
    let bytes = hex::decode(value).expect("ADP_MASTER_KEY must be valid hex");
    bytes
        .try_into()
        .expect("ADP_MASTER_KEY must decode to exactly 32 bytes")
}

/// Parses `ADP_FRESHNESS_MIN_REPLICA_OPERATORS`. Unset uses the floor; values
/// that are not integers or are below the floor are refused (configuration
/// may only tighten the freshness policy).
pub fn parse_min_replica_operators(raw: Option<&str>) -> Result<usize, String> {
    let floor = crate::freshness::MIN_REPLICA_OPERATORS;
    match raw {
        None => Ok(floor),
        Some(value) => match value.trim().parse::<usize>() {
            Ok(n) if n >= floor => Ok(n),
            Ok(n) => Err(format!(
                "ADP_FRESHNESS_MIN_REPLICA_OPERATORS={n} is below the minimum of {floor}"
            )),
            Err(_) => Err(format!(
                "ADP_FRESHNESS_MIN_REPLICA_OPERATORS must be an integer >= {floor}"
            )),
        },
    }
}

#[cfg(test)]
mod freshness_config_tests {
    use super::parse_min_replica_operators;

    #[test]
    fn replica_requirement_can_only_be_raised() {
        assert_eq!(parse_min_replica_operators(None), Ok(2));
        assert_eq!(parse_min_replica_operators(Some("3")), Ok(3));
        assert!(parse_min_replica_operators(Some("1")).is_err());
        assert!(parse_min_replica_operators(Some("0")).is_err());
        assert!(parse_min_replica_operators(Some("many")).is_err());
    }
}
