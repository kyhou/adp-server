//! Classification of relay responses and derivation of per-kind capability.
//!
//! Two invariants are enforced here and must not be weakened:
//! - an empty, completed query (`EOSE` with no events) only proves the relay
//!   answers queries for the kind (`queryable`); it is never evidence that the
//!   relay accepts or stores events of that kind;
//! - an `OK true` acknowledgement is never evidence of storage on its own; only
//!   a read-back on a fresh connection yields `stored_and_served`.

use std::fmt;

use serde::{Serialize, Serializer};

/// Machine-readable prefix of an `OK` or `CLOSED` message (NIP-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MessagePrefix {
    Duplicate,
    Pow,
    Blocked,
    RateLimited,
    Invalid,
    Restricted,
    AuthRequired,
    Mute,
    Error,
    /// A non-empty message without a recognised prefix.
    Other,
    /// Empty message.
    None,
}

impl MessagePrefix {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Duplicate => "duplicate",
            Self::Pow => "pow",
            Self::Blocked => "blocked",
            Self::RateLimited => "rate-limited",
            Self::Invalid => "invalid",
            Self::Restricted => "restricted",
            Self::AuthRequired => "auth-required",
            Self::Mute => "mute",
            Self::Error => "error",
            Self::Other => "other",
            Self::None => "none",
        }
    }
}

/// Classifies the standard `prefix:` of an `OK`/`CLOSED` message.
pub fn classify_prefix(message: &str) -> MessagePrefix {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return MessagePrefix::None;
    }
    let Some((prefix, _)) = trimmed.split_once(':') else {
        return MessagePrefix::Other;
    };
    match prefix.trim().to_ascii_lowercase().as_str() {
        "duplicate" => MessagePrefix::Duplicate,
        "pow" => MessagePrefix::Pow,
        "blocked" => MessagePrefix::Blocked,
        "rate-limited" => MessagePrefix::RateLimited,
        "invalid" => MessagePrefix::Invalid,
        "restricted" => MessagePrefix::Restricted,
        "auth-required" => MessagePrefix::AuthRequired,
        "mute" => MessagePrefix::Mute,
        "error" => MessagePrefix::Error,
        _ => MessagePrefix::Other,
    }
}

/// Outcome of a single `REQ` subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
pub enum QueryStatus {
    CompletedWithEvents,
    CompletedEmpty,
    Closed(String),
    AuthRequired(String),
    TimedOut,
    Disconnected(String),
    /// Query not sent (for example, the connection failed).
    NotAttempted(String),
}

impl QueryStatus {
    pub fn is_completed(&self) -> bool {
        matches!(self, Self::CompletedWithEvents | Self::CompletedEmpty)
    }

    pub fn label(&self) -> String {
        match self {
            Self::CompletedWithEvents => "completed_with_events".to_string(),
            Self::CompletedEmpty => "completed_empty".to_string(),
            Self::Closed(reason) => format!("closed({reason})"),
            Self::AuthRequired(reason) => format!("auth_required({reason})"),
            Self::TimedOut => "timed_out".to_string(),
            Self::Disconnected(reason) => format!("disconnected({reason})"),
            Self::NotAttempted(reason) => format!("not_attempted({reason})"),
        }
    }
}

/// Status of a `CLOSED` message: `auth-required:` is distinguished from other
/// refusals.
pub fn closed_status(message: &str) -> QueryStatus {
    match classify_prefix(message) {
        MessagePrefix::AuthRequired => QueryStatus::AuthRequired(message.to_string()),
        _ => QueryStatus::Closed(message.to_string()),
    }
}

/// Acknowledgement of a published event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AckStatus {
    Accepted,
    Rejected,
    NoAck,
}

/// Result of reading a just-published event back on a fresh connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadbackState {
    RetrievableAfterPublication,
    AcceptedNotRetrievable,
    Rejected,
    /// No `OK` was received and the event could not be read back.
    Unconfirmed,
}

/// Derives the read-back state from the acknowledgement and whether the event
/// was returned by a query on a fresh connection.
pub fn readback_state(ack: AckStatus, retrieved: bool) -> ReadbackState {
    match (ack, retrieved) {
        // Returned by the relay: stored regardless of what OK said.
        (_, true) => ReadbackState::RetrievableAfterPublication,
        (AckStatus::Accepted, false) => ReadbackState::AcceptedNotRetrievable,
        (AckStatus::Rejected, false) => ReadbackState::Rejected,
        (AckStatus::NoAck, false) => ReadbackState::Unconfirmed,
    }
}

/// Publication evidence for one kind, as consumed by [`derive_capability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationEvidence {
    pub ack: AckStatus,
    pub ack_message: String,
    pub readback: ReadbackState,
    /// Status of the read-back query.
    pub readback_query: QueryStatus,
}

/// Capability of a relay for one kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    StoredAndServed,
    AcceptedNotServed,
    Rejected(String),
    AuthRequired,
    Queryable,
    QueryRefused(String),
    Unreachable,
    Unknown,
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoredAndServed => f.write_str("stored_and_served"),
            Self::AcceptedNotServed => f.write_str("accepted_not_served"),
            Self::Rejected(reason) => write!(f, "rejected({reason})"),
            Self::AuthRequired => f.write_str("auth_required"),
            Self::Queryable => f.write_str("queryable"),
            Self::QueryRefused(reason) => write!(f, "query_refused({reason})"),
            Self::Unreachable => f.write_str("unreachable"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

impl Serialize for Capability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Derives the capability for one (relay, kind).
///
/// Precedence: connectivity, then publication evidence (when a publication
/// test ran for the kind and is conclusive), then the plain query result.
pub fn derive_capability(
    connected: bool,
    query: Option<&QueryStatus>,
    publication: Option<&PublicationEvidence>,
) -> Capability {
    if !connected {
        return Capability::Unreachable;
    }
    if let Some(capability) = publication.and_then(publication_capability) {
        return capability;
    }
    match query {
        Some(QueryStatus::CompletedWithEvents | QueryStatus::CompletedEmpty) => {
            Capability::Queryable
        }
        Some(QueryStatus::AuthRequired(_)) => Capability::AuthRequired,
        Some(QueryStatus::Closed(reason)) => Capability::QueryRefused(reason.clone()),
        Some(
            QueryStatus::TimedOut | QueryStatus::Disconnected(_) | QueryStatus::NotAttempted(_),
        )
        | None => Capability::Unknown,
    }
}

/// Conclusive capability from publication evidence, or `None` when the
/// publication test was inconclusive (no `OK` and not read back).
fn publication_capability(evidence: &PublicationEvidence) -> Option<Capability> {
    match evidence.readback {
        ReadbackState::RetrievableAfterPublication => Some(Capability::StoredAndServed),
        ReadbackState::AcceptedNotRetrievable => {
            if matches!(evidence.readback_query, QueryStatus::AuthRequired(_)) {
                Some(Capability::AuthRequired)
            } else {
                Some(Capability::AcceptedNotServed)
            }
        }
        ReadbackState::Rejected => match classify_prefix(&evidence.ack_message) {
            MessagePrefix::AuthRequired => Some(Capability::AuthRequired),
            _ => Some(Capability::Rejected(evidence.ack_message.clone())),
        },
        ReadbackState::Unconfirmed => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_standard_prefixes() {
        let cases = [
            (
                "duplicate: already have this event",
                MessagePrefix::Duplicate,
            ),
            ("pow: difficulty 25>=24", MessagePrefix::Pow),
            ("blocked: kind not allowed", MessagePrefix::Blocked),
            ("rate-limited: slow down", MessagePrefix::RateLimited),
            ("invalid: bad signature", MessagePrefix::Invalid),
            ("restricted: not a member", MessagePrefix::Restricted),
            ("auth-required: please auth", MessagePrefix::AuthRequired),
            ("mute: no one listens", MessagePrefix::Mute),
            ("error: could not save", MessagePrefix::Error),
            ("Blocked: upper case", MessagePrefix::Blocked),
            ("something went wrong", MessagePrefix::Other),
            ("weird: prefix", MessagePrefix::Other),
            ("", MessagePrefix::None),
            ("   ", MessagePrefix::None),
        ];
        for (message, expected) in cases {
            assert_eq!(classify_prefix(message), expected, "{message}");
        }
    }

    #[test]
    fn closed_distinguishes_auth_required() {
        assert_eq!(
            closed_status("auth-required: we only serve members"),
            QueryStatus::AuthRequired("auth-required: we only serve members".into())
        );
        assert_eq!(
            closed_status("blocked: no"),
            QueryStatus::Closed("blocked: no".into())
        );
    }

    #[test]
    fn readback_states() {
        assert_eq!(
            readback_state(AckStatus::Accepted, true),
            ReadbackState::RetrievableAfterPublication
        );
        assert_eq!(
            readback_state(AckStatus::NoAck, true),
            ReadbackState::RetrievableAfterPublication
        );
        assert_eq!(
            readback_state(AckStatus::Accepted, false),
            ReadbackState::AcceptedNotRetrievable
        );
        assert_eq!(
            readback_state(AckStatus::Rejected, false),
            ReadbackState::Rejected
        );
        assert_eq!(
            readback_state(AckStatus::NoAck, false),
            ReadbackState::Unconfirmed
        );
    }

    fn evidence(ack: AckStatus, message: &str, retrieved: bool) -> PublicationEvidence {
        PublicationEvidence {
            ack,
            ack_message: message.to_string(),
            readback: readback_state(ack, retrieved),
            readback_query: QueryStatus::CompletedEmpty,
        }
    }

    #[test]
    fn unreachable_wins() {
        let ev = evidence(AckStatus::Accepted, "", true);
        assert_eq!(
            derive_capability(false, Some(&QueryStatus::CompletedWithEvents), Some(&ev)),
            Capability::Unreachable
        );
    }

    #[test]
    fn stored_and_served_requires_readback() {
        let stored = evidence(AckStatus::Accepted, "", true);
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::CompletedEmpty), Some(&stored)),
            Capability::StoredAndServed
        );
        let shadow = evidence(AckStatus::Accepted, "", false);
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::CompletedEmpty), Some(&shadow)),
            Capability::AcceptedNotServed
        );
    }

    #[test]
    fn accepted_but_readback_auth_required() {
        let ev = PublicationEvidence {
            readback_query: QueryStatus::AuthRequired("auth-required: x".into()),
            ..evidence(AckStatus::Accepted, "", false)
        };
        assert_eq!(
            derive_capability(true, None, Some(&ev)),
            Capability::AuthRequired
        );
    }

    #[test]
    fn rejected_with_reason_and_auth() {
        let blocked = evidence(AckStatus::Rejected, "blocked: kind not allowed", false);
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::CompletedEmpty), Some(&blocked)),
            Capability::Rejected("blocked: kind not allowed".into())
        );
        assert_eq!(
            Capability::Rejected("blocked: kind not allowed".into()).to_string(),
            "rejected(blocked: kind not allowed)"
        );
        let auth = evidence(AckStatus::Rejected, "auth-required: sign in", false);
        assert_eq!(
            derive_capability(true, None, Some(&auth)),
            Capability::AuthRequired
        );
    }

    #[test]
    fn inconclusive_publication_falls_back_to_query() {
        let no_ack = evidence(AckStatus::NoAck, "", false);
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::CompletedEmpty), Some(&no_ack)),
            Capability::Queryable
        );
    }

    #[test]
    fn query_only_states() {
        // An empty completed query is queryable, never acceptance.
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::CompletedEmpty), None),
            Capability::Queryable
        );
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::CompletedWithEvents), None),
            Capability::Queryable
        );
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::AuthRequired("a".into())), None),
            Capability::AuthRequired
        );
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::Closed("blocked: no".into())), None),
            Capability::QueryRefused("blocked: no".into())
        );
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::TimedOut), None),
            Capability::Unknown
        );
        assert_eq!(
            derive_capability(true, Some(&QueryStatus::Disconnected("x".into())), None),
            Capability::Unknown
        );
        assert_eq!(derive_capability(true, None, None), Capability::Unknown);
    }

    #[test]
    fn capability_serializes_as_label() {
        let json = serde_json::to_string(&Capability::QueryRefused("x".into()));
        assert_eq!(json.ok().as_deref(), Some("\"query_refused(x)\""));
    }
}
