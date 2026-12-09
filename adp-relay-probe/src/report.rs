//! JSON report structures and Markdown rendering.
//!
//! The report never contains the test secret key: [`ReportOptions`] only
//! carries the test public key.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use crate::classify::{AckStatus, Capability, QueryStatus, ReadbackState};
use crate::nip11::{Nip11Report, Nip11Status};
use crate::ws::PublishOutcome;

pub const FORMAT: &str = "adp-relay-probe/1";

/// Human-readable label for the ADP-relevant kinds.
pub fn kind_label(kind: u16) -> &'static str {
    match kind {
        30402 => "listing",
        30403 => "server announcement",
        30404 => "provisioning attestation",
        1035 => "fulfillment authorization",
        1020 => "receipt",
        1030 => "entitlement grant (experimental)",
        1031 => "campaign (experimental)",
        10002 => "relay list",
        30166 => "relay discovery (NIP-66)",
        5 => "deletion (NIP-09)",
        _ => "other",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportOptions {
    pub relays: Vec<String>,
    pub kinds: Vec<u16>,
    pub author: Option<String>,
    pub coordinates: Vec<String>,
    pub monitor_relays: Vec<String>,
    pub timeout_ms: u64,
    pub publish: bool,
    /// Public key (npub) of the throwaway test key; never the secret.
    pub test_pubkey: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectReport {
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KindQueryReport {
    pub kind: u16,
    pub label: &'static str,
    pub status: QueryStatus,
    pub event_count: usize,
    pub distinct_authors: usize,
    pub invalid_events: usize,
    pub latency_ms: u64,
    pub auth_challenge: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Revision {
    pub created_at: u64,
    pub id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoordinateQueryReport {
    pub coordinate: String,
    pub status: QueryStatus,
    pub event_count: usize,
    pub newest: Option<Revision>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadbackReport {
    pub state: ReadbackState,
    pub query_status: QueryStatus,
    pub returned_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventTest {
    pub publish: PublishOutcome,
    pub readback: ReadbackReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplacementState {
    ReplacementVerified,
    ReplacementNotVerified,
    NotTested,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReturnedRevision {
    pub id: String,
    pub created_at: u64,
    /// `first`, `second` or `other`.
    pub revision: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplacementReport {
    pub state: ReplacementState,
    pub second: Option<PublishOutcome>,
    pub query_status: Option<QueryStatus>,
    pub returned: Vec<ReturnedRevision>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicationReport {
    pub test_pubkey: String,
    pub d_tag: String,
    pub address: String,
    pub error: Option<String>,
    pub addressable: Option<EventTest>,
    pub regular: Option<EventTest>,
    pub replacement: ReplacementReport,
    pub deletion: Option<PublishOutcome>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Nip66Observation {
    pub monitor_relay: String,
    pub monitor_pubkey: String,
    pub event_id: String,
    pub d: String,
    pub created_at: u64,
    pub accepted_kinds: Vec<String>,
    pub rejected_kinds: Vec<String>,
    pub requirements: Vec<String>,
    pub network: Vec<String>,
    pub relay_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayReport {
    pub url: String,
    pub nip11: Nip11Report,
    pub connect: ConnectReport,
    pub kinds: Vec<KindQueryReport>,
    pub coordinates: Vec<CoordinateQueryReport>,
    pub publication: Option<PublicationReport>,
    pub nip66: Vec<Nip66Observation>,
    /// `none` when no monitor relays were given, otherwise `monitors`.
    pub nip66_source: String,
    pub notices: Vec<String>,
    pub auth_challenge: bool,
    pub capability_sources: Vec<String>,
    pub capabilities: BTreeMap<u16, Capability>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoordinateRelayState {
    pub url: String,
    /// `current`, `stale`, `missing`, `conflict` or `query_failed`.
    pub state: String,
    pub query_status: QueryStatus,
    pub created_at: Option<u64>,
    pub id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoordinateComparison {
    pub coordinate: String,
    pub newest: Option<Revision>,
    /// More than one distinct event id at the newest `created_at`.
    pub conflict: bool,
    pub conflicting_ids: Vec<String>,
    /// Some relay holds an older revision or none at all.
    pub divergent: bool,
    pub relays: Vec<CoordinateRelayState>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    pub format: &'static str,
    pub generated_at: String,
    pub options: ReportOptions,
    pub relays: Vec<RelayReport>,
    pub coordinate_comparison: Vec<CoordinateComparison>,
}

impl ProbeReport {
    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Escapes a Markdown table cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn opt<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "?".to_string(), |v| v.to_string())
}

fn ack_label(ack: AckStatus) -> &'static str {
    match ack {
        AckStatus::Accepted => "accepted",
        AckStatus::Rejected => "rejected",
        AckStatus::NoAck => "no_ack",
    }
}

fn readback_label(state: ReadbackState) -> &'static str {
    match state {
        ReadbackState::RetrievableAfterPublication => "retrievable_after_publication",
        ReadbackState::AcceptedNotRetrievable => "accepted_not_retrievable",
        ReadbackState::Rejected => "rejected",
        ReadbackState::Unconfirmed => "unconfirmed",
    }
}

fn replacement_label(state: ReplacementState) -> &'static str {
    match state {
        ReplacementState::ReplacementVerified => "replacement_verified",
        ReplacementState::ReplacementNotVerified => "replacement_not_verified",
        ReplacementState::NotTested => "not_tested",
    }
}

/// Kinds shown in the summary: requested kinds, then any other kind with a
/// capability entry (for example a published kind not in `--kinds`).
fn summary_kinds(report: &ProbeReport) -> Vec<u16> {
    let mut kinds = report.options.kinds.clone();
    for relay in &report.relays {
        for kind in relay.capabilities.keys() {
            if !kinds.contains(kind) {
                kinds.push(*kind);
            }
        }
    }
    kinds
}

pub fn render_markdown(report: &ProbeReport) -> String {
    let mut out = String::new();
    render_header(&mut out, report);
    render_summary(&mut out, report);
    render_queries(&mut out, report);
    render_nip11(&mut out, report);
    render_nip66(&mut out, report);
    render_coordinates(&mut out, report);
    render_publication(&mut out, report);
    out.push_str(NOTES);
    out
}

fn render_header(out: &mut String, report: &ProbeReport) {
    let _ = writeln!(out, "# ADP relay compatibility probe\n");
    let _ = writeln!(out, "- Format: `{}`", report.format);
    let _ = writeln!(out, "- Generated: {}", report.generated_at);
    let _ = writeln!(out, "- Relays: {}", report.options.relays.len());
    let _ = writeln!(
        out,
        "- Timeout per operation: {} ms",
        report.options.timeout_ms
    );
    match (report.options.publish, &report.options.test_pubkey) {
        (true, Some(pk)) => {
            let _ = writeln!(out, "- Publication test: enabled (throwaway key `{pk}`)");
        }
        _ => {
            let _ = writeln!(out, "- Publication test: disabled");
        }
    }
    if let Some(author) = &report.options.author {
        let _ = writeln!(out, "- Author filter: `{author}`");
    }
    out.push('\n');
}

fn render_summary(out: &mut String, report: &ProbeReport) {
    let kinds = summary_kinds(report);
    let _ = writeln!(out, "## Capability summary\n");
    let mut header = "| Relay |".to_string();
    let mut rule = "|---|".to_string();
    for kind in &kinds {
        let _ = write!(header, " {kind} {} |", kind_label(*kind));
        rule.push_str("---|");
    }
    let _ = writeln!(out, "{header}\n{rule}");
    for relay in &report.relays {
        let mut row = format!("| {} |", cell(&relay.url));
        for kind in &kinds {
            let capability = relay
                .capabilities
                .get(kind)
                .map_or_else(|| "unknown".to_string(), ToString::to_string);
            let _ = write!(row, " {} |", cell(&capability));
        }
        let _ = writeln!(out, "{row}");
    }
    out.push('\n');
    let _ = writeln!(
        out,
        "| Relay | Capability sources | Connect |\n|---|---|---|"
    );
    for relay in &report.relays {
        let connect = if relay.connect.reachable {
            format!("{} ms", opt(relay.connect.latency_ms))
        } else {
            format!(
                "unreachable ({})",
                relay.connect.error.as_deref().unwrap_or("?")
            )
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            cell(&relay.url),
            relay.capability_sources.join(", "),
            cell(&connect)
        );
    }
    out.push('\n');
}

fn render_queries(out: &mut String, report: &ProbeReport) {
    let _ = writeln!(out, "## Kind queries\n");
    let _ = writeln!(
        out,
        "| Relay | Kind | Status | Events | Authors | Invalid | Latency ms | AUTH challenge |\n|---|---|---|---|---|---|---|---|"
    );
    for relay in &report.relays {
        for query in &relay.kinds {
            let _ = writeln!(
                out,
                "| {} | {} {} | {} | {} | {} | {} | {} | {} |",
                cell(&relay.url),
                query.kind,
                query.label,
                cell(&query.status.label()),
                query.event_count,
                query.distinct_authors,
                query.invalid_events,
                query.latency_ms,
                if query.auth_challenge { "yes" } else { "no" }
            );
        }
    }
    out.push('\n');
}

fn render_nip11(out: &mut String, report: &ProbeReport) {
    let _ = writeln!(out, "## NIP-11 (advertised)\n");
    let _ = writeln!(
        out,
        "| Relay | Status | Software | Version | NIPs | auth_required | payment_required | restricted_writes | max_limit | max_message_length | max_subscriptions | created_at_lower_limit | created_at_upper_limit |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|"
    );
    for relay in &report.relays {
        let nip11 = &relay.nip11;
        let status = match nip11.status {
            Nip11Status::Ok => "ok".to_string(),
            Nip11Status::Unknown => {
                format!("unknown ({})", nip11.error.as_deref().unwrap_or("?"))
            }
        };
        let nips = nip11.supported_nips.as_ref().map(|nips| {
            nips.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        });
        let limitation = nip11.limitation.clone().unwrap_or_default();
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cell(&relay.url),
            cell(&status),
            cell(&opt(nip11.software.as_deref())),
            cell(&opt(nip11.version.as_deref())),
            opt(nips),
            opt(limitation.auth_required),
            opt(limitation.payment_required),
            opt(limitation.restricted_writes),
            opt(limitation.max_limit),
            opt(limitation.max_message_length),
            opt(limitation.max_subscriptions),
            opt(limitation.created_at_lower_limit),
            opt(limitation.created_at_upper_limit),
        );
    }
    out.push('\n');
}

fn render_nip66(out: &mut String, report: &ProbeReport) {
    let _ = writeln!(out, "## NIP-66 monitor observations (advertised)\n");
    if report.options.monitor_relays.is_empty() {
        let _ = writeln!(out, "Skipped: no `--monitor-relay` given (source: none).\n");
        return;
    }
    let _ = writeln!(
        out,
        "| Relay | Monitor relay | Monitor pubkey | Accepted kinds | Rejected kinds | R | N | T |\n|---|---|---|---|---|---|---|---|"
    );
    for relay in &report.relays {
        if relay.nip66.is_empty() {
            let _ = writeln!(
                out,
                "| {} | - | - | no observation | - | - | - | - |",
                cell(&relay.url)
            );
        }
        for obs in &relay.nip66 {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                cell(&relay.url),
                cell(&obs.monitor_relay),
                obs.monitor_pubkey,
                cell(&obs.accepted_kinds.join(",")),
                cell(&obs.rejected_kinds.join(",")),
                cell(&obs.requirements.join(",")),
                cell(&obs.network.join(",")),
                cell(&obs.relay_types.join(",")),
            );
        }
    }
    out.push('\n');
}

fn render_coordinates(out: &mut String, report: &ProbeReport) {
    if report.coordinate_comparison.is_empty() {
        return;
    }
    let _ = writeln!(out, "## Coordinate comparison\n");
    let _ = writeln!(
        out,
        "| Coordinate | Relay | State | created_at | Event id |\n|---|---|---|---|---|"
    );
    for comparison in &report.coordinate_comparison {
        for relay in &comparison.relays {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                cell(&comparison.coordinate),
                cell(&relay.url),
                cell(&relay.state),
                opt(relay.created_at),
                opt(relay.id.as_deref()),
            );
        }
        if comparison.conflict {
            let _ = writeln!(
                out,
                "| {} | - | conflict: same created_at, ids {} | - | - |",
                cell(&comparison.coordinate),
                comparison.conflicting_ids.join(", ")
            );
        }
    }
    out.push('\n');
}

fn render_event_test(out: &mut String, url: &str, name: &str, test: &EventTest) {
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} |",
        cell(url),
        name,
        test.publish.kind,
        ack_label(test.publish.ack),
        cell(&test.publish.message),
        readback_label(test.readback.state),
    );
}

fn render_publication(out: &mut String, report: &ProbeReport) {
    if !report.options.publish {
        return;
    }
    let _ = writeln!(out, "## Publication test\n");
    let _ = writeln!(
        out,
        "| Relay | Event | Kind | OK | Message | Read-back |\n|---|---|---|---|---|---|"
    );
    for relay in &report.relays {
        let Some(publication) = &relay.publication else {
            let _ = writeln!(
                out,
                "| {} | - | - | - | not run (relay unreachable) | - |",
                cell(&relay.url)
            );
            continue;
        };
        if let Some(error) = &publication.error {
            let _ = writeln!(
                out,
                "| {} | - | - | - | {} | - |",
                cell(&relay.url),
                cell(error)
            );
        }
        if let Some(test) = &publication.addressable {
            render_event_test(out, &relay.url, "addressable rev 1", test);
        }
        if let Some(test) = &publication.regular {
            render_event_test(out, &relay.url, "regular", test);
        }
        let replacement = &publication.replacement;
        let second = replacement.second.as_ref().map_or_else(
            || "-".to_string(),
            |s| format!("{} {}", ack_label(s.ack), s.message),
        );
        let _ = writeln!(
            out,
            "| {} | addressable rev 2 | 30402 | {} | {} | {} |",
            cell(&relay.url),
            cell(&second),
            cell(replacement.note.as_deref().unwrap_or("")),
            replacement_label(replacement.state),
        );
        if let Some(deletion) = &publication.deletion {
            let _ = writeln!(
                out,
                "| {} | NIP-09 deletion | 5 | {} | {} | - |",
                cell(&relay.url),
                ack_label(deletion.ack),
                cell(&deletion.message),
            );
        }
    }
    out.push('\n');
}

const NOTES: &str = "## Notes\n\n\
Capability states (per relay and kind):\n\n\
- `stored_and_served`: a test event was accepted and then returned by a query on a fresh connection.\n\
- `accepted_not_served`: the relay answered `OK true` but the event could not be read back.\n\
- `rejected(<reason>)`: the relay answered `OK false` with the given reason.\n\
- `auth_required`: the relay requires NIP-42 authentication (CLOSED/OK `auth-required:`, or an AUTH challenge followed by no EOSE). The probe does not authenticate.\n\
- `queryable`: a query completed (EOSE), with or without events, and no publication test was run or it was inconclusive. This is NOT evidence that the relay accepts or stores the kind.\n\
- `query_refused(<reason>)`: the relay answered CLOSED to the query.\n\
- `unreachable`: no WebSocket connection could be established.\n\
- `unknown`: no conclusive evidence (timeout or disconnect).\n\n\
Caveats:\n\n\
- EOSE only marks the end of stored events the relay chose to return; it is not evidence of storage or acceptance.\n\
- `OK true` is not evidence of durable storage; only a read-back is. A read-back shortly after publication does not prove long-term retention.\n\
- NIP-11 documents and NIP-66 monitor events are advertisements; actual behaviour may differ.\n\
- Publication tests use a throwaway key, carry `t=adp-relay-probe-test` and a NIP-40 expiration, and are followed by a NIP-09 deletion request.\n";

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(url: &str, capabilities: &[(u16, Capability)]) -> RelayReport {
        RelayReport {
            url: url.to_string(),
            nip11: Nip11Report::unknown("timed out"),
            connect: ConnectReport {
                reachable: true,
                latency_ms: Some(12),
                error: None,
            },
            kinds: vec![KindQueryReport {
                kind: 30402,
                label: kind_label(30402),
                status: QueryStatus::CompletedEmpty,
                event_count: 0,
                distinct_authors: 0,
                invalid_events: 0,
                latency_ms: 5,
                auth_challenge: false,
            }],
            coordinates: Vec::new(),
            publication: None,
            nip66: Vec::new(),
            nip66_source: "none".to_string(),
            notices: Vec::new(),
            auth_challenge: false,
            capability_sources: vec!["query".to_string()],
            capabilities: capabilities.iter().cloned().collect(),
        }
    }

    fn sample_report() -> ProbeReport {
        ProbeReport {
            format: FORMAT,
            generated_at: "2026-01-01T00:00:00Z".to_string(),
            options: ReportOptions {
                relays: vec!["wss://a.example".into(), "wss://b.example".into()],
                kinds: vec![30402, 1035],
                author: None,
                coordinates: Vec::new(),
                monitor_relays: Vec::new(),
                timeout_ms: 8000,
                publish: false,
                test_pubkey: None,
            },
            relays: vec![
                relay(
                    "wss://a.example",
                    &[
                        (30402, Capability::StoredAndServed),
                        (
                            1035,
                            Capability::Rejected("blocked: kind not allowed".into()),
                        ),
                    ],
                ),
                relay(
                    "wss://b.example",
                    &[(30402, Capability::Queryable), (1035, Capability::Unknown)],
                ),
            ],
            coordinate_comparison: vec![CoordinateComparison {
                coordinate: "30402:abc:game".into(),
                newest: Some(Revision {
                    created_at: 10,
                    id: "ff".into(),
                }),
                conflict: false,
                conflicting_ids: Vec::new(),
                divergent: true,
                relays: vec![CoordinateRelayState {
                    url: "wss://b.example".into(),
                    state: "stale".into(),
                    query_status: QueryStatus::CompletedWithEvents,
                    created_at: Some(9),
                    id: Some("ee".into()),
                }],
            }],
        }
    }

    #[test]
    fn markdown_contains_expected_rows() {
        let markdown = render_markdown(&sample_report());
        assert!(markdown.contains("| Relay | 30402 listing | 1035 fulfillment authorization |"));
        assert!(markdown.contains(
            "| wss://a.example | stored_and_served | rejected(blocked: kind not allowed) |"
        ));
        assert!(markdown.contains("| wss://b.example | queryable | unknown |"));
        assert!(markdown.contains("| 30402:abc:game | wss://b.example | stale | 9 | ee |"));
        assert!(markdown.contains("unknown (timed out)"));
        assert!(markdown.contains("Skipped: no `--monitor-relay` given (source: none)."));
        assert!(markdown.contains("EOSE only marks"));
        assert!(markdown.contains("Publication test: disabled"));
    }

    #[test]
    fn markdown_escapes_pipes() {
        assert_eq!(cell("a|b\nc"), "a\\|b c");
    }

    #[test]
    fn json_has_format_and_capability_labels() {
        let json = sample_report().to_json().unwrap_or_default();
        assert!(json.contains("\"format\": \"adp-relay-probe/1\""));
        assert!(json.contains("\"30402\": \"stored_and_served\""));
        assert!(json.contains("\"state\": \"completed_empty\""));
    }
}
