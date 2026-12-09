//! Per-relay probe logic and cross-relay comparison.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use futures_util::future::join_all;
use nostr_sdk::{Event, EventBuilder, Keys, Kind, PublicKey, Tag, Timestamp, ToBech32};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::classify::{
    classify_prefix, derive_capability, readback_state, AckStatus, Capability, PublicationEvidence,
    QueryStatus, ReadbackState,
};
use crate::nip11::{self, Nip11Report, Nip11Status};
use crate::report::{
    kind_label, ConnectReport, CoordinateComparison, CoordinateQueryReport, CoordinateRelayState,
    EventTest, KindQueryReport, Nip66Observation, ProbeReport, PublicationReport, ReadbackReport,
    RelayReport, ReplacementReport, ReplacementState, ReportOptions, ReturnedRevision, Revision,
    FORMAT,
};
use crate::ws::{self, PublishOutcome, RelaySession, ReqOutcome};

pub const LISTING_KIND: u16 = 30402;
pub const FULFILLMENT_KIND: u16 = 1035;
pub const DELETION_KIND: u16 = 5;
pub const NIP66_KIND: u16 = 30166;

/// listing, server announcement, provisioning attestation, fulfillment
/// authorization, receipt, entitlement grant (experimental), campaign
/// (experimental), relay list.
pub const DEFAULT_KINDS: [u16; 8] = [30402, 30403, 30404, 1035, 1020, 1030, 1031, 10002];

/// Arcadestr client trusted set.
/// Source: Arcadestr `core/src/relay_defaults.rs`
/// `DEFAULT_RELAYS ∪ DISCOVERY_RELAYS − INDEXER_RELAYS`.
pub const ARCADESTR_CLIENT_RELAYS: [&str; 6] = [
    "wss://nostr.mom",
    "wss://nos.lol",
    "wss://nostr.bitcoiner.social",
    "wss://relay.arcadestr.com",
    "wss://relay.primal.net",
    "wss://nostr.oxtr.dev",
];

/// adp-server defaults. Source: `adp-server/src/config.rs` `DEFAULT_RELAYS`.
pub const ADP_SERVER_DEFAULT_RELAYS: [&str; 5] = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://nostr.bitcoiner.social",
    "wss://relay.arcadestr.com",
];

pub const TEST_TAG: &str = "adp-relay-probe-test";
pub const TEST_CONTENT: &str =
    "ADP relay compatibility probe test event; safe to ignore. Delete on sight.";
const TEST_TITLE: &str = "ADP relay probe test event";
const QUERY_LIMIT: u64 = 20;
const EXPIRATION_SECS: u64 = 3600;
const NIP66_LIMIT_PER_D: usize = 20;
const NIP66_LIMIT_MAX: usize = 500;

/// Probe configuration. Holds the throwaway test key when publication is
/// enabled; that key never reaches the report (see [`report_options`]).
pub struct ProbeConfig {
    pub kinds: Vec<u16>,
    pub author: Option<PublicKey>,
    pub coordinates: Vec<Coordinate>,
    pub monitor_relays: Vec<String>,
    /// Per-operation timeout (connect, query, publish).
    pub timeout: Duration,
    /// `Some` enables the opt-in publication test with this throwaway key.
    pub publish: Option<Keys>,
    /// Delay before reading back a published event.
    pub readback_delay: Duration,
}

impl ProbeConfig {
    pub fn new(timeout: Duration) -> Self {
        Self {
            kinds: DEFAULT_KINDS.to_vec(),
            author: None,
            coordinates: Vec::new(),
            monitor_relays: Vec::new(),
            timeout,
            publish: None,
            readback_delay: Duration::from_secs(1),
        }
    }
}

/// Addressable event coordinate `kind:pubkey:d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coordinate {
    pub kind: u16,
    pub pubkey: PublicKey,
    pub d: String,
}

impl Coordinate {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut parts = input.trim().splitn(3, ':');
        let kind = parts
            .next()
            .and_then(|kind| kind.parse::<u16>().ok())
            .ok_or_else(|| format!("invalid coordinate kind: {input}"))?;
        let pubkey = parts
            .next()
            .and_then(|pk| PublicKey::parse(pk).ok())
            .ok_or_else(|| format!("invalid coordinate pubkey: {input}"))?;
        let d = parts
            .next()
            .ok_or_else(|| format!("coordinate is missing the d value: {input}"))?;
        Ok(Self {
            kind,
            pubkey,
            d: d.to_string(),
        })
    }

    pub fn address(&self) -> String {
        format!("{}:{}:{}", self.kind, self.pubkey.to_hex(), self.d)
    }

    fn filter(&self) -> Value {
        json!({
            "kinds": [self.kind],
            "authors": [self.pubkey.to_hex()],
            "#d": [self.d],
            "limit": QUERY_LIMIT,
        })
    }

    fn matches(&self, event: &Event) -> bool {
        event.kind.as_u16() == self.kind
            && event.pubkey == self.pubkey
            && tag_values(event, "d").next().unwrap_or_default() == self.d
    }
}

/// Normalises a relay URL (`ws`/`wss` only, no trailing slash on a bare host).
pub fn normalize_relay_url(input: &str) -> Result<String, String> {
    let url =
        url::Url::parse(input.trim()).map_err(|e| format!("invalid relay url {input}: {e}"))?;
    if !matches!(url.scheme(), "ws" | "wss") {
        return Err(format!("relay url must use ws:// or wss://: {input}"));
    }
    if url.host_str().is_none() {
        return Err(format!("relay url has no host: {input}"));
    }
    let text = url.to_string();
    if url.path() == "/" && url.query().is_none() && url.fragment().is_none() {
        return Ok(text.trim_end_matches('/').to_string());
    }
    Ok(text)
}

/// Normalises and deduplicates relay URLs, preserving first-seen order.
pub fn dedup_relays<I, S>(urls: I) -> Result<Vec<String>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out: Vec<String> = Vec::new();
    for url in urls {
        let normalized = normalize_relay_url(url.as_ref())?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// Both default relay sets, deduplicated.
pub fn default_relay_sets() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for url in ARCADESTR_CLIENT_RELAYS
        .iter()
        .chain(ADP_SERVER_DEFAULT_RELAYS.iter())
    {
        if !out.iter().any(|known| known == url) {
            out.push((*url).to_string());
        }
    }
    out
}

/// Comparison key for relay URLs (NIP-66 `d` values may differ in case or
/// trailing slash).
fn relay_key(url: &str) -> String {
    url.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn npub(pubkey: &PublicKey) -> String {
    pubkey.to_bech32().unwrap_or_else(|_| pubkey.to_hex())
}

/// Report options; carries the test public key only, never the secret.
pub fn report_options(urls: &[String], config: &ProbeConfig) -> ReportOptions {
    ReportOptions {
        relays: urls.to_vec(),
        kinds: config.kinds.clone(),
        author: config.author.map(|pk| pk.to_hex()),
        coordinates: config.coordinates.iter().map(Coordinate::address).collect(),
        monitor_relays: config.monitor_relays.clone(),
        timeout_ms: u64::try_from(config.timeout.as_millis()).unwrap_or(u64::MAX),
        publish: config.publish.is_some(),
        test_pubkey: config.publish.as_ref().map(|keys| npub(&keys.public_key())),
    }
}

fn tag_values<'a>(event: &'a Event, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    event
        .tags
        .iter()
        .filter_map(move |tag| match tag.as_slice() {
            [key, value, ..] if key == name => Some(value.as_str()),
            _ => None,
        })
}

// ---------------------------------------------------------------------------
// Query phase
// ---------------------------------------------------------------------------

struct QueryPhase {
    connect: ConnectReport,
    kinds: Vec<KindQueryReport>,
    coordinates: Vec<CoordinateQueryReport>,
    notices: Vec<String>,
    auth_challenge: bool,
}

impl QueryPhase {
    fn unreachable(config: &ProbeConfig, error: String) -> Self {
        let status = QueryStatus::NotAttempted("unreachable".into());
        Self {
            kinds: config
                .kinds
                .iter()
                .map(|kind| KindQueryReport {
                    kind: *kind,
                    label: kind_label(*kind),
                    status: status.clone(),
                    event_count: 0,
                    distinct_authors: 0,
                    invalid_events: 0,
                    latency_ms: 0,
                    auth_challenge: false,
                })
                .collect(),
            coordinates: config
                .coordinates
                .iter()
                .map(|coordinate| CoordinateQueryReport {
                    coordinate: coordinate.address(),
                    status: status.clone(),
                    event_count: 0,
                    newest: None,
                })
                .collect(),
            connect: ConnectReport {
                reachable: false,
                latency_ms: None,
                error: Some(error),
            },
            notices: Vec::new(),
            auth_challenge: false,
        }
    }
}

fn kind_filter(kind: u16, author: Option<&PublicKey>) -> Value {
    let mut filter = json!({ "kinds": [kind], "limit": QUERY_LIMIT });
    if let Some(author) = author {
        filter["authors"] = json!([author.to_hex()]);
    }
    filter
}

fn kind_report(kind: u16, outcome: &ReqOutcome) -> KindQueryReport {
    let authors: HashSet<PublicKey> = outcome.events.iter().map(|e| e.pubkey).collect();
    KindQueryReport {
        kind,
        label: kind_label(kind),
        status: outcome.status.clone(),
        event_count: outcome.events.len(),
        distinct_authors: authors.len(),
        invalid_events: outcome.invalid_events,
        latency_ms: outcome.latency_ms,
        auth_challenge: outcome.auth_challenge,
    }
}

/// NIP-01 addressable ordering: newest `created_at`, ties broken by lowest id.
fn newest_revision<'a>(events: impl Iterator<Item = &'a Event>) -> Option<Revision> {
    events
        .map(|event| Revision {
            created_at: event.created_at.as_secs(),
            id: event.id.to_hex(),
        })
        .max_by(|a, b| a.created_at.cmp(&b.created_at).then(b.id.cmp(&a.id)))
}

fn coordinate_report(coordinate: &Coordinate, outcome: &ReqOutcome) -> CoordinateQueryReport {
    let matching: Vec<&Event> = outcome
        .events
        .iter()
        .filter(|event| coordinate.matches(event))
        .collect();
    CoordinateQueryReport {
        coordinate: coordinate.address(),
        status: outcome.status.clone(),
        event_count: matching.len(),
        newest: newest_revision(matching.into_iter()),
    }
}

async fn query_phase(url: &str, config: &ProbeConfig) -> QueryPhase {
    let (mut session, latency) = match ws::connect(url, config.timeout).await {
        Ok(connected) => connected,
        Err(error) => return QueryPhase::unreachable(config, error),
    };
    let mut kinds = Vec::with_capacity(config.kinds.len());
    for kind in &config.kinds {
        let filter = kind_filter(*kind, config.author.as_ref());
        let outcome = session
            .req(&format!("probe-kind-{kind}"), filter, config.timeout)
            .await;
        kinds.push(kind_report(*kind, &outcome));
    }
    let mut coordinates = Vec::with_capacity(config.coordinates.len());
    for (index, coordinate) in config.coordinates.iter().enumerate() {
        let outcome = session
            .req(
                &format!("probe-coord-{index}"),
                coordinate.filter(),
                config.timeout,
            )
            .await;
        coordinates.push(coordinate_report(coordinate, &outcome));
    }
    let notices = session.notices().to_vec();
    let auth_challenge = session.auth_challenge().is_some();
    session.close().await;
    QueryPhase {
        connect: ConnectReport {
            reachable: true,
            latency_ms: Some(latency),
            error: None,
        },
        kinds,
        coordinates,
        notices,
        auth_challenge,
    }
}

// ---------------------------------------------------------------------------
// Publication phase (opt-in)
// ---------------------------------------------------------------------------

struct TestEvents {
    first: Event,
    second: Event,
    regular: Event,
}

fn tag(values: &[&str]) -> Result<Tag, String> {
    Tag::parse(values.iter().copied()).map_err(|e| e.to_string())
}

fn sign(keys: &Keys, kind: u16, tags: Vec<Tag>, created_at: u64) -> Result<Event, String> {
    EventBuilder::new(Kind::from(kind), TEST_CONTENT)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(created_at))
        .sign_with_keys(keys)
        .map_err(|e| e.to_string())
}

fn listing_event(keys: &Keys, d: &str, created_at: u64, expiration: u64) -> Result<Event, String> {
    let expiration = expiration.to_string();
    let tags = vec![
        tag(&["d", d])?,
        tag(&["t", TEST_TAG])?,
        tag(&["title", TEST_TITLE])?,
        tag(&["expiration", expiration.as_str()])?,
    ];
    sign(keys, LISTING_KIND, tags, created_at)
}

fn regular_event(keys: &Keys, created_at: u64, expiration: u64) -> Result<Event, String> {
    let expiration = expiration.to_string();
    let tags = vec![
        tag(&["t", TEST_TAG])?,
        tag(&["expiration", expiration.as_str()])?,
    ];
    sign(keys, FULFILLMENT_KIND, tags, created_at)
}

fn deletion_event(keys: &Keys, ids: &[String], address: &str) -> Result<Event, String> {
    let mut tags = ids
        .iter()
        .map(|id| tag(&["e", id.as_str()]))
        .collect::<Result<Vec<_>, _>>()?;
    tags.push(tag(&["a", address])?);
    tags.push(tag(&["t", TEST_TAG])?);
    EventBuilder::new(Kind::from(DELETION_KIND), "adp-relay-probe cleanup")
        .tags(tags)
        .sign_with_keys(keys)
        .map_err(|e| e.to_string())
}

fn build_test_events(keys: &Keys, d: &str, now: u64) -> Result<TestEvents, String> {
    let expiration = now + EXPIRATION_SECS;
    Ok(TestEvents {
        first: listing_event(keys, d, now, expiration)?,
        second: listing_event(keys, d, now + 1, expiration)?,
        regular: regular_event(keys, now, expiration)?,
    })
}

fn failed_publish(event: &Event, message: String) -> PublishOutcome {
    PublishOutcome {
        event_id: event.id.to_hex(),
        kind: event.kind.as_u16(),
        ack: AckStatus::NoAck,
        prefix: classify_prefix(&message),
        message,
        latency_ms: 0,
    }
}

/// Publishes on the shared publication connection, (re)connecting if needed.
async fn publish_on(
    session: &mut Option<RelaySession>,
    url: &str,
    event: &Event,
    timeout: Duration,
) -> PublishOutcome {
    if session.is_none() {
        match ws::connect(url, timeout).await {
            Ok((connected, _)) => *session = Some(connected),
            Err(error) => return failed_publish(event, error),
        }
    }
    let Some(active) = session.as_mut() else {
        return failed_publish(event, "no connection".into());
    };
    let outcome = active.publish(event, timeout).await;
    let connection_lost =
        outcome.message.starts_with("send failed") || outcome.message.starts_with("disconnected");
    if outcome.ack == AckStatus::NoAck && connection_lost {
        *session = None;
    }
    outcome
}

/// Runs each `(subscription id, filter)` on one fresh connection.
async fn read_back(
    url: &str,
    queries: Vec<(String, Value)>,
    timeout: Duration,
) -> Vec<(QueryStatus, Vec<Event>)> {
    let mut session = match ws::connect(url, timeout).await {
        Ok((session, _)) => session,
        Err(error) => {
            return queries
                .iter()
                .map(|_| (QueryStatus::NotAttempted(error.clone()), Vec::new()))
                .collect();
        }
    };
    let mut results = Vec::with_capacity(queries.len());
    for (sub_id, filter) in queries {
        let outcome = session.req(&sub_id, filter, timeout).await;
        results.push((outcome.status, outcome.events));
    }
    session.close().await;
    results
}

fn event_test(
    publish: PublishOutcome,
    event: &Event,
    readback: (QueryStatus, Vec<Event>),
) -> EventTest {
    let (query_status, returned) = readback;
    let retrieved = returned.iter().any(|candidate| candidate.id == event.id);
    EventTest {
        readback: ReadbackReport {
            state: readback_state(publish.ack, retrieved),
            query_status,
            returned_ids: returned.iter().map(|e| e.id.to_hex()).collect(),
        },
        publish,
    }
}

fn not_tested(note: &str) -> ReplacementReport {
    ReplacementReport {
        state: ReplacementState::NotTested,
        second: None,
        query_status: None,
        returned: Vec::new(),
        note: Some(note.to_string()),
    }
}

fn replacement_report(
    second_publish: PublishOutcome,
    query_status: QueryStatus,
    returned: &[Event],
    events: &TestEvents,
) -> ReplacementReport {
    let revisions: Vec<ReturnedRevision> = returned
        .iter()
        .map(|event| ReturnedRevision {
            id: event.id.to_hex(),
            created_at: event.created_at.as_secs(),
            revision: if event.id == events.first.id {
                "first"
            } else if event.id == events.second.id {
                "second"
            } else {
                "other"
            },
        })
        .collect();
    let has_first = returned.iter().any(|e| e.id == events.first.id);
    let has_second = returned.iter().any(|e| e.id == events.second.id);
    let verified = query_status.is_completed() && has_second && !has_first;
    let note = match (has_first, has_second) {
        _ if verified => None,
        _ if second_publish.ack == AckStatus::Rejected => Some(format!(
            "second revision rejected: {}",
            second_publish.message
        )),
        (true, true) => Some("both revisions returned".to_string()),
        (true, false) => Some("only the older revision returned".to_string()),
        (false, false) => Some(format!("no revision returned ({})", query_status.label())),
        (false, true) => Some(format!("query did not complete ({})", query_status.label())),
    };
    ReplacementReport {
        state: if verified {
            ReplacementState::ReplacementVerified
        } else {
            ReplacementState::ReplacementNotVerified
        },
        second: Some(second_publish),
        query_status: Some(query_status),
        returned: revisions,
        note,
    }
}

async fn publication_phase(url: &str, config: &ProbeConfig, keys: &Keys) -> PublicationReport {
    let pubkey = keys.public_key();
    let d = format!("adp-relay-probe-{}", Uuid::new_v4());
    let address = format!("{LISTING_KIND}:{}:{d}", pubkey.to_hex());
    let mut report = PublicationReport {
        test_pubkey: npub(&pubkey),
        d_tag: d.clone(),
        address: address.clone(),
        error: None,
        addressable: None,
        regular: None,
        replacement: not_tested("first revision was not published"),
        deletion: None,
    };
    let events = match build_test_events(keys, &d, Timestamp::now().as_secs()) {
        Ok(events) => events,
        Err(error) => {
            report.error = Some(format!("could not build test events: {error}"));
            return report;
        }
    };
    let timeout = config.timeout;
    let mut session: Option<RelaySession> = None;

    let first_publish = publish_on(&mut session, url, &events.first, timeout).await;
    let regular_publish = publish_on(&mut session, url, &events.regular, timeout).await;
    tokio::time::sleep(config.readback_delay).await;
    let mut readbacks = read_back(
        url,
        vec![
            (
                "probe-readback-1".into(),
                json!({ "ids": [events.first.id.to_hex()] }),
            ),
            (
                "probe-readback-2".into(),
                json!({ "ids": [events.regular.id.to_hex()] }),
            ),
        ],
        timeout,
    )
    .await
    .into_iter();
    let missing = || (QueryStatus::NotAttempted("no result".into()), Vec::new());
    let addressable = event_test(
        first_publish,
        &events.first,
        readbacks.next().unwrap_or_else(missing),
    );
    let regular = event_test(
        regular_publish,
        &events.regular,
        readbacks.next().unwrap_or_else(missing),
    );

    let mut deletion_ids = vec![events.first.id.to_hex(), events.regular.id.to_hex()];
    let first_retrievable =
        addressable.readback.state == ReadbackState::RetrievableAfterPublication;
    report.replacement = if first_retrievable {
        let second_publish = publish_on(&mut session, url, &events.second, timeout).await;
        deletion_ids.push(events.second.id.to_hex());
        tokio::time::sleep(config.readback_delay).await;
        let filter = json!({
            "kinds": [LISTING_KIND],
            "authors": [pubkey.to_hex()],
            "#d": [d],
            "limit": QUERY_LIMIT,
        });
        let (status, returned) = read_back(url, vec![("probe-replace".into(), filter)], timeout)
            .await
            .into_iter()
            .next()
            .unwrap_or_else(missing);
        replacement_report(second_publish, status, &returned, &events)
    } else {
        not_tested("first revision was not retrievable; replacement not attempted")
    };
    report.addressable = Some(addressable);
    report.regular = Some(regular);

    report.deletion = Some(match deletion_event(keys, &deletion_ids, &address) {
        Ok(deletion) => publish_on(&mut session, url, &deletion, timeout).await,
        Err(error) => PublishOutcome {
            event_id: String::new(),
            kind: DELETION_KIND,
            ack: AckStatus::NoAck,
            prefix: classify_prefix(""),
            message: format!("could not build deletion: {error}"),
            latency_ms: 0,
        },
    });
    if let Some(session) = session.take() {
        session.close().await;
    }
    report
}

// ---------------------------------------------------------------------------
// NIP-66
// ---------------------------------------------------------------------------

fn nip66_observation(monitor: &str, event: &Event) -> Option<Nip66Observation> {
    if event.kind.as_u16() != NIP66_KIND {
        return None;
    }
    let d = tag_values(event, "d").next()?.to_string();
    let collect = |name: &str| {
        tag_values(event, name)
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let (rejected, accepted): (Vec<String>, Vec<String>) =
        collect("k").into_iter().partition(|k| k.starts_with('!'));
    Some(Nip66Observation {
        monitor_relay: monitor.to_string(),
        monitor_pubkey: event.pubkey.to_hex(),
        event_id: event.id.to_hex(),
        d,
        created_at: event.created_at.as_secs(),
        accepted_kinds: accepted,
        rejected_kinds: rejected
            .into_iter()
            .map(|k| k.trim_start_matches('!').to_string())
            .collect(),
        requirements: collect("R"),
        network: collect("N"),
        relay_types: collect("T"),
    })
}

async fn query_monitor(
    monitor: &str,
    d_values: &[String],
    timeout: Duration,
) -> Vec<Nip66Observation> {
    let Ok((mut session, _)) = ws::connect(monitor, timeout).await else {
        return Vec::new();
    };
    let limit = (d_values.len() * NIP66_LIMIT_PER_D).min(NIP66_LIMIT_MAX);
    let filter = json!({ "kinds": [NIP66_KIND], "#d": d_values, "limit": limit });
    let outcome = session.req("probe-nip66", filter, timeout).await;
    session.close().await;
    outcome
        .events
        .iter()
        .filter_map(|event| nip66_observation(monitor, event))
        .collect()
}

/// Queries NIP-66 monitors for kind 30166 events about the probed relays
/// (`d` with and without a trailing slash).
pub async fn query_monitors(
    monitors: &[String],
    probed: &[String],
    timeout: Duration,
) -> Vec<Nip66Observation> {
    let mut d_values: Vec<String> = Vec::new();
    for url in probed {
        let base = url.trim().trim_end_matches('/');
        for candidate in [base.to_string(), format!("{base}/")] {
            if !d_values.contains(&candidate) {
                d_values.push(candidate);
            }
        }
    }
    join_all(
        monitors
            .iter()
            .map(|monitor| query_monitor(monitor, &d_values, timeout)),
    )
    .await
    .into_iter()
    .flatten()
    .collect()
}

// ---------------------------------------------------------------------------
// Capability derivation and assembly
// ---------------------------------------------------------------------------

fn evidence(test: &EventTest) -> PublicationEvidence {
    PublicationEvidence {
        ack: test.publish.ack,
        ack_message: test.publish.message.clone(),
        readback: test.readback.state,
        readback_query: test.readback.query_status.clone(),
    }
}

fn capabilities(
    config: &ProbeConfig,
    queries: &QueryPhase,
    publication: Option<&PublicationReport>,
) -> BTreeMap<u16, Capability> {
    let mut kinds = config.kinds.clone();
    if publication.is_some() {
        for kind in [LISTING_KIND, FULFILLMENT_KIND] {
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
    }
    kinds
        .into_iter()
        .map(|kind| {
            let query = queries
                .kinds
                .iter()
                .find(|q| q.kind == kind)
                .map(|q| &q.status);
            let test = publication.and_then(|p| match kind {
                LISTING_KIND => p.addressable.as_ref(),
                FULFILLMENT_KIND => p.regular.as_ref(),
                _ => None,
            });
            let evidence = test.map(evidence);
            let capability = derive_capability(queries.connect.reachable, query, evidence.as_ref());
            (kind, capability)
        })
        .collect()
}

fn capability_sources(
    nip11: &Nip11Report,
    nip66: &[Nip66Observation],
    queries: &QueryPhase,
    publication: Option<&PublicationReport>,
) -> Vec<String> {
    let mut sources = Vec::new();
    if nip11.status == Nip11Status::Ok {
        sources.push("nip11".to_string());
    }
    if !nip66.is_empty() {
        sources.push("nip66".to_string());
    }
    if queries.connect.reachable {
        sources.push("query".to_string());
    }
    if publication.is_some() {
        sources.push("publication".to_string());
    }
    if sources.is_empty() {
        sources.push("none".to_string());
    }
    sources
}

/// Probes one relay: NIP-11 and queries concurrently, then the opt-in
/// publication test.
pub async fn probe_relay(
    url: &str,
    config: &ProbeConfig,
    http: &reqwest::Client,
    nip66: Vec<Nip66Observation>,
) -> RelayReport {
    let (nip11, queries) = tokio::join!(
        nip11::fetch(http, url, config.timeout),
        query_phase(url, config)
    );
    let publication = match (&config.publish, queries.connect.reachable) {
        (Some(keys), true) => Some(publication_phase(url, config, keys).await),
        _ => None,
    };
    let capabilities = capabilities(config, &queries, publication.as_ref());
    let capability_sources = capability_sources(&nip11, &nip66, &queries, publication.as_ref());
    RelayReport {
        url: url.to_string(),
        nip11,
        connect: queries.connect,
        kinds: queries.kinds,
        coordinates: queries.coordinates,
        publication,
        nip66,
        nip66_source: if config.monitor_relays.is_empty() {
            "none".to_string()
        } else {
            "monitors".to_string()
        },
        notices: queries.notices,
        auth_challenge: queries.auth_challenge,
        capability_sources,
        capabilities,
    }
}

/// Compares the newest revision of each coordinate across relays.
pub fn compare_coordinates(
    coordinates: &[Coordinate],
    relays: &[RelayReport],
) -> Vec<CoordinateComparison> {
    coordinates
        .iter()
        .map(|coordinate| {
            let address = coordinate.address();
            let entries: Vec<(&str, &CoordinateQueryReport)> = relays
                .iter()
                .filter_map(|relay| {
                    relay
                        .coordinates
                        .iter()
                        .find(|c| c.coordinate == address)
                        .map(|c| (relay.url.as_str(), c))
                })
                .collect();
            let max_created_at = entries
                .iter()
                .filter_map(|(_, c)| c.newest.as_ref().map(|r| r.created_at))
                .max();
            let ids_at_max: BTreeSet<&str> = entries
                .iter()
                .filter_map(|(_, c)| c.newest.as_ref())
                .filter(|r| Some(r.created_at) == max_created_at)
                .map(|r| r.id.as_str())
                .collect();
            let conflict = ids_at_max.len() > 1;
            let newest = max_created_at.and_then(|created_at| {
                ids_at_max.iter().next().map(|id| Revision {
                    created_at,
                    id: (*id).to_string(),
                })
            });
            let relay_states: Vec<CoordinateRelayState> = entries
                .iter()
                .map(|(url, c)| {
                    let state = match (&c.newest, c.status.is_completed()) {
                        (_, false) => format!("query_failed({})", c.status.label()),
                        (None, true) => "missing".to_string(),
                        (Some(rev), true) if Some(rev.created_at) < max_created_at => {
                            "stale".to_string()
                        }
                        (Some(_), true) if conflict => "conflict".to_string(),
                        (Some(_), true) => "current".to_string(),
                    };
                    CoordinateRelayState {
                        url: (*url).to_string(),
                        state,
                        query_status: c.status.clone(),
                        created_at: c.newest.as_ref().map(|r| r.created_at),
                        id: c.newest.as_ref().map(|r| r.id.clone()),
                    }
                })
                .collect();
            let divergent = relay_states
                .iter()
                .any(|s| s.state == "stale" || s.state == "missing");
            CoordinateComparison {
                coordinate: address,
                newest,
                conflict,
                conflicting_ids: if conflict {
                    ids_at_max.iter().map(|id| (*id).to_string()).collect()
                } else {
                    Vec::new()
                },
                divergent,
                relays: relay_states,
            }
        })
        .collect()
}

/// Probes all relays concurrently (sequential operations per relay).
pub async fn probe_all(urls: &[String], config: &ProbeConfig) -> anyhow::Result<ProbeReport> {
    let http = reqwest::Client::builder()
        .user_agent("adp-relay-probe")
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()?;
    let observations = if config.monitor_relays.is_empty() {
        Vec::new()
    } else {
        query_monitors(&config.monitor_relays, urls, config.timeout).await
    };
    let relays = join_all(urls.iter().map(|url| {
        let key = relay_key(url);
        let relay_observations = observations
            .iter()
            .filter(|obs| relay_key(&obs.d) == key)
            .cloned()
            .collect();
        probe_relay(url, config, &http, relay_observations)
    }))
    .await;
    let coordinate_comparison = compare_coordinates(&config.coordinates, &relays);
    Ok(ProbeReport {
        format: FORMAT,
        generated_at: Timestamp::now().to_human_datetime(),
        options: report_options(urls, config),
        relays,
        coordinate_comparison,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::render_markdown;

    #[test]
    fn default_sets_are_deduplicated() {
        let relays = default_relay_sets();
        assert_eq!(relays.len(), 7);
        assert!(relays.contains(&"wss://relay.damus.io".to_string()));
        assert!(relays.contains(&"wss://nostr.oxtr.dev".to_string()));
    }

    #[test]
    fn normalizes_and_dedups() {
        let relays = dedup_relays(["wss://Nos.lol/", "wss://nos.lol", "ws://127.0.0.1:7000"]);
        assert_eq!(
            relays.ok(),
            Some(vec![
                "wss://nos.lol".to_string(),
                "ws://127.0.0.1:7000".to_string()
            ])
        );
        assert!(normalize_relay_url("https://nos.lol").is_err());
    }

    #[test]
    fn parses_coordinates() {
        let keys = Keys::generate();
        let hex = keys.public_key().to_hex();
        let parsed = Coordinate::parse(&format!("30402:{hex}:game:with:colons"));
        let coordinate = parsed.ok();
        assert_eq!(
            coordinate.as_ref().map(|c| c.d.as_str()),
            Some("game:with:colons")
        );
        assert_eq!(
            coordinate.map(|c| c.address()),
            Some(format!("30402:{hex}:game:with:colons"))
        );
        assert!(Coordinate::parse("30402:nothex:d").is_err());
        assert!(Coordinate::parse(&format!("30402:{hex}")).is_err());
    }

    #[test]
    fn test_events_are_tagged() {
        let keys = Keys::generate();
        let events = build_test_events(&keys, "adp-relay-probe-x", 1_000);
        let Ok(events) = events else {
            panic!("events should build");
        };
        assert_eq!(events.second.created_at.as_secs(), 1_001);
        assert_eq!(tag_values(&events.first, "t").next(), Some(TEST_TAG));
        assert_eq!(tag_values(&events.first, "expiration").next(), Some("4600"));
        assert_eq!(tag_values(&events.regular, "t").next(), Some(TEST_TAG));
        assert_eq!(events.regular.kind.as_u16(), FULFILLMENT_KIND);
    }

    fn coordinate_entry(url: &str, coordinate: &str, newest: Option<(u64, &str)>) -> RelayReport {
        RelayReport {
            url: url.into(),
            nip11: Nip11Report::unknown("x"),
            connect: ConnectReport {
                reachable: true,
                latency_ms: Some(1),
                error: None,
            },
            kinds: Vec::new(),
            coordinates: vec![CoordinateQueryReport {
                coordinate: coordinate.into(),
                status: if newest.is_some() {
                    QueryStatus::CompletedWithEvents
                } else {
                    QueryStatus::CompletedEmpty
                },
                event_count: usize::from(newest.is_some()),
                newest: newest.map(|(created_at, id)| Revision {
                    created_at,
                    id: id.into(),
                }),
            }],
            publication: None,
            nip66: Vec::new(),
            nip66_source: "none".into(),
            notices: Vec::new(),
            auth_challenge: false,
            capability_sources: Vec::new(),
            capabilities: BTreeMap::new(),
        }
    }

    #[test]
    fn coordinate_comparison_marks_divergence_and_conflicts() {
        let keys = Keys::generate();
        let coordinate = Coordinate {
            kind: 30402,
            pubkey: keys.public_key(),
            d: "game".into(),
        };
        let address = coordinate.address();
        let relays = vec![
            coordinate_entry("wss://a", &address, Some((10, "bb"))),
            coordinate_entry("wss://b", &address, Some((9, "aa"))),
            coordinate_entry("wss://c", &address, None),
            coordinate_entry("wss://d", &address, Some((10, "aa"))),
        ];
        let comparison = compare_coordinates(std::slice::from_ref(&coordinate), &relays);
        let Some(first) = comparison.first() else {
            panic!("one comparison");
        };
        assert!(first.conflict);
        assert!(first.divergent);
        assert_eq!(
            first.conflicting_ids,
            vec!["aa".to_string(), "bb".to_string()]
        );
        let states: Vec<&str> = first.relays.iter().map(|r| r.state.as_str()).collect();
        assert_eq!(states, vec!["conflict", "stale", "missing", "conflict"]);
    }

    #[test]
    fn json_and_markdown_never_contain_secret_key() {
        let keys = Keys::generate();
        let secret_hex = keys.secret_key().to_secret_hex();
        let nsec = keys.secret_key().to_bech32().unwrap_or_default();
        let mut config = ProbeConfig::new(Duration::from_millis(100));
        config.publish = Some(keys.clone());
        let urls = vec!["wss://relay.example".to_string()];
        let report = ProbeReport {
            format: FORMAT,
            generated_at: "now".into(),
            options: report_options(&urls, &config),
            relays: Vec::new(),
            coordinate_comparison: Vec::new(),
        };
        let json = report.to_json().unwrap_or_default();
        let markdown = render_markdown(&report);
        assert!(json.contains(&npub(&keys.public_key())));
        for output in [&json, &markdown] {
            assert!(!output.contains(&secret_hex));
            assert!(!nsec.is_empty() && !output.contains(&nsec));
        }
    }
}
