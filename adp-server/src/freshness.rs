//! Relay evidence and the server's listing freshness policy (ADP-01
//! §Freshness-sensitive operations). See `docs/adr/0001-relay-evidence.md`.
//!
//! Gathering (`crate::relay`) records one [`RelayObservation`] per relay in a
//! query set fixed before querying: the operator's configured relays (trusted)
//! plus, when `ADP_PUBLISHER_RELAYS=enabled`, the publisher's declared NIP-65
//! write relays. This module only evaluates that evidence. It is kept
//! semantically identical to Arcadestr's `arcadestr_core::checkout_freshness`;
//! both run the shared fixtures in `tests/fixtures/relay-evidence/`.
//!
//! A listing is current only when:
//! 1. it is the newest valid revision among all candidates (NIP-01 ordering),
//!    with no other revision at the same `created_at`;
//! 2. at least `min_replica_operators` distinct operator groups from the query
//!    set completed (EOSE) and returned exactly that revision;
//! 3. at least one of those groups is a configured (trusted) relay;
//! 4. when the publisher declared write relays, at least one of their operator
//!    groups completed (an empty answer counts).
//!
//! Failing 2–4 is unavailable evidence (`503`), never a claim of staleness.
//! Nostr has no global consensus: this bounds how many independent operators
//! would have to withhold a newer revision; it does not prove there is none.
use nostr_sdk::prelude::{Event, EventId, Kind, PublicKey};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Hosts known to be served by one operator even when DNS answers differ.
pub const KNOWN_SHARED_OPERATORS: &[&[&str]] = &[&["nos.lol", "nostr.mom"]];

/// The protocol floor for this implementation; configuration may only raise it.
pub const MIN_REPLICA_OPERATORS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct RelayRoles {
    pub trusted: bool,
    pub publisher_write: bool,
}

impl RelayRoles {
    pub const TRUSTED: Self = Self {
        trusted: true,
        publisher_write: false,
    };
    pub const PUBLISHER: Self = Self {
        trusted: false,
        publisher_write: true,
    };

    pub fn is_evidence_source(self) -> bool {
        self.trusted || self.publisher_write
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum RelayOutcome {
    Completed,
    Unreachable,
    AuthRequired(String),
    Rejected(String),
    TimedOut,
    Disconnected,
    Failed(String),
}

impl RelayOutcome {
    pub fn is_completed(&self) -> bool {
        matches!(self, Self::Completed)
    }

    pub fn from_closed(message: &str) -> Self {
        if message.starts_with("auth-required:") {
            Self::AuthRequired(message.to_owned())
        } else {
            Self::Rejected(message.to_owned())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayObservation {
    pub url: String,
    pub operator: String,
    pub roles: RelayRoles,
    pub outcome: RelayOutcome,
    pub events: Vec<Event>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayEvidence {
    pub observations: Vec<RelayObservation>,
    /// Write relays the publisher declared, when a signed list was used.
    pub publisher_relays: Option<Vec<String>>,
}

impl RelayEvidence {
    pub fn all_events(&self) -> impl Iterator<Item = &Event> {
        self.observations.iter().flat_map(|o| o.events.iter())
    }

    /// Distinct operator groups among completed configured relays.
    pub fn completed_trusted_operators(&self) -> BTreeSet<&str> {
        self.observations
            .iter()
            .filter(|o| o.roles.trusted && o.outcome.is_completed())
            .map(|o| o.operator.as_str())
            .collect()
    }

    pub fn completed_publisher_operators(&self) -> BTreeSet<&str> {
        self.observations
            .iter()
            .filter(|o| o.roles.publisher_write && o.outcome.is_completed())
            .map(|o| o.operator.as_str())
            .collect()
    }

    /// Compact per-relay summary for logs and 503 diagnostics.
    pub fn summary(&self) -> Vec<RelaySummary> {
        self.observations
            .iter()
            .map(|o| RelaySummary {
                url: o.url.clone(),
                operator: o.operator.clone(),
                trusted: o.roles.trusted,
                publisher_write: o.roles.publisher_write,
                outcome: o.outcome.clone(),
                events: o.events.len(),
                elapsed_ms: o.elapsed_ms,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelaySummary {
    pub url: String,
    pub operator: String,
    pub trusted: bool,
    pub publisher_write: bool,
    pub outcome: RelayOutcome,
    pub events: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessPolicy {
    min_replica_operators: usize,
    min_trusted_replica_operators: usize,
}

impl FreshnessPolicy {
    pub const STANDARD: Self = Self {
        min_replica_operators: MIN_REPLICA_OPERATORS,
        min_trusted_replica_operators: 1,
    };

    /// Raises requirements only; values below the floor are ignored.
    pub fn tightened(self, min_replica_operators: usize) -> Self {
        Self {
            min_replica_operators: self.min_replica_operators.max(min_replica_operators),
            ..self
        }
    }

    pub fn min_replica_operators(&self) -> usize {
        self.min_replica_operators
    }
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        Self::STANDARD
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceShortfall {
    NoRelayAnswered { asked: usize },
    NoTrustedReplica,
    TooFewReplicas { operators: usize, required: usize },
    PublisherRelaysUnanswered { declared: usize },
    AbsenceUnconfirmed { operators: usize, required: usize },
}

impl std::fmt::Display for EvidenceShortfall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRelayAnswered { asked } => {
                write!(f, "none of the {asked} relays asked answered")
            }
            Self::NoTrustedReplica => {
                write!(f, "no configured relay holds the selected listing revision")
            }
            Self::TooFewReplicas {
                operators,
                required,
            } => write!(
                f,
                "{operators} independent relay operator(s) hold the listing revision, {required} required"
            ),
            Self::PublisherRelaysUnanswered { declared } => {
                write!(f, "none of the publisher's {declared} write relay(s) answered")
            }
            Self::AbsenceUnconfirmed {
                operators,
                required,
            } => write!(
                f,
                "listing not found, but only {operators} independent relay operator(s) answered ({required} required)"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListingFreshness {
    Current {
        event: Box<Event>,
        replica_operators: Vec<String>,
    },
    Unavailable(EvidenceShortfall),
    NotFound,
    Superseded {
        pinned: EventId,
        newer: EventId,
    },
    Conflicting {
        a: EventId,
        b: EventId,
    },
}

impl ListingFreshness {
    pub fn current(&self) -> Option<&Event> {
        match self {
            Self::Current { event, .. } => Some(event),
            _ => None,
        }
    }
}

fn is_revision_of(event: &Event, author: PublicKey, identifier: &str) -> bool {
    let mut identifiers = event
        .tags
        .iter()
        .filter(|tag| tag.as_slice().first().is_some_and(|name| name == "d"));
    let identifier_matches = identifiers
        .next()
        .filter(|tag| tag.as_slice().len() == 2)
        .and_then(|tag| tag.as_slice().get(1))
        .is_some_and(|value| value == identifier)
        && identifiers.next().is_none();
    event.kind == Kind::Custom(adp_core::listing::LISTING_KIND)
        && event.pubkey == author
        && identifier_matches
        && event.verify().is_ok()
}

fn newer_first(a: &Event, b: &Event) -> std::cmp::Ordering {
    b.created_at
        .cmp(&a.created_at)
        .then_with(|| a.id.cmp(&b.id))
}

/// Evaluates the listing `author`/`identifier` under `policy`. `pinned` is a
/// revision the caller expects (for example a submitted snapshot); `retained`
/// are revisions already accepted locally, used as a rollback floor.
pub fn evaluate_listing(
    author: PublicKey,
    identifier: &str,
    pinned: Option<EventId>,
    evidence: &RelayEvidence,
    retained: &[Event],
    policy: FreshnessPolicy,
) -> ListingFreshness {
    let mut candidates = evidence
        .all_events()
        .chain(retained)
        .filter(|e| is_revision_of(e, author, identifier))
        .collect::<Vec<_>>();
    candidates.sort_by(|a, b| newer_first(a, b));
    candidates.dedup_by(|a, b| a.id == b.id);

    let sources = evidence
        .observations
        .iter()
        .filter(|o| o.roles.is_evidence_source())
        .collect::<Vec<_>>();
    let declared = evidence
        .publisher_relays
        .as_ref()
        .map(Vec::len)
        .unwrap_or(0);
    let publisher_covered = declared == 0 || !evidence.completed_publisher_operators().is_empty();

    let Some(selected) = candidates.first().copied() else {
        let completed = sources
            .iter()
            .filter(|o| o.outcome.is_completed())
            .map(|o| o.operator.as_str())
            .collect::<BTreeSet<_>>();
        if completed.is_empty() {
            return ListingFreshness::Unavailable(EvidenceShortfall::NoRelayAnswered {
                asked: sources.len(),
            });
        }
        if completed.len() < policy.min_replica_operators
            || evidence.completed_trusted_operators().len() < policy.min_trusted_replica_operators
        {
            return ListingFreshness::Unavailable(EvidenceShortfall::AbsenceUnconfirmed {
                operators: completed.len(),
                required: policy.min_replica_operators,
            });
        }
        if !publisher_covered {
            return ListingFreshness::Unavailable(EvidenceShortfall::PublisherRelaysUnanswered {
                declared,
            });
        }
        return ListingFreshness::NotFound;
    };
    if let Some(rival) = candidates
        .iter()
        .skip(1)
        .find(|event| event.created_at == selected.created_at)
    {
        return ListingFreshness::Conflicting {
            a: selected.id,
            b: rival.id,
        };
    }
    if let Some(pinned) = pinned.filter(|pinned| *pinned != selected.id) {
        return ListingFreshness::Superseded {
            pinned,
            newer: selected.id,
        };
    }
    let replicas = sources
        .iter()
        .filter(|o| o.outcome.is_completed() && o.events.iter().any(|e| e.id == selected.id))
        .collect::<Vec<_>>();
    if replicas.is_empty() && !sources.iter().any(|o| o.outcome.is_completed()) {
        return ListingFreshness::Unavailable(EvidenceShortfall::NoRelayAnswered {
            asked: sources.len(),
        });
    }
    let trusted_replicas = replicas
        .iter()
        .filter(|o| o.roles.trusted)
        .map(|o| o.operator.as_str())
        .collect::<BTreeSet<_>>();
    if trusted_replicas.len() < policy.min_trusted_replica_operators {
        return ListingFreshness::Unavailable(EvidenceShortfall::NoTrustedReplica);
    }
    let replica_operators = replicas
        .iter()
        .map(|o| o.operator.clone())
        .collect::<BTreeSet<_>>();
    if replica_operators.len() < policy.min_replica_operators {
        return ListingFreshness::Unavailable(EvidenceShortfall::TooFewReplicas {
            operators: replica_operators.len(),
            required: policy.min_replica_operators,
        });
    }
    if !publisher_covered {
        return ListingFreshness::Unavailable(EvidenceShortfall::PublisherRelaysUnanswered {
            declared,
        });
    }
    ListingFreshness::Current {
        event: Box::new(selected.clone()),
        replica_operators: replica_operators.into_iter().collect(),
    }
}

/// Whether completed configured relays cover at least `required` distinct
/// operator groups. Used for collection lookups (negative evidence).
pub fn completed_operator_count(evidence: &RelayEvidence) -> usize {
    evidence.completed_trusted_operators().len()
}

pub fn relay_host(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn loopback_endpoint(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let loopback = match parsed.host()? {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(host) => host.eq_ignore_ascii_case("localhost"),
    };
    loopback.then(|| {
        format!(
            "{}:{}",
            parsed.host_str().unwrap_or_default(),
            parsed.port_or_known_default().unwrap_or_default()
        )
    })
}

fn site_of(host: &str) -> String {
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.parse::<IpAddr>().is_ok() {
        return unbracketed.to_owned();
    }
    let labels = host.split('.').collect::<Vec<_>>();
    if labels.len() <= 2 {
        host.to_owned()
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

/// Operator group per relay URL: URLs share a group when they share a
/// registrable domain, any non-loopback resolved address, or a known-operator
/// entry. Loopback relays (development only) are grouped per host and port.
/// Grouping only merges, so errors reduce counted sources, never inflate them.
pub fn group_operators(
    relays: &[(String, Vec<IpAddr>)],
    shared: &[&[&str]],
) -> BTreeMap<String, String> {
    let mut parent: Vec<usize> = (0..relays.len()).collect();
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    fn union(parent: &mut [usize], a: usize, b: usize) {
        let (ra, rb) = (find(parent, a), find(parent, b));
        if ra != rb {
            parent[ra.max(rb)] = ra.min(rb);
        }
    }
    let sites = relays
        .iter()
        .map(|(url, _)| {
            loopback_endpoint(url)
                .or_else(|| relay_host(url).map(|h| site_of(&h)))
                .unwrap_or(url.clone())
        })
        .collect::<Vec<_>>();
    let mut by_key: BTreeMap<String, usize> = BTreeMap::new();
    for (i, (url, addresses)) in relays.iter().enumerate() {
        let mut keys = vec![format!("site:{}", sites[i])];
        if loopback_endpoint(url).is_none() {
            keys.extend(
                addresses
                    .iter()
                    .filter(|ip| !ip.is_loopback())
                    .map(|ip| format!("ip:{ip}")),
            );
        }
        if let Some(host) = relay_host(url) {
            for (n, set) in shared.iter().enumerate() {
                if set
                    .iter()
                    .any(|h| host == *h || host.ends_with(&format!(".{h}")))
                {
                    keys.push(format!("shared:{n}"));
                }
            }
        }
        for key in keys {
            match by_key.get(&key) {
                Some(&j) => union(&mut parent, i, j),
                None => {
                    by_key.insert(key, i);
                }
            }
        }
    }
    let mut label: BTreeMap<usize, String> = BTreeMap::new();
    for (i, site) in sites.iter().enumerate() {
        let root = find(&mut parent, i);
        let entry = label.entry(root).or_insert_with(|| site.clone());
        if site < entry {
            *entry = site.clone();
        }
    }
    relays
        .iter()
        .enumerate()
        .map(|(i, (url, _))| {
            let root = find(&mut parent, i);
            (url.clone(), label[&root].clone())
        })
        .collect()
}

/// Resolved addresses of a relay host, for grouping only (never for dialing).
/// Failures resolve to nothing; grouping then uses domains and known operators.
pub async fn resolve_for_grouping(url: &str) -> Vec<IpAddr> {
    let Ok(parsed) = url::Url::parse(url) else {
        return Vec::new();
    };
    let Some(host) = parsed.host_str() else {
        return Vec::new();
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let lookup = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await;
    let mut ips = match lookup {
        Ok(Ok(found)) => found.map(|a| a.ip()).collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    ips.sort();
    ips.dedup();
    ips
}
