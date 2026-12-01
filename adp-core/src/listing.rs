use nostr::{Event, EventId, PublicKey, RelayUrl};

use crate::canonical_hex::{canonical_event_id, canonical_public_key, is_canonical_sha256};
use crate::error::AdpError;

pub const LISTING_KIND: u16 = 30402;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcquisitionPolicy {
    Gated,
    Public,
    TimedAccess { starts: u64, ends: u64 },
    Invalid,
}

impl AcquisitionPolicy {
    pub fn allows_at(&self, now: u64) -> bool {
        match self {
            Self::Public => true,
            Self::TimedAccess { starts, ends } => *starts <= now && now < *ends,
            Self::Gated | Self::Invalid => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignPointer {
    pub root_event_id: EventId,
    pub relay_hint: Option<RelayUrl>,
}

/// A single valid `fulfillment_authorization` listing entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FulfillmentAuthorization {
    pub root_event_id: EventId,
    pub fulfillment_pubkey: PublicKey,
    pub relay_hint: Option<RelayUrl>,
}

/// One valid `artifact` tag as interpreted by a server.
///
/// Servers store and serve artifacts by digest; they do not interpret package
/// formats, targets, or launch metadata (ADP-01 §Artifacts and Launch Profiles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingArtifact {
    pub id: String,
    /// Canonical lowercase SHA-256.
    pub digest: String,
}

/// A listing-level artifact defect that removes the fulfillment tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactSetDefect {
    /// Two `artifact` tags claim the same syntactically valid artifact ID.
    DuplicateArtifactId(String),
    /// Two valid artifacts declare the same digest.
    DuplicateDigest(String),
}

/// `[a-z0-9][a-z0-9_-]{0,63}`, shared by artifact and launch profile IDs.
pub fn is_valid_artifact_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes[1..]
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Parsed view of a `kind:30402` NIP-99 listing, extended with ADP-01's
/// `server`, `artifact`, `version`, `platform`, and authorization tags.
#[derive(Debug, Clone)]
pub struct AdpListing {
    pub event: Event,
    pub developer_pubkey: PublicKey,
    pub d_tag: String,
    pub servers: Vec<String>,
    /// Exact immutable kind:1032 roots accepted by this signed listing.
    pub accepted_terms: Vec<crate::settlement::AcceptedTermsRef>,
    pub malformed_accepted_terms: usize,
    /// Valid artifacts in signed order. Empty when `artifact_set_defect` is set.
    pub artifacts: Vec<ListingArtifact>,
    /// Number of individually invalid `artifact` tags (ignored, not fatal).
    pub malformed_artifacts: usize,
    /// An ambiguity that removes every artifact from the fulfillment tier.
    pub artifact_set_defect: Option<ArtifactSetDefect>,
    pub version: Option<String>,
    pub price: Option<(String, String)>,
    pub lud16: Option<String>,
    pub platforms: Vec<String>,
    pub fulfillment_authorizations: Vec<FulfillmentAuthorization>,
    /// Number of `fulfillment_authorization` tags that could not be interpreted.
    /// Invalid entries never authorize an operation, but do not poison independent entries.
    pub malformed_fulfillment_authorizations: usize,
    /// Raw malformed entries retained for diagnostics without interpreting legacy shapes.
    pub malformed_fulfillment_authorization_tags: Vec<Vec<String>>,
    pub acquisition_policy: AcquisitionPolicy,
    pub campaign_pointers: Vec<CampaignPointer>,
}

impl AdpListing {
    /// Parses tags out of a signed `kind:30402` event. Does NOT verify the event's
    /// signature — callers MUST call `event.verify()` (or already have verified it,
    /// e.g. because it was fetched directly from a relay) before trusting this data
    /// for any authorization decision.
    pub fn from_event(event: Event) -> Result<Self, AdpError> {
        if event.kind.as_u16() != LISTING_KIND {
            return Err(AdpError::MissingTag("kind:30402"));
        }

        let developer_pubkey = event.pubkey;
        let mut d_tag: Option<String> = None;
        let mut d_tag_count = 0;
        let mut servers = Vec::new();
        let mut accepted_terms = Vec::new();
        let mut malformed_accepted_terms = 0;
        let mut artifact_tags = Vec::new();
        let mut version = None;
        let mut price = None;
        let mut lud16 = None;
        let mut platforms = Vec::new();
        let mut fulfillment_authorizations = Vec::new();
        let mut malformed_fulfillment_authorizations = 0;
        let mut malformed_fulfillment_authorization_tags = Vec::new();
        let mut acquisition_policy = AcquisitionPolicy::Gated;
        let mut acquisition_seen = false;
        let mut campaign_pointers = Vec::new();

        for t in event.tags.iter() {
            let v = t.clone().to_vec();
            match v.first().map(|s| s.as_str()) {
                Some("d") => {
                    d_tag_count += 1;
                    d_tag = match v.as_slice() {
                        [tag, value] if tag == "d" => Some(value.clone()),
                        _ => None,
                    };
                }
                Some("server") => {
                    if let Some(url) = v.get(1) {
                        servers.push(url.clone());
                    }
                }
                Some("adp_terms") => match v.as_slice() {
                    [_, operator_pubkey, terms_event_id]
                        if canonical_public_key(operator_pubkey).is_some()
                            && canonical_event_id(terms_event_id).is_some() =>
                    {
                        accepted_terms.push(crate::settlement::AcceptedTermsRef {
                            operator_pubkey: operator_pubkey.clone(),
                            terms_event_id: terms_event_id.clone(),
                        });
                    }
                    _ => malformed_accepted_terms += 1,
                },
                Some("artifact") => artifact_tags.push(v),
                Some("version") => version = v.get(1).cloned(),
                Some("price") => {
                    if let (Some(amount), Some(currency)) = (v.get(1), v.get(2)) {
                        price = Some((amount.clone(), currency.clone()));
                    }
                }
                Some("lud16") => lud16 = v.get(1).cloned(),
                Some("platform") => {
                    if let Some(p) = v.get(1) {
                        platforms.push(p.clone());
                    }
                }
                Some("acquisition") => {
                    if acquisition_seen {
                        acquisition_policy = AcquisitionPolicy::Invalid;
                        continue;
                    }
                    acquisition_seen = true;
                    acquisition_policy = match v.as_slice() {
                        [tag, policy] if tag == "acquisition" && policy == "public" => {
                            AcquisitionPolicy::Public
                        }
                        [tag, policy, starts, ends]
                            if tag == "acquisition" && policy == "timed-access" =>
                        {
                            match (starts.parse::<u64>(), ends.parse::<u64>()) {
                                (Ok(starts), Ok(ends)) if starts < ends => {
                                    AcquisitionPolicy::TimedAccess { starts, ends }
                                }
                                _ => AcquisitionPolicy::Invalid,
                            }
                        }
                        _ => AcquisitionPolicy::Invalid,
                    };
                }
                Some("campaign") if matches!(v.len(), 2 | 3) => {
                    if let Some(root_event_id) = v.get(1).and_then(|id| canonical_event_id(id)) {
                        let relay_hint = v.get(2).and_then(|hint| {
                            hint.starts_with("wss://")
                                .then(|| hint.parse::<RelayUrl>().ok())
                                .flatten()
                        });
                        campaign_pointers.push(CampaignPointer {
                            root_event_id,
                            relay_hint,
                        });
                    }
                }
                Some("fulfillment_authorization") => {
                    let parsed = match v.as_slice() {
                        [_, root_id, pubkey] => canonical_event_id(root_id)
                            .zip(canonical_public_key(pubkey))
                            .map(
                                |(root_event_id, fulfillment_pubkey)| FulfillmentAuthorization {
                                    root_event_id,
                                    fulfillment_pubkey,
                                    relay_hint: None,
                                },
                            ),
                        [_, root_id, pubkey, relay_hint] if !relay_hint.is_empty() => {
                            canonical_event_id(root_id)
                                .zip(canonical_public_key(pubkey))
                                .zip(relay_hint.parse::<RelayUrl>().ok())
                                .map(|((root_event_id, fulfillment_pubkey), relay_hint)| {
                                    FulfillmentAuthorization {
                                        root_event_id,
                                        fulfillment_pubkey,
                                        relay_hint: Some(relay_hint),
                                    }
                                })
                        }
                        _ => None,
                    };
                    if let Some(authorization) = parsed {
                        fulfillment_authorizations.push(authorization);
                    } else {
                        malformed_fulfillment_authorizations += 1;
                        malformed_fulfillment_authorization_tags.push(v);
                    }
                }
                _ => {}
            }
        }

        if d_tag_count != 1 {
            return Err(AdpError::MissingTag("d"));
        }
        let d_tag = d_tag.ok_or(AdpError::MissingTag("d"))?;
        let (artifacts, malformed_artifacts, artifact_set_defect) = parse_artifacts(&artifact_tags);

        Ok(Self {
            event,
            developer_pubkey,
            d_tag,
            servers,
            accepted_terms,
            malformed_accepted_terms,
            artifacts,
            malformed_artifacts,
            artifact_set_defect,
            version,
            price,
            lud16,
            platforms,
            fulfillment_authorizations,
            malformed_fulfillment_authorizations,
            malformed_fulfillment_authorization_tags,
            acquisition_policy,
            campaign_pointers,
        })
    }

    /// The stable `30402:<developer-pubkey>:<d-tag>` game coordinate.
    pub fn coordinate(&self) -> String {
        format!(
            "{}:{}:{}",
            LISTING_KIND,
            self.developer_pubkey.to_hex(),
            self.d_tag
        )
    }

    /// Whether `digest` is declared by a valid artifact of an unambiguous set.
    /// Only declared digests may be uploaded or served for this coordinate.
    pub fn declares_artifact_digest(&self, digest: &str) -> bool {
        self.artifact_set_defect.is_none()
            && self
                .artifacts
                .iter()
                .any(|artifact| artifact.digest == digest)
    }

    /// Whether `server_url` is named as an authorized distributor in this listing's
    /// `server` tags. This is the *distribution authorization* check — independent
    /// of ownership proof. See ADP-01.md "Trust Model".
    pub fn distributes_via(&self, server_url: &str) -> bool {
        let normalize = |s: &str| s.trim_end_matches('/').to_string();
        let target = normalize(server_url);
        self.servers.iter().any(|s| normalize(s) == target)
    }
}

/// ADP-01 §The `artifact` tag: `["artifact", id, sha256, format, target...]`.
/// Invalid tags are ignored; duplicate valid IDs (even when one occurrence is
/// otherwise invalid) or duplicate digests make the whole set ambiguous.
/// A non-canonical digest is rejected, never normalized.
fn parse_artifacts(
    tags: &[Vec<String>],
) -> (Vec<ListingArtifact>, usize, Option<ArtifactSetDefect>) {
    let mut seen_ids = Vec::<&str>::new();
    for id in tags
        .iter()
        .filter_map(|tag| tag.get(1))
        .filter(|id| is_valid_artifact_id(id))
    {
        if seen_ids.contains(&id.as_str()) {
            return (
                Vec::new(),
                0,
                Some(ArtifactSetDefect::DuplicateArtifactId(id.clone())),
            );
        }
        seen_ids.push(id);
    }
    let mut artifacts = Vec::<ListingArtifact>::new();
    let mut malformed = 0;
    for tag in tags {
        match tag.as_slice() {
            [_, id, digest, _format, _first_target, ..]
                if is_valid_artifact_id(id) && is_canonical_sha256(digest) =>
            {
                if artifacts.iter().any(|artifact| &artifact.digest == digest) {
                    return (
                        Vec::new(),
                        malformed,
                        Some(ArtifactSetDefect::DuplicateDigest(digest.clone())),
                    );
                }
                artifacts.push(ListingArtifact {
                    id: id.clone(),
                    digest: digest.clone(),
                });
            }
            _ => malformed += 1,
        }
    }
    (artifacts, malformed, None)
}

#[cfg(test)]
mod artifact_tests {
    use nostr::{EventBuilder, Keys, Kind, Tag};

    use super::*;

    fn listing(tags: &[&[&str]]) -> AdpListing {
        let mut all = vec![Tag::parse(["d", "game"]).expect("d")];
        all.extend(
            tags.iter()
                .map(|values| Tag::parse(values.to_vec()).expect("tag")),
        );
        let event = EventBuilder::new(Kind::Custom(LISTING_KIND), "")
            .tags(all)
            .sign_with_keys(&Keys::generate())
            .expect("signs");
        AdpListing::from_event(event).expect("parses")
    }

    #[test]
    fn declares_each_valid_artifact_digest() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let parsed = listing(&[
            &["artifact", "win", &a, "zip", "windows-x86_64"],
            &["artifact", "linux", &b, "tar.zst", "linux-x86_64"],
        ]);
        assert!(parsed.declares_artifact_digest(&a));
        assert!(parsed.declares_artifact_digest(&b));
        assert!(!parsed.declares_artifact_digest(&"c".repeat(64)));
        assert_eq!(parsed.artifacts.len(), 2);
    }

    #[test]
    fn malformed_artifacts_are_ignored_without_poisoning_siblings() {
        let a = "a".repeat(64);
        let parsed = listing(&[
            &["artifact", "win", &a, "zip", "windows-x86_64"],
            &["artifact", "upper", &"A".repeat(64), "zip", "linux-x86_64"],
            &["artifact", "Bad", &"b".repeat(64), "zip", "linux-x86_64"],
            &["artifact", "short", &"c".repeat(64), "zip"],
        ]);
        assert!(parsed.declares_artifact_digest(&a));
        assert!(!parsed.declares_artifact_digest(&"A".repeat(64)));
        assert!(!parsed.declares_artifact_digest(&"c".repeat(64)));
        assert_eq!(parsed.malformed_artifacts, 3);
    }

    #[test]
    fn ambiguous_sets_declare_nothing() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let duplicate_id = listing(&[
            &["artifact", "win", &a, "zip", "windows-x86_64"],
            &["artifact", "win", "not-hex", "zip", "linux-x86_64"],
        ]);
        assert_eq!(
            duplicate_id.artifact_set_defect,
            Some(ArtifactSetDefect::DuplicateArtifactId("win".into()))
        );
        assert!(!duplicate_id.declares_artifact_digest(&a));

        let duplicate_digest = listing(&[
            &["artifact", "win", &b, "zip", "windows-x86_64"],
            &["artifact", "linux", &b, "zip", "linux-x86_64"],
        ]);
        assert_eq!(
            duplicate_digest.artifact_set_defect,
            Some(ArtifactSetDefect::DuplicateDigest(b.clone()))
        );
        assert!(!duplicate_digest.declares_artifact_digest(&b));
    }

    #[test]
    fn legacy_file_hash_declares_no_artifact() {
        let a = "a".repeat(64);
        let parsed = listing(&[&["file_hash", &a], &["package", "zip"]]);
        assert!(parsed.artifacts.is_empty());
        assert!(!parsed.declares_artifact_digest(&a));
    }
}
