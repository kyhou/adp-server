//! Shared relay-evidence conformance fixtures (also run by Arcadestr's
//! `core/tests/relay_evidence_conformance.rs`). The JSON files must stay
//! byte-identical across both repositories.

use adp_server::freshness::{
    evaluate_listing, group_operators, FreshnessPolicy, ListingFreshness, RelayEvidence,
    RelayObservation, RelayOutcome, RelayRoles, KNOWN_SHARED_OPERATORS,
};
use nostr_sdk::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};
use serde_json::Value;
use std::collections::BTreeMap;

const LISTING: &str = include_str!("fixtures/relay-evidence/listing-freshness.json");
const GROUPING: &str = include_str!("fixtures/relay-evidence/operator-grouping.json");

fn outcome(name: &str) -> RelayOutcome {
    match name {
        "completed" => RelayOutcome::Completed,
        "unreachable" => RelayOutcome::Unreachable,
        "auth_required" => RelayOutcome::AuthRequired("auth-required: fixture".into()),
        "rejected" => RelayOutcome::Rejected("restricted: fixture".into()),
        "timed_out" => RelayOutcome::TimedOut,
        "disconnected" => RelayOutcome::Disconnected,
        "failed" => RelayOutcome::Failed("fixture".into()),
        other => panic!("unknown outcome {other}"),
    }
}

fn shortfall_name(freshness: &ListingFreshness) -> String {
    match freshness {
        ListingFreshness::Unavailable(shortfall) => serde_json::to_value(shortfall)
            .expect("serializable")["kind"]
            .as_str()
            .expect("tagged")
            .to_owned(),
        other => panic!("expected unavailable, got {other:?}"),
    }
}

#[test]
fn listing_freshness_conformance() {
    let fixture: Value = serde_json::from_str(LISTING).expect("fixture JSON");
    assert_eq!(fixture["policy"]["min_replica_operators"], 2);
    assert_eq!(fixture["policy"]["min_trusted_replica_operators"], 1);
    let policy = FreshnessPolicy::STANDARD;
    let keys = Keys::generate();
    let revisions: BTreeMap<String, Event> = fixture["revisions"]
        .as_object()
        .expect("revisions")
        .iter()
        .map(|(label, spec)| {
            let event = EventBuilder::new(Kind::Custom(30402), "")
                .tags([
                    Tag::parse(["d", "game"]).expect("d"),
                    Tag::parse(["price", spec["price"].as_str().expect("price"), "SAT"])
                        .expect("price"),
                ])
                .custom_created_at(Timestamp::from(
                    spec["created_at"].as_u64().expect("created_at"),
                ))
                .sign_with_keys(&keys)
                .expect("revision");
            (label.clone(), event)
        })
        .collect();
    let labels = |value: &Value| -> Vec<Event> {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|label| revisions[label.as_str().expect("label")].clone())
                    .collect()
            })
            .unwrap_or_default()
    };
    let cases = fixture["cases"].as_array().expect("cases");
    assert!(cases.len() >= 20, "fixture lost cases");
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let evidence = RelayEvidence {
            observations: case["relays"]
                .as_array()
                .expect("relays")
                .iter()
                .map(|relay| RelayObservation {
                    url: relay["url"].as_str().expect("url").into(),
                    operator: relay["operator"].as_str().expect("operator").into(),
                    roles: RelayRoles {
                        trusted: relay["trusted"].as_bool().unwrap_or(false),
                        publisher_write: relay["publisher_write"].as_bool().unwrap_or(false),
                    },
                    outcome: outcome(relay["outcome"].as_str().expect("outcome")),
                    events: labels(&relay["events"]),
                    elapsed_ms: 0,
                })
                .collect(),
            publisher_relays: case["publisher_relays"].as_array().map(|relays| {
                relays
                    .iter()
                    .map(|url| url.as_str().expect("url").to_owned())
                    .collect()
            }),
        };
        let pinned = case["pinned"].as_str().map(|label| revisions[label].id);
        let retained = labels(&case["retained"]);
        let result = evaluate_listing(
            keys.public_key(),
            "game",
            pinned,
            &evidence,
            &retained,
            policy,
        );
        let expect = &case["expect"];
        match expect["result"].as_str().expect("result") {
            "current" => {
                let event = result
                    .current()
                    .unwrap_or_else(|| panic!("{name}: expected current, got {result:?}"));
                assert_eq!(
                    event.id,
                    revisions[expect["revision"].as_str().expect("revision")].id,
                    "{name}"
                );
            }
            "superseded" => match result {
                ListingFreshness::Superseded { newer, .. } => assert_eq!(
                    newer,
                    revisions[expect["revision"].as_str().expect("revision")].id,
                    "{name}"
                ),
                other => panic!("{name}: expected superseded, got {other:?}"),
            },
            "conflicting" => assert!(
                matches!(result, ListingFreshness::Conflicting { .. }),
                "{name}: {result:?}"
            ),
            "not_found" => assert_eq!(result, ListingFreshness::NotFound, "{name}"),
            "unavailable" => assert_eq!(
                shortfall_name(&result),
                expect["shortfall"].as_str().expect("shortfall"),
                "{name}"
            ),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}

#[test]
fn operator_grouping_conformance() {
    let fixture: Value = serde_json::from_str(GROUPING).expect("fixture JSON");
    for case in fixture["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let relays = case["relays"]
            .as_array()
            .expect("relays")
            .iter()
            .map(|relay| {
                (
                    relay["url"].as_str().expect("url").to_owned(),
                    relay["addresses"]
                        .as_array()
                        .expect("addresses")
                        .iter()
                        .map(|ip| ip.as_str().expect("ip").parse().expect("ip address"))
                        .collect(),
                )
            })
            .collect::<Vec<_>>();
        let groups = group_operators(&relays, KNOWN_SHARED_OPERATORS);
        for pair in case["same"].as_array().expect("same") {
            let (a, b) = (pair[0].as_str().expect("a"), pair[1].as_str().expect("b"));
            assert_eq!(
                groups[a], groups[b],
                "{name}: {a} and {b} share an operator"
            );
        }
        for pair in case["different"].as_array().expect("different") {
            let (a, b) = (pair[0].as_str().expect("a"), pair[1].as_str().expect("b"));
            assert_ne!(groups[a], groups[b], "{name}: {a} and {b} are independent");
        }
    }
}

/// The fixtures are byte-identical to Arcadestr's copies when that repository
/// is checked out next to this one; skipped otherwise.
#[test]
fn fixtures_match_the_arcadestr_copies_when_available() {
    let here = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/relay-evidence");
    let there = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../Arcadestr/core/tests/fixtures/relay-evidence"
    );
    if !std::path::Path::new(there).exists() {
        return;
    }
    for name in ["listing-freshness.json", "operator-grouping.json"] {
        let ours = std::fs::read(format!("{here}/{name}")).expect("fixture");
        let theirs = std::fs::read(format!("{there}/{name}")).expect("Arcadestr fixture");
        assert_eq!(ours, theirs, "{name} differs from Arcadestr's copy");
    }
}
