# ADR 0001: Replica-based relay evidence (server)

- Status: accepted (2026-12-08)
- Joint decision with the Arcadestr client, whose
  `docs/adr/0001-relay-evidence.md` holds the full audit, threat model and
  alternatives matrix. This record covers what is specific to this server.

## Context

Before this change the server's freshness policy (`MIN_SUCCESSFUL_RELAYS = 2`)
counted configured relays that answered with EOSE, whether or not they held
the listing, and its default `ADP_RELAYS` contained exactly two relays
(`relay.damus.io`, `nos.lol`). Any outage of either made every
freshness-sensitive route return `503`. Publisher NIP-65 relays could reveal a
newer listing but never counted. Events from relays that did not reach EOSE
were discarded, so a newer revision delivered just before a timeout was lost.
Two URLs for one host counted twice.

ADP-01 §Relay availability requires a *documented* freshness policy and leaves
the threshold to implementations.

## Decision

`src/freshness.rs` implements the policy shared with Arcadestr and is checked
against the same fixtures (`tests/fixtures/relay-evidence/`):

1. Evidence: one observation per configured relay (trusted) and, with
   `ADP_PUBLISHER_RELAYS=enabled`, per declared publisher write relay
   (publisher role, reached only through the outbound relay policy). Each
   observation records the outcome (EOSE, CLOSED reason, auth, timeout,
   disconnect), the events delivered, and latency.
2. Operator groups: relays are grouped by host, registrable domain, resolved
   address and a known-operator table. Addresses are resolved for grouping
   only, never for dialing.
3. Current listing: the newest valid revision among all candidates (including
   events from relays that did not complete), no same-`created_at` rival,
   returned with EOSE by ≥ `ADP_FRESHNESS_MIN_REPLICA_OPERATORS` (≥ 2)
   operator groups, at least one of them configured, and at least one declared
   publisher relay answered.
4. Errors: `503 {"code":"listing_evidence_insufficient","reason":{"kind":...}}`
   for any shortfall, `503 listing_revisions_conflict` for a same-timestamp
   rival, and at quote creation
   `409 {"code":"listing_revision_mismatch","current_listing_event_id":...,"submitted_listing_event_id":...}`.
5. Collection lookups (receipts, grants, authorizations, campaigns) keep their
   rule (≥ 2 completions to confirm absence) but count operator groups.
6. Startup refuses `ADP_RELAYS` with fewer independent operators than the
   policy needs, and `ADP_FRESHNESS_MIN_REPLICA_OPERATORS` below 2.
7. The default `ADP_RELAYS` spans five operators. `relay.arcadestr.com` is a
   bootstrap default only; operators may replace the list.
8. `Relay::publish` logs each relay's OK result and fails when none accepts.

## Consequences

- An outage of one default relay no longer blocks sales.
- A listing held by only one operator is unavailable, even if other relays
  answer empty. Publishers must publish to at least two independent operators,
  one of which this server is configured to read.
- With publisher relays enabled, a publisher whose declared relays are all
  down cannot sell through this server until one answers.
- The server still keeps no listing cache, so it has no rollback floor beyond
  the exact revision bound in each quote.

## Operations

See the README (`Listing freshness`) and `.env.example`. To diagnose a `503`,
read the `reason` in the response and the `Listing freshness evidence
insufficient` log line, which lists every relay with its operator group,
outcome and latency. The `adp-relay-probe` tool (`adp-relay-probe/README.md`)
checks which relays accept and serve ADP kinds.
