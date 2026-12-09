# adp-relay-probe

Relay compatibility diagnostic for ADP (Arcadestr Distribution Protocol) event
kinds on Nostr relays. It talks raw NIP-01 over WebSocket so every relay
message (`EVENT`, `EOSE`, `CLOSED`, `OK`, `AUTH`, `NOTICE`) is observed as
sent, and produces a machine-readable JSON report and a Markdown report.

## Usage

```sh
# Read-only probe of the default relay sets, Markdown to stdout
cargo run -p adp-relay-probe -- --default-sets

# Specific relays, JSON + Markdown files
cargo run -p adp-relay-probe -- \
  --relay wss://relay.example --relay wss://other.example \
  --json probe.json --markdown probe.md

# Compare one listing coordinate across relays, with NIP-66 monitor data
cargo run -p adp-relay-probe -- --default-sets \
  --coordinate 30402:<pubkey-hex>:<d> \
  --monitor-relay wss://monitor.example

# Opt-in publication test with an ephemeral throwaway key
cargo run -p adp-relay-probe -- --relay wss://relay.example --publish
```

| Option | Meaning |
|---|---|
| `--relay <url>` | Relay to probe (repeatable). |
| `--default-sets` | Adds the Arcadestr client trusted set (`DEFAULT_RELAYS ∪ DISCOVERY_RELAYS − INDEXER_RELAYS` from Arcadestr `core/src/relay_defaults.rs`) and the adp-server `DEFAULT_RELAYS` (`adp-server/src/config.rs`), deduplicated. |
| `--kinds <csv>` | Kinds to query. Default `30402,30403,30404,1035,1020,1030,1031,10002` (listing, server announcement, provisioning attestation, fulfillment authorization, receipt, entitlement grant (experimental), campaign (experimental), relay list). |
| `--author <hex\|npub>` | Restrict kind queries to one author. |
| `--coordinate <kind:pubkeyhex:d>` | Query each relay for that address and compare revisions (repeatable). |
| `--monitor-relay <url>` | Query NIP-66 kind 30166 events for each probed relay (repeatable). Without it NIP-66 is skipped (source `none`). |
| `--timeout-ms <n>` | Per-operation timeout, default 8000. |
| `--publish` | Opt-in publication test (off by default). |
| `--test-key <hex>` | 64-char hex secret of a **throwaway** key for `--publish`; otherwise an ephemeral key is generated and its npub printed. |
| `--json <path>` / `--markdown <path>` | Output files. With neither, Markdown goes to stdout. |
| `--help` | Usage. |

## What is probed per relay

1. **NIP-11** (`Accept: application/nostr+json`): software, version,
   supported NIPs and `limitation` fields. Failure is recorded as `unknown`
   with the error.
2. **Connect**: WebSocket connect latency or `unreachable`.
3. **Kind queries**: one `REQ` per kind (`limit: 20`), sequential per relay;
   relays run concurrently. Events are signature-verified. Query status is
   `completed_with_events`, `completed_empty`, `closed(<reason>)`,
   `auth_required` (CLOSED `auth-required:` or AUTH challenge then no EOSE),
   `timed_out` or `disconnected`. `CLOSE` is sent afterwards.
4. **Coordinates**: newest revision per relay (NIP-01 ordering, lowest id on
   ties); relays are marked `current`, `stale`, `missing`, `conflict` (same
   `created_at`, different ids) or `query_failed`.
5. **NIP-66** (only with `--monitor-relay`): kind 30166 events whose `d`
   is the probed relay URL (with and without trailing slash); reports `k`
   (accepted / `!`rejected kinds), `R`, `N`, `T` tags and the monitor pubkey.
6. **Publication** (only with `--publish`), see below.

## Capability states

| State | Meaning |
|---|---|
| `stored_and_served` | A test event was accepted and read back on a fresh connection. |
| `accepted_not_served` | `OK true`, but the event could not be read back. |
| `rejected(<reason>)` | `OK false` with the relay's reason. |
| `auth_required` | NIP-42 authentication required (the probe never authenticates). |
| `queryable` | A query completed; no conclusive publication test. **Not** evidence of acceptance or storage. |
| `query_refused(<reason>)` | The relay answered `CLOSED` to the query. |
| `unreachable` | No WebSocket connection. |
| `unknown` | No conclusive evidence (timeout, disconnect). |

`capability_sources` lists the evidence used per relay: `nip11`, `nip66`,
`query`, `publication` (or `none`).

Caveats:

- EOSE ≠ storage: an empty completed query only proves the relay answers.
- OK ≠ durable storage: only read-back counts, and a read-back seconds after
  publication says nothing about long-term retention.
- NIP-11 and NIP-66 are advertisements; actual behaviour may differ.

## Publication test policy (opt-in)

The publication test writes to public relays, so it is **off by default** and
only runs with `--publish`.

- **Throwaway key only.** By default an ephemeral key is generated per run.
  `--test-key` accepts only a 64-char hex secret (no `nsec`) and must never be
  a production or personal key. The secret key never appears in any output.
- **Clearly tagged events.** Every test event carries
  `["t","adp-relay-probe-test"]`, content
  `ADP relay compatibility probe test event; safe to ignore. Delete on sight.`
  and an addressable `d` of `adp-relay-probe-<uuid>`. The 30402 test event has
  no ADP semantics beyond its kind.
- **Expiration + deletion.** Events carry a NIP-40 `expiration` one hour
  ahead, and the run ends with a NIP-09 kind 5 deletion (`e` tags for every
  test event and an `a` tag for the address).
- **Low traffic.** Per relay: one 30402 event, one 1035 event, one 30402
  replacement (only if the first was retrievable), one deletion, plus a few
  read-back queries on fresh connections.

Steps: publish 30402 rev 1 and a regular 1035 → wait ~1 s → read back by id on
a new connection (`retrievable_after_publication`, `accepted_not_retrievable`,
`rejected`, or `unconfirmed` when no OK and not found) → publish rev 2
(`created_at + 1`) → read back by address on a new connection
(`replacement_verified` only if just rev 2 is returned) → deletion.

## Output

JSON: `{format: "adp-relay-probe/1", generated_at, options, relays: [{url,
nip11, connect, kinds, coordinates, publication, nip66, capabilities, ...}],
coordinate_comparison}`. Markdown: capability summary, kind queries, NIP-11,
NIP-66, coordinate comparison, publication results and notes.

## Tests

```sh
CARGO_INCREMENTAL=0 cargo test -p adp-relay-probe
```

Tests use only local mock relays on `127.0.0.1` (store-and-serve with
addressable replacement, EOSE-only, auth-required, shadow reject, blocked);
no public relay is contacted.
