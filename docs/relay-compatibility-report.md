# Relay compatibility report (2026-12-08)

Produced with `adp-relay-probe` (this workspace), **read-only** (no events
published). Raw output: [`relay-probe/2026-12-08-read-only.md`](relay-probe/2026-12-08-read-only.md)
and [`.json`](relay-probe/2026-12-08-read-only.json). Command:

```sh
adp-relay-probe --default-sets --relay wss://relay.ditto.pub --relay wss://relay.wisp.talk \
  --coordinate 30402:<publisher>:<d> --json … --markdown …
```

Relays probed: the Arcadestr client trusted set, the adp-server defaults, and
the write relays declared by the publisher of the live Arcadestr listing.

## Findings

| Relay | Software (NIP-11) | Reachable | Kind queries | Holds the live listing (current revision) |
|---|---|---|---|---|
| relay.arcadestr.com | strfry 1.0.4 | yes (127 ms) | EOSE for every ADP kind | yes |
| relay.damus.io | strfry 1.1.0 | yes | EOSE for every ADP kind | yes |
| relay.primal.net | strfry 1.1.3 | yes | EOSE for every ADP kind | yes |
| nostr.bitcoiner.social | strfry 1.1.3 | yes | EOSE for every ADP kind | yes |
| relay.ditto.pub | ditto-relay 2.5.2 | yes | EOSE for every ADP kind | yes |
| relay.wisp.talk | strfry 1.1.0 | yes | EOSE for every ADP kind | yes |
| nos.lol | — | no (connect timeout) | — | — |
| nostr.mom | — | no (connect timeout); same host as nos.lol | — | — |
| nostr.oxtr.dev | — | no (HTTP 502); earlier the same day it answered EOSE but did not hold the listing | — | — |

- Every reachable relay answered every ADP kind with EOSE and returned
  existing events of `30402`, `30403`, `30404` and `10002` from many authors,
  so none observably refuses these kinds for reads. `1020`, `1030`, `1031`
  events exist on some relays only; `1035` has no events yet (new kind).
- All six holders returned the same current revision of the live listing: no
  divergence, no same-timestamp conflict.
- No relay sent an AUTH challenge for reads. No NIP-11 document lists accepted
  kinds (NIP-11 has no such field); `auth_required`/`payment_required` were
  absent or false.
- Three of nine probed URLs were unreachable at once, and two of them share a
  host. Under the old majority rule (4 of 6 client relays), this state blocked
  checkout. Under the replica rule, the listing is current (five independent
  operators hold it, trusted ones among them).

## What this does not show

- **Write acceptance and retention** were not tested (read-only run). Queries
  completing with events show the relay *serves* the kind today; they don't
  show it accepts new events from any author or keeps them. Run with
  `--publish` (throwaway key, tagged and expiring test events, followed by a
  NIP-09 deletion) to test `OK` + read-back + addressable replacement.
- **NIP-66** monitors were not queried (`--monitor-relay` not given).
- A single vantage point: unreachability may be local (routing, blocking).

## Recommendations

- Keep the defaults operator-diverse. No single relay, including
  `relay.arcadestr.com`, is required.
- Publishers: publish to at least two independent operators that buyers'
  clients trust (the defaults do), and keep the NIP-65 write list current.
- Re-run the probe after relay or kind changes; publication tests only with a
  throwaway key and opt-in.
