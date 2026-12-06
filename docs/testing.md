# Testing

All tests run on loopback only, with synthetic data: a throwaway regtest
payout address (a fixed test vector for the mock suites, or a freshly
generated one for the real-node suites), test RPC user/pass, and no network
exposure. No secrets are required.

## Suite overview

| Target | Script | Time | Node needed | What it proves |
|---|---|---|---|---|
| `make test` | selftest + mock selfcheck + `tests/run_mock_e2e.sh` | ~2 min | no | Core correctness end to end with a mock node |
| `make regtest-e2e` | `tests/run_regtest_e2e.sh` | ~1 min (after node start) | `mercaturad` | Real node acceptance, on-chain verification |
| `make keepalive` | `tests/keepalive_test.sh` | ~3.5 min | no | Bridge stays quiet and alive on a quiet chain |
| `make robustness` | `tests/robustness_test.sh` | ~2 min | no | Abuse handling: oversize/non-JSON input, bad submit, idle + slow-loris, per-IP cap |
| `make dialects` | `tests/run_dialect_replay.sh` | ~5 min | no | Miner dialects (kobold, suggest, `d=<diff>`, no-subscribe-params) all still verify real shares |
| `make loadtest` | `tests/run_loadtest.sh` | ~6 min | no | 500 fake workers x 1 share/s x 5 min against an ASan bridge, no leaks on exit |

`make test` is the default gate: it needs no node and is the suite CI would
run. The others are opt-in, longer, or need the real node binary.

## What each suite does

### `make test`

1. `build/bridge_selftest` - in-process unit checks of the MercaHash V2
   reference, bech32m decode, job building, and the share verifier against
   known-good vectors.
2. `tests/mock_selfcheck.py` - the mock node's block decoder is checked
   against the reference MercaHash before any e2e run trusts it.
3. `tests/run_mock_e2e.sh` - full path with a **mock** node
   (`tests/mocknode.py`, a small Python JSON-RPC stub that serves a regtest
   block template and validates shares with `build/powcheck`):
   subscribe/authorize -> `mining.notify` -> real MercaHash mining with the
   CPU test miner -> accepted share -> block found -> node accepts the block.
   Also asserts the Prometheus endpoint reports the accepted shares/blocks and
   that the bridge exits cleanly on SIGTERM. A resubmitted share is asserted
   to be handled as stale/duplicate.

### `make regtest-e2e`

The acceptance test against a **real** `mercaturad` regtest node:

- starts a throwaway node (fresh datadir, `-regtest`, loopback RPC),
- generates a fresh v2 (bech32m) payout address with `getnewaddress` and
  cross-checks it with `validateaddress` (witness v2, 34-byte scriptPubKey),
- runs the real bridge against the real node (pinned share difficulty so a
  block is found in seconds),
- verifies the accepted block with independent RPC calls: `getblock` (coinbase
  vout count, scriptPubKey, OP_RETURN commitment), `getrawtransaction`,
  `gettxout`, and a verbatim `submitblock` resubmit that must come back
  `duplicate`.

If `mercaturad` is absent the test SKIPs (exit 0). Point it at the binary with
`MERCATURAD=/path/to/mercaturad` or a directory layout with
`MCA_DL=/path` (default `~/dl/mercatura`; in that layout the sha256 is checked
against `bin/SHA256SUMS.built` first).

### `make keepalive`

Runs the bridge against a quiet mock node (no blocks, no jobs) for over three
minutes. Asserts the bridge does not crash, does not push phantom blocks,
serves the Prometheus endpoint throughout, and still exits cleanly on
SIGTERM at the end.

### `make robustness`

Two phases, both against a mock+bridge:

1. Abuse: oversize JSON object (connection closed), non-JSON input (closed),
   malformed JSON (closed), malformed submit (error 20, connection **stays
   open** and can still subscribe), idle timeout (closed), slow-loris partial
   object (closed).
2. Per-IP cap: with `max_conns_per_ip: 3`, opening 5 connections from one IP
   leaves exactly 3 alive.

### `make dialects`

Replays one known-good behaviour per miner dialect with the CPU test miner
against a live mock+bridge, each under its own worker name:

- **kobold**: `mining.set_difficulty [attempts]` as a request (diff =
  attempts / 2^32)
- **suggest**: `mining.suggest_difficulty [d]`
- **`d=<diff>`**: authorize password pins the difficulty
- **no-subscribe-params**: `mining.subscribe` with no params

The dialect difficulty is chosen adaptively: the miner is first benchmarked
for ~12 s, then the difficulty is set so each 45 s dialect is expected to
produce ~3 shares on the current machine. Each dialect must land at least one
accepted share (checked in the bridge's own Prometheus metrics, per worker, so
one hot worker cannot mask a dead one).

### `make loadtest`

500 fake workers x 1 share/s x 5 minutes against a bridge built with
`-fsanitize=address`. Passes when the client loses no connections, the bridge
stays up, and ASan/LSan report nothing on clean SIGTERM shutdown. Each worker
sends random `en2`/`nonce` values, so at the pinned 3e-7 share difficulty the
overwhelming majority of shares are rejected as invalid (code 23); the load is
connection, verification-queue and error-handling throughput, not CPU mining.

### Sanitizer coverage

- AddressSanitizer + LeakSanitizer: the loadtest runs the bridge under ASan
  (500 connections, ~30k share submits, 5 minutes, clean SIGTERM) with no
  errors and no leaks. The same ASan build also passes the unit selftest and
  the full mock e2e (real MercaHash mining, block acceptance, resubmit
  handled as stale/duplicate).
- ThreadSanitizer: could not be completed in the build environment. The TSan
  runtime aborts at startup with "unexpected memory mapping" for **any**
  program compiled with `-fsanitize=thread` (including a one-line `main`), a
  known incompatibility between that kernel/ASLR configuration and the TSan
  shadow-memory layout. This is an environment limitation, not a bridge
  defect; the bridge was not race-checked here.

## Notes and honesty

- The mock node (`tests/mocknode.py`) is a test stub, not a Mercatura
  implementation: it serves a fixed regtest template, decodes coinbase with
  the same reference MercaHash V2 the bridge uses, and accepts a share when
  `build/powcheck` says the block hash is under the network target. It
  exercises the wire protocol and the acceptance path, but it is not
  independent of the bridge's hash implementation. Independence comes from the
  regtest e2e suite, where the **real node** is the verifier.
- The regtest e2e is the only suite that proves the bridge works against a
  real node and that found blocks are actually accepted on-chain. Run it
  wherever `mercaturad` is available.
- Share difficulty in these suites is pinned very low (regtest network target
  is ~2 hashes per block) so blocks are found in seconds; on a real chain the
  bridge derives the initial difficulty from the network rate (see
  `docs/stratum.md`).
- The loadtest client sends random `en2`/`nonce` values; the verifier still
  runs MercaHash on each one and most are rejected as invalid. It measures the
  bridge's throughput and memory behaviour under load, not mining.
- All suites bind to 127.0.0.1 only and use throwaway credentials
  (`e2euser`/`e2epass`) or a freshly generated regtest address. Nothing in the
  test data is real.

**MAINNET ACCEPTANCE (to be filled in by the owner):** not yet verified —
mainnet acceptance is being tested separately. Result: ____________________
