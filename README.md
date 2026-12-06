# mercabridge

A JSON-RPC to stratum bridge for **Mercatura** solo mining. It long-polls
`getblocktemplate` from a Mercatura node, builds the coinbase / merkle /
witness-commitment for each job, serves MCA-STRATUM workers, verifies shares
with the reference MercaHash V2, and submits blocks on a network-target hit.

Protocol ground truth: `MCA-STRATUM.md`
(https://mca.suprnova.cc/downloads/MCA-STRATUM.md).

## Build

Linux (GNU make, gcc) or Windows (mingw32-make):

    make            # build/mercabridge
    make test       # selftest + mock decoder selfcheck + mock-node e2e
    make dist       # static tarball + SHA256SUMS (binary, docs, contrib)

Longer suites (own targets, see `docs/testing.md`):

    make regtest-e2e    # acceptance vs a real mercaturad regtest node
    make keepalive      # quiet-chain keepalive (>3 min)
    make robustness     # abuse handling (oversize, non-JSON, idle, slow-loris, per-IP cap)
    make dialects       # miner dialect replay (kobold / suggest / d=<diff> / no-subscribe-params)
    make loadtest       # 500 workers x 5 min against an AddressSanitizer bridge

No external dependencies: raw sockets, pthreads, and the bundled reference
hash.

## Run

    ./build/mercabridge --config config.yaml

Config precedence: static defaults < config file < environment < CLI flags.
A fully commented example lives in `contrib/config.example.yaml` (copy it,
fill in your node + payout, `chmod 600`). Every key can also be set by
environment: the key uppercased with an `MCA_` prefix. The most important
settings:

| key             | default      | meaning                                   |
|-----------------|--------------|-------------------------------------------|
| `rpc_url`       | -            | node JSON-RPC URL (http)                  |
| `rpc_user`/`rpc_pass` or `rpc_cookie` | - | node credentials     |
| `payout_address`| -            | coinbase payout address (validated at start) |
| `listen`        | `0.0.0.0:3333` | stratum listen address:port            |
| `prom_port`     | 2114         | Prometheus scrape port (0 disables)       |
| `init_share_diff` | `0`         | initial share difficulty (0 = derive from network rate) |
| `dev_fee`       | 0.5          | developer fee, percent of each block reward (0 = off; see below) |
| `min_share_diff`| 1e-6         | floor for every share difficulty          |
| `var_diff`      | 1            | server-side variable difficulty           |
| `extranonce_size` | 4          | extranonce2 bytes, 1..8                   |
| `verifier_threads` | 4         | share verification pool size              |
| `idle_timeout_s`| 300          | drop idle workers after this many seconds |
| `stall_timeout_s` | 60         | drop workers dribbling a partial object   |

A `chmod 600` config file is required if it holds node credentials
(`rpc_user`/`rpc_pass`/`rpc_cookie`), or the bridge refuses to start.

## Developer fee

mercabridge includes a developer fee of **0.5%**, and it is **on by default**.

- What it does: every block found through the bridge pays 99.5% of the block
  reward to your payout address and 0.5% to the developer's address, as a
  second output of the same coinbase transaction. Nothing else is charged:
  shares, hashrate and miners are not touched.
- How to turn it off: set `dev_fee: 0` in the config file, or
  `MCA_DEV_FEE=0` in the environment, or start with `--dev-fee 0`. The bridge
  then pays 100% of every block to your address. Turning it off has no other
  effect: no features are removed and no nagging is added.
- How to check it: the bridge logs the fee setting at start
  (`dev fee: 0.50% ...` or `dev fee: off`), exports it as the
  `mca_dev_fee_percent` metric, and the split is visible on chain in every
  block's coinbase transaction. The developer's address is the
  `DEV_FEE_ADDRESS` constant in `src/mercabridge.c`.
- If the developer's address cannot be used on your network (for example on
  regtest or testnet), the fee is switched off automatically.

The fee pays for development and testing. If the bridge is useful to you,
leaving it on is appreciated.

## Behaviour

- **Jobs**: one poller thread long-polls the node. A new tip publishes a clean
  job push (with `set_difficulty`); a same-tip template refresh re-pushes at
  most once per 15 s.
- **Shares**: workers submit `mining.submit [user, jobid, en2, ntime, nonce]`.
  Shares are verified in a thread pool; a share is stale when its job's
  prevhash differs from the current tip. Per-job de-duplication rejects
  repeated (en1, en2, ntime, nonce) tuples.
- **Blocks**: a share that also meets the network target is assembled into a
  full block and submitted via `submitblock`. Rejected blocks are saved under
  `blocks/` for inspection.
- **Stats**: a Hoosat-style table (per-worker and total) is printed on an
  interval and on SIGINT/SIGTERM; a Prometheus text endpoint exposes
  `mca_*` counters (valid shares, blocks accepted, worker state, reject
  reasons).

## Monitoring

The Prometheus endpoint exposes `mca_*` counters/gauges (valid shares and
share difficulty, blocks mined/accepted, per-worker state, node block
rejections, network hashrate/difficulty). See `docs/metrics.md` for the full
list and ready-made queries. A ready-to-import Grafana dashboard (with
Prometheus provisioning) is in `contrib/grafana/`, and
`contrib/docker-compose.yml` runs the Prometheus + Grafana pair for it.

## Docs

- `docs/stratum.md` - MCA-STRATUM protocol support, dialects, timeouts, and
  spec deviations.
- `docs/metrics.md` - the full `mca_*` metric reference with PromQL examples.
- `docs/testing.md` - what each test suite proves and how to run it.

## Tests

`make test` is the default, node-free gate. See `docs/testing.md` for the full
matrix (regtest e2e, keepalive, robustness, dialects, loadtest). In short:

- `tests/bridge_selftest.c` - unit tests (hash vectors, coinbase, block
  assembly against a golden block, de-dup, target math).
- `tests/mock_selfcheck.py` - the mock node's block decoder against a golden
  block plus tamper cases (bad merkle root, payout spk, value, commitment).
- `tests/run_mock_e2e.sh` - full loop: mock node + bridge + CPU test miner;
  asserts an accepted share, a stale resubmit, a node-accepted block,
  Prometheus counters, and clean SIGTERM shutdown.
- `tests/run_regtest_e2e.sh` - acceptance against a real `mercaturad` regtest
  node with on-chain verification (`getblock`/`getrawtransaction`/`gettxout`,
  verbatim resubmit -> `duplicate`). SKIPs when the node binary is absent.
- `tests/powcheck.c` - small MercaHash V2 verifier used by the mock node.

All tests use invented data only (fake addresses, fake keys, loopback).
