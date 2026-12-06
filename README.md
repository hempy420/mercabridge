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
    make dist       # static tarball + SHA256SUMS

No external dependencies: raw sockets, pthreads, and the bundled reference
hash.

## Run

    ./build/mercabridge --config config.yaml

Config precedence: static defaults < config file < environment < CLI flags.
Key settings:

| key             | default      | meaning                                   |
|-----------------|--------------|-------------------------------------------|
| `rpc_url`       | -            | node JSON-RPC URL (http)                  |
| `rpc_user`/`rpc_pass` or `rpc_cookie` | - | node credentials     |
| `payout_address`| -            | coinbase payout address (validated at start) |
| `listen`        | `0.0.0.0:3333` | stratum listen address:port            |
| `prom_port`     | 2114         | Prometheus scrape port (0 disables)       |
| `init_share_diff` | `min_share_diff` | initial share difficulty             |
| `min_share_diff`| 1e-6         | floor for variable difficulty             |
| `var_diff`      | 1            | adjust per-worker difficulty by hashrate  |
| `extranonce_size` | 4          | extranonce2 bytes, 1..8                   |
| `verifier_threads` | 2         | share verification pool size              |
| `idle_timeout_s`| 300          | drop idle workers after this many seconds |
| `stall_timeout_s` | 60         | drop workers that stop submitting         |

A `chmod 600` config file is expected (it holds node credentials).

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

## Tests

- `tests/bridge_selftest.c` - unit tests (hash vectors, coinbase, block
  assembly against a golden block, de-dup, target math).
- `tests/mock_selfcheck.py` - the mock node's block decoder against a golden
  block plus tamper cases (bad merkle root, payout spk, value, commitment).
- `tests/run_mock_e2e.sh` - full loop: mock node + bridge + CPU test miner;
  asserts an accepted share, a stale resubmit, a node-accepted block,
  Prometheus counters, and clean SIGTERM shutdown.
- `tests/powcheck.c` - small MercaHash V2 verifier used by the mock node.

All tests use invented data only (fake addresses, fake keys, loopback).
