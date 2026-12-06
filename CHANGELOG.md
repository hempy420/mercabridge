# Changelog

## 0.2.0

- **Reactor rewrite**: single `poll()` event loop replaces the one-thread-per-
  connection design; stratum and Prometheus sockets are non-blocking.
- **Configuration**: config file + environment + CLI flags
  (precedence: static < file < env < CLI); `chmod 600` expected.
- **Multi-worker**: per-worker identity split (label.wallet), variable
  difficulty, idle/stall timeouts, per-IP connection caps.
- **Share pipeline**: bounded queue + verifier thread pool; per-job
  de-duplication; stale (tip-moved) detection; strict `x` / `d=<diff>`
  password auth.
- **Coinbase**: multi-output builder (up to 6 payout outputs) with exact
  integer arithmetic.
- **Stats**: Hoosat-style per-worker table, Prometheus `/metrics` endpoint.
- **Tests**: CPU test miner (`tests/testminer.c`) and a mock-node end-to-end
  script (`tests/run_mock_e2e.sh`), both wired into `make test`.

- **Developer fee**: 0.5% of each block reward by a second coinbase output, on
  by default, off with `dev_fee: 0` / `MCA_DEV_FEE=0` / `--dev-fee 0`; disclosed
  in the README; checked on a real regtest node (`DEVFEE=1 make regtest-e2e`).

### Fixes (code review)

- Every template gets its own job id (a same-tip refresh reused the id of the
  job it replaced, so shares for the older template were checked against the
  newer one), and a block found on any job of the current tip is submitted
  (it was dropped unless the job was the newest one).

### Fixes (found via ASan + e2e)

- Job reference count was never initialised (calloc left it 0), allowing an
  in-flight share to free a live job (heap-use-after-free).
- RPC URL parser included `:port` in the host, failing address resolution.
- Listening sockets were left blocking, wedging the reactor's accept-drain.

## 0.1.0

- Initial stand-alone tree: bridge port, reference MercaHash V2, JSON reader,
  C selftest, mock node, powcheck.
