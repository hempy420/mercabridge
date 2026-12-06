# Changelog

## 0.3.4

- **Network difficulty and block estimates were wrong in 0.3.3.** The
  difficulty was shown as a tiny number, so the screen said "a block about
  every 0s" and counted every share as an expected block. Fixed: the
  difficulty is now in the same unit as share difficulty, and the expected
  block figures are right. The `mca_network_difficulty` metric had the same
  error and is fixed too. Mining and payouts were not affected.
- Hashrates in the summary use `kH/s`, as the table does (it was `KH/s`).

## 0.3.3

- **New console screen.** A summary comes first: your hashrate and share of
  the network, how often the network and you should find a block, how many
  blocks your shares were expected to find against how many you found, and
  when and by which rig the last block was found. The rig table has one unit
  for all rows, separate accepted / stale / invalid columns, the time since
  each rig's last share, and a `!` on a rig that has gone quiet or sends
  invalid shares. A rig that stops stays listed for a day. The first hashrate
  column is the last 10 minutes (it was the average since the rig connected),
  and the 1 h and 24 h columns average over the time a new rig has been
  connected. Miners' own dev fee logins are shown in one row.
- **Decimal points** in hashrates (they were commas).
- **Network difficulty** is shown. The figure labelled "Mining difficulty"
  was the bridge's starting share difficulty, not the network's.

## 0.3.2

- **Miners no longer dropped after 60 seconds of quiet.** A miner that sends
  the line ending of a message separately (FKFC Miner 0.7.0 `mercaminer` does)
  was closed as "stalled" 60 s after its last message, so a rig with a share
  every few minutes kept reconnecting. A line ending on its own is now ignored.

## 0.3.1

- **Console tables show the rig name.** A miner that logs in as
  `address.rigname` is now listed as `rigname` in both tables (it was the
  first characters of the address, the same for every rig). A login with no
  dot is shown as before, shortened in the middle if it is long. Metrics and
  logs are unchanged (they keep the full login).

## 0.3.0

First public release.

- **Developer fee**: 0.5% of each block reward, paid by a second coinbase
  output. On by default; `dev_fee: 0` (config), `MCA_DEV_FEE=0` or
  `--dev-fee 0` turns it off with no other effect. See the README.
- **Job ids**: every template gets its own job id (a same-tip refresh reused
  the id of the job it replaced), and a block found on any job of the current
  tip is submitted (it was dropped unless the job was the newest one).
- **Login**: any stratum password is accepted (`d=<diff>` still sets a fixed
  difficulty), so miners with other default passwords can connect.
- **Long poll**: a long poll that ends with no new block is no longer logged
  as a failure and is repeated at once.
- Third-party notices added.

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

### Fixes (found via ASan + e2e)

- Job reference count was never initialised (calloc left it 0), allowing an
  in-flight share to free a live job (heap-use-after-free).
- RPC URL parser included `:port` in the host, failing address resolution.
- Listening sockets were left blocking, wedging the reactor's accept-drain.

## 0.1.0

- Initial stand-alone tree: bridge port, reference MercaHash V2, JSON reader,
  C selftest, mock node, powcheck.
