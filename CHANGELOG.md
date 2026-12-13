# Changelog

## 0.4.5a

- **Metrics: the worker `ip` label was printed backwards** (`218.100.168.192`
  for `192.168.100.218`). Fixed. Dashboards that matched on the old reversed
  value need updating.
- **The `mercaminer/` merkle_branch exception is now permanent.** mercaminer
  0.8.4a and later tells a bridge from a pool by the `"mca"` tag on the
  subscriptions in the `mining.subscribe` answer, and reads the group-swapped
  form only from a bridge. The tag and the exception are one wire contract:
  neither may change without the other (noted in the source and
  `docs/stratum.md`, and checked by the self-test). This replaces the 0.4.3
  note about removing the exception.
- Release binary is static again (as 0.4.2 and 0.4.3); the 0.4.5 binary needed glibc 2.38 or newer.
- No change to mining behaviour. (0.4.4 was not released; its changes are here.)

## 0.4.5

- Duplicate shares are now rejected (Stratum error 22, "duplicate share"). The check was there, but its table was
  never created, so a share sent twice was accepted twice and counted twice in the rig's and the bridge's figures.

## 0.4.3

- **Standard Stratum miners no longer get "low difficulty" rejects when a
  block has transactions** (merkle_branch byte order, found and fixed by
  MattF42, PR #1). The bridge sent each `merkle_branch` hash 4-byte
  group-swapped, like `prevhash`. Standard Stratum v1 sends them in raw
  order, which is what pools such as suprnova send. Miners such as `hoo_gpu`,
  `hoo_cpu` and `cpuminer-opt` therefore built the wrong merkle root whenever
  the block held a transaction, and every share on those jobs was rejected.
- **mercaminer keeps working.** mercaminer (0.8.x and earlier, including FKFC
  builds that report themselves as mercaminer) reads the swapped form, so a
  connection whose miner name starts with `mercaminer/` still gets it. Every
  other miner gets the standard form. Remove the exception once mercaminer
  reads the standard form.
- **Auto-tune is no longer restarted by every new job** (MattF42, PR #1). A
  new block or the 15 s template refresh reset each rig's difficulty
  measurement even when its difficulty had not changed, so a rig could stay
  stuck at its starting difficulty. Same-block template refreshes are now
  sent with `clean_jobs` false and no new difficulty.
- Tests: notify wire format (prevhash swapped, merkle_branch raw, root
  reproduces), per-miner branch form, and an end-to-end run as mercaminer
  against a template with transactions.

## 0.4.2

- **A bridge that stops always says why in the log.** Run inside `screen` or
  `tmux`, the bridge ended without a single log line when the session was
  closed or killed (it did not handle the hang-up signal). It now stops
  cleanly on SIGHUP and SIGQUIT as on SIGTERM, and logs which signal stopped
  it.
- **Three more thread-safety fixes**, found by running the race checker
  against a miner that reconnects over and over under one name while the text
  interface is drawing: new connections and new rigs are now added to their
  lists under the lists' locks, and a connection's login fields are set under
  the list lock (the screen and metrics threads read them).

## 0.4.1

Found on the first night of 0.4.0 on a live bridge.

- **Solo difficulty no longer disconnects the rigs.** A rig on solo
  difficulty only reports blocks, so it says nothing for long stretches, and
  0.4.0 closed every rig after 5 minutes of that (the idle timeout). Silent
  rigs now stay connected while solo difficulty is on; a connection that is
  really dead is found by TCP keepalive probes within about 2 minutes. The
  table no longer flags every rig `! no shares` on solo difficulty, and the
  "rigs online" count there is the rigs connected.
- **Auto-tune finds a rig's difficulty much sooner.** The starting difficulty
  comes from the whole network's hashrate, far too high for one rig. Tuning
  down took a minute or more per tenfold step, so after a restart the
  hashrates read low for several minutes, and a very slow login (a miner's
  own dev fee session) hit the idle timeout before it ever sent a share, then
  started from the top again. Now the difficulty drops as soon as it is clear
  that far too few shares are coming (7 were due and fewer than 15% came):
  about 20 s per step.
- **A rig that reconnects keeps its difficulty.** It starts on what auto-tune
  last found for it, not on the starting difficulty. The same when solo
  difficulty is switched off again.
- **Solo difficulty screen is honest about hashrate.** With no shares there is
  nothing to measure with: the hashrate columns show `-` (they sank to 0.00,
  which looked like stopped rigs) and the Expected line says so.
- **Three thread-safety fixes** found with ThreadSanitizer (all older than
  0.4.0, none seen to cause a fault): a connection's socket is now closed
  under its write lock (a share reply being sent at that instant could have
  gone to a closed socket, or in theory to the next rig to connect); the
  last-traffic time of a connection was written from two threads without
  protection; and the release of a finished job or closed connection is now
  properly ordered between threads.
- **`--config` may name a file that does not exist yet.** The bridge starts
  on the defaults and `W` in the settings writes the file there. (It used to
  refuse to start.)

## 0.4.0

- **Backup nodes.** `backup_nodes` lists more Mercatura nodes, used in order
  when the main node stops answering or is not synced (in initial block
  download, more than 2 blocks behind its headers, or no peers on mainnet).
  Every node is checked every 5 s; the bridge leaves a node after 2 failed
  checks and goes back to a node higher in the list after 3 good ones. Rigs
  stay connected throughout. A block found while the node in use does not
  answer is offered to the other nodes. Backups use the main login unless
  their URL carries one. New metrics `mca_node_up`, `mca_node_synced`,
  `mca_node_active`, `mca_node_latency_seconds`, `mca_node_switches_total`,
  and `/readyz` / `/healthz` on the Prometheus port.
- **Text interface.** Started in a terminal, the bridge shows a live screen
  in colour: `S` settings (every setting explained in plain English, with how
  much it matters; most changes apply at once), `W` write them to the config
  file, `L` the log, `Q` quit after asking. Under systemd it prints the stats
  table as before. `tui: false` or `--tui 0` turns it off.
- **Colours** on the stats table and summary (`color: auto|true|false`;
  `NO_COLOR` is honoured). The log file never gets colour codes.
- **Screen:** a Node line (node in use, synced, peers, response time, other
  nodes), a Mode line, expected blocks a day, and Miner (software), Diff and
  Stale% columns. Narrow windows drop the least useful columns first.
- **Solo difficulty** (`solo_mining`): miners get just under the network
  difficulty and report blocks only.
- **New settings:** `rolling_stats`, `remove_disconnected_from_stats`,
  `var_diff_stats`, `auto_tune` (same as `var_diff`), `--backup-nodes`,
  `--solo`, `--tui`.
- **Config file:** `true`/`false`, `yes`/`no`, `on`/`off` are understood
  (`var_diff: true` used to mean off); quoted values keep a `#`; YAML lists;
  `key = value`. `config.yaml` beside the program is now really found (the
  lookup used the wrong folder). `--var-diff 0` now works.
- **Node connection:** the default RPC port is Mercatura's 27776 (it was
  8332); connecting gives up after 5 s and a stuck request after its time
  limit, so a dead node can no longer hold up block submission; the node's own
  error message is kept on an HTTP 500; a rare one-byte overrun on a full
  response buffer is fixed; requests are safe from several threads at once.
- A rig's Blocks count includes blocks the node refused (the summary still
  counts only accepted ones as found).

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
