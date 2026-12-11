# mercabridge

**In plain English:** mercabridge lets you mine Mercatura (MCA) on your own,
without a pool. You run a Mercatura node, you run this small program next to
it, and you point your mining rigs at the program. When one of your rigs finds
a block, the whole block reward goes to your own address.

It sits between two things that cannot talk to each other directly:

    your mining rigs  <-- stratum -->  mercabridge  <-- RPC -->  your Mercatura node

Miners speak a language called "stratum". The node speaks a different one
(JSON-RPC). mercabridge translates between them, hands out work to every rig,
checks what they send back, and passes any block they find to the node.

Technical summary: a JSON-RPC to stratum bridge for Mercatura solo mining. It
long-polls `getblocktemplate` from a Mercatura node, builds the coinbase /
merkle / witness-commitment for each job, serves MCA-STRATUM workers, verifies
shares with the reference MercaHash V2, and submits blocks on a network-target
hit. Protocol ground truth: `MCA-STRATUM.md`
(https://mca.suprnova.cc/downloads/MCA-STRATUM.md).

## Is this for me?

**In plain English:** solo mining means you only get paid when *your own*
rigs find a block, and then you get all of it. A pool pays you small amounts
often; solo pays nothing for a while and then a whole block. Over a long time
the two come out about the same, but solo is far more up and down. It makes
the most sense when your hashrate is a noticeable part of the whole network.

You need:

- A Linux machine (or container) that runs a fully synced Mercatura node.
- A Mercatura address of your own to be paid to.
- One or more miners that can mine MCA over stratum.

## Quick start

**In plain English:** five steps, about ten minutes if your node is already
running.

1. **Download** the latest `mercabridge-<version>-linux-x64.tgz` from the
   [Releases page](https://github.com/hempy420/mercabridge/releases) and
   unpack it: `tar -xzf mercabridge-<version>-linux-x64.tgz`
2. **Copy the example settings file** and open it in an editor:
   `cp contrib/config.example.yaml config.yaml`
3. **Fill in three things** in `config.yaml`:
   - `rpc_url`: where your node listens for RPC, for example
     `http://127.0.0.1:<your node's RPC port>`
   - how to log in to the node: either `rpc_cookie` (the path of the node's
     `.cookie` file) or `rpc_user` and `rpc_pass`
   - `payout_address`: your own MCA address
4. **Protect the file and start the bridge:**

       chmod 600 config.yaml
       ./mercabridge --config config.yaml

   You should see `address check ok` and then `stratum listening on ...`.
5. **Point your miner at it.** Use the bridge machine's IP address and port
   3333 as the pool, and any name you like as the user or worker name. For
   example:

       mercaminer -o 192.168.1.50:3333 -u solo.rig1

   The password can be anything. Within a few minutes the rig appears in the
   bridge's table with a hashrate and accepted shares.

If something does not work, see [Troubleshooting](#troubleshooting).

## Build

**In plain English:** you only need this section if you want to compile the
program yourself instead of downloading it. It needs nothing installed beyond
a C compiler and `make`.

Linux (GNU make, gcc):

    make            # build/mercabridge
    make test       # selftest + mock decoder selfcheck + mock-node e2e
    make dist       # tarball + SHA256SUMS (binary, docs, contrib)

Longer suites (own targets, see `docs/testing.md`):

    make regtest-e2e    # acceptance vs a real mercaturad regtest node
    make keepalive      # quiet-chain keepalive (>3 min)
    make robustness     # abuse handling (oversize, non-JSON, idle, slow-loris, per-IP cap)
    make dialects       # miner dialect replay (kobold / suggest / d=<diff> / no-subscribe-params)
    make loadtest       # 500 workers x 5 min against an AddressSanitizer bridge
    make failover       # backup nodes: main node in initial sync / stopped -> backup -> back
    make tui-test       # the text interface in a pseudo-terminal (keys, colours, W save)

No external dependencies: raw sockets, pthreads, and the bundled reference
hash. Linux only for now.

## Run

**In plain English:** the bridge reads its settings from a file. The only
things you must set are how to reach your node and which address gets paid.
Everything else has a sensible default, so you can ignore the rest of the
table until you want to change something.

    ./build/mercabridge --config config.yaml

Config precedence: static defaults < config file < environment < CLI flags.
A fully commented example lives in `contrib/config.example.yaml` (copy it,
fill in your node + payout, `chmod 600`). Every key can also be set by
environment: the key uppercased with an `MCA_` prefix. The most important
settings:

| key             | default      | meaning                                   |
|-----------------|--------------|-------------------------------------------|
| `rpc_url`       | -            | where your node listens (http URL; port 27776 if left out) |
| `rpc_user`/`rpc_pass` or `rpc_cookie` | - | how the bridge logs in to the node |
| `backup_nodes`  | none         | more nodes, used in order when the main one is down or not synced ([below](#backup-nodes)) |
| `payout_address`| -            | your address; every block pays here (checked at start) |
| `listen`        | `0.0.0.0:3333` | address and port your miners connect to |
| `prom_port`     | 2114         | port for the statistics endpoint (0 turns it off) |
| `init_share_diff` | `0`         | starting share difficulty (0 = work it out automatically) |
| `dev_fee`       | 0.5          | developer fee, percent of each block reward (0 = off; see below) |
| `min_share_diff`| 1e-6         | lowest share difficulty the bridge will use |
| `var_diff`      | true         | adjust each miner's share difficulty automatically (`auto_tune` is the same setting) |
| `solo_mining`   | false        | give miners the network difficulty, so they only report blocks ([below](#solo-difficulty)) |
| `tui`           | true         | full-screen text interface when started in a terminal ([below](#the-text-interface)) |
| `color`         | auto         | colours on the screen: `auto` (only in a terminal, and not when `NO_COLOR` is set), `true` or `false` |
| `rolling_stats` | false        | share counts in the table cover the last 24 h instead of since the start |
| `remove_disconnected_from_stats` | false | drop a rig from the table as soon as it disconnects (otherwise it stays a day, marked offline) |
| `var_diff_stats`| true         | log each share difficulty change and the vardiff table |
| `extranonce_size` | 4          | extranonce2 bytes, 1..8 (leave it alone unless a miner needs it) |
| `verifier_threads` | 4         | how many shares are checked at the same time |
| `idle_timeout_s`| 300          | disconnect a miner that has been silent this many seconds (not on solo difficulty, where silence is normal) |
| `stall_timeout_s` | 60         | disconnect a miner that sends half a message and stops |

On/off settings take `true`/`false`, `yes`/`no`, `on`/`off` or `1`/`0`
(before 0.4.0, `var_diff: true` was read as off). Values can be quoted, and a
`#` after a space starts a comment. Lists can be written on one line
(`backup_nodes: http://a:27776, http://b:27776`) or YAML style:

    backup_nodes:
      - http://192.168.1.20:27776
      - http://user:pass@192.168.1.21:27776

Without `--config`, the bridge reads `config.yaml` from the folder the
program is in, if there is one.

A `chmod 600` config file is required if it holds node credentials
(`rpc_user`/`rpc_pass`/`rpc_cookie`, or a login inside a node URL), or the
bridge refuses to start. This
stops other users of the machine from reading your node's password.

To keep it running after you log out and start it at boot, use the systemd
unit in `contrib/mercabridge.service` (edit the paths in it first).

**Keep it private:** the bridge is meant for your own rigs on your own
network. Do not open port 3333 to the internet unless you intend other people
to mine to your address.

### Backup nodes

**In plain English:** if you run more than one Mercatura node, list the
others as backups. When your main node stops answering, falls behind, or loses
its connections to the network, the bridge carries on with the next node in
the list, and goes back to the main node once it is healthy again. Your rigs
stay connected the whole time.

    rpc_url: http://127.0.0.1:27776
    backup_nodes:
      - http://192.168.1.20:27776

- Every node is checked every 5 seconds (`getblockchaininfo` and
  `getconnectioncount`). A node counts as synced when it answers, is not in
  initial block download, is within 2 blocks of the headers it knows about,
  and (on mainnet) has at least one peer. These are the same conditions under
  which the node itself will hand out work.
- The bridge leaves the node in use after **2** failed checks in a row, and
  only goes back to a node higher in the list after **3** good checks in a
  row, so a node that flaps does not make the rigs jump back and forth.
- If none of them is synced, the bridge keeps the node it has (or any that
  answers). With no node answering at all, mining pauses and the bridge logs
  it every 30 seconds; rigs stay connected and get work again as soon as a
  node is back.
- A block found while the node in use does not answer is offered to the other
  answering nodes, so it is not lost.
- Backups use the same login as the main node (`rpc_cookie` or
  `rpc_user`/`rpc_pass`), unless the URL carries its own:
  `http://user:pass@host:port`. Logins are never shown on the screen or in
  the log.
- The node in use and the state of every node are on the screen, in the
  settings screen's node list, and in the metrics (`mca_node_up`,
  `mca_node_synced`, `mca_node_active`, `mca_node_switches_total`).

### Solo difficulty

**In plain English:** normally your rigs send in many "near misses" (shares)
so the bridge can show their speed. With `solo_mining: true` they are told to
send only real blocks. You earn exactly the same; you just lose the hashrate
readings, and the bridge has almost no checking to do.

The share difficulty is set just under the network difficulty of each job
(99.99% of it, rounded down), so a share can never be refused as too easy when
it is actually a block. Rigs pinned with `suggest_difficulty`, the kobold
`set_difficulty` dialect or `d=<diff>` keep their own difficulty. With solo
difficulty on, hashrates come only from blocks and are very rough.

### The text interface

**In plain English:** when you start the bridge yourself in a terminal (SSH,
`screen`, `tmux`), it takes over the window and shows a live screen that
updates twice a second, with colours. Under systemd, or with the output going
to a file, it prints the stats table every ten seconds as before.

| key | what it does |
|---|---|
| `S` | settings: every setting with a plain-English explanation and how much it matters. Up/Down to choose, Enter to change (on/off settings flip, others ask for a value). Changes apply straight away, except the few marked "needs restart" |
| `W` | (in settings) write the settings to the config file (the `--config` file, or `config.yaml` beside the program). Mode 0600; the old file is kept once as `.bak`. Logins and the address are written only if they came from the file, never ones from the environment or the command line |
| `L` | the log, newest last; Up/Down/PgUp/PgDn scroll |
| `Esc` | back to the main screen |
| `Q` | quit, after asking (any key other than `Y` carries on) |

Turn it off with `tui: false` or `--tui 0`. The log file gets every line
either way, without colour codes.

Colours: green is good (node synced, blocks accepted), yellow needs a look
(running on a backup node, a rig with no share for two minutes), red is a
problem (node not answering, invalid shares, a block refused), dim grey is a
rig that has gone offline. In the settings, "How much it matters" is red for
settings that affect what you earn, yellow for ones that affect the bridge's
work, and green for display only.

## Developer fee

**In plain English:** the bridge is free. By default, half a percent of each
block you find goes to the person who wrote it, and you can switch that off
with one setting. Nothing is taken unless you actually find a block.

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

**In plain English:** this is what the bridge does while it runs.

- It keeps asking the node "what should we be mining now?" and sends that
  work to every rig. When someone on the network finds a block, all rigs get
  new work straight away.
- Rigs send back "shares": proofs that they are working. A share is a near
  miss, much easier to find than a block. Shares are not worth money in solo
  mining; they are how the bridge measures each rig's hashrate and sees that
  it is healthy.
- The bridge sets how hard a share is for each rig separately, so a small rig
  and a big rig both report in a few times a minute.
- When a share is good enough to be a real block, the bridge builds the block
  and gives it to the node. That is the moment you get paid.

The same in technical terms:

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

## Reading the screen

**In plain English:** the bridge shows a short summary and a table with one
row per rig and a totals row: live in the text interface, or every ten
seconds when it runs under systemd.

```
mercabridge 0.4.0 | up 7h28m41s | height 3280 | 2 rigs online | 60.93 kH/s over 1 h | 2.5% of the network

Node      127.0.0.1:27776 main, synced, 12 peers, 3 ms | other nodes: 1 ready, 0 down or not synced
Network   2.39 MH/s | difficulty 0.0566 | a block about every 1m41s
Expected  a block about every 1h6m29s at the 1 h rate, about 21.7 a day | 4.8 expected since the start, 1 found
Blocks    found 1 | refused by the node 0 | last one 6h7m12s ago by FURBURGER
Mode      auto-tune, about 20 shares a minute per rig | dev fee 0.50%

Rig              Miner                 Diff  kH/s 10m       1h      24h  Accepted  Stale Stale% Invalid Blocks Last share    Online
Bloweradeon      SRBMiner/3.8.4       0.172     38.20    37.90    36.10      5403      2   0.0%       0      0         3s  7h25m54s
FURBURGER        SRBMiner/3.8.4       0.105     22.95    23.03    22.80      8676      0   0.0%       0      1         1s  7h28m39s
All                                             61.15    60.93    58.90     14079      2   0.0%       0      1
```

(Figures are an example.) In a narrow window the least useful columns are
left out first.

The summary:

| line | what it tells you |
|---|---|
| first line | how long the bridge has run, the chain height, rigs online, your hashrate over the last hour and your share of the network |
| Node | the node in use (main or a backup), whether it is synced, its peers and how fast it answers, and how many other nodes are ready |
| Network | the node's estimate of the whole network's hashrate, the difficulty, and how often the network finds a block |
| Expected | how often you should find a block at your current speed, and how many your shares were expected to find since the bridge started against how many you found. Finding blocks is luck: a few more or fewer than expected is normal |
| Blocks | blocks found, blocks the node refused (should be 0), and when and by which rig the last one was found |
| Mode | auto-tune or a fixed share difficulty, or solo difficulty; and the dev fee |

The table:

| column | what it tells you |
|---|---|
| Rig | the name you gave the rig with `-u` |
| Miner | the mining program and version the rig reported |
| Diff | the rig's current share difficulty |
| 10m / 1h / 24h | the rig's speed over the last 10 minutes, hour and day, in the unit named in the heading. It is worked out from shares, so it jumps around for the first few minutes |
| Accepted / Stale / Stale% / Invalid | share counts. Stale shares arrived just after a new block: normal in small numbers (a few percent at most). Invalid shares are wrong: should stay at 0 |
| Blocks | blocks this rig found and handed to the node (accepted or not) |
| Last share | how long since the rig's last share |
| Online | how long since the rig first connected |

A `!` at the end of a row marks a rig that has sent no share for two minutes
(yellow), or one with more than 1% invalid shares (red). A rig that stops is
kept in the table for a day, dimmed and marked offline, unless
`remove_disconnected_from_stats` is on. Miners that log in a second time for their own developer fee
(`devfee-...`) are shown together in one row, `Miner dev fee`.

## Monitoring

**In plain English:** optional. If you want graphs in a web browser instead
of a text table, the bridge can feed the free tools Prometheus and Grafana,
and a ready-made dashboard is included. You can skip this completely.

The Prometheus endpoint exposes `mca_*` counters/gauges (valid shares and
share difficulty, blocks mined/accepted, per-worker state, node block
rejections, network hashrate/difficulty). See `docs/metrics.md` for the full
list and ready-made queries. A ready-to-import Grafana dashboard (with
Prometheus provisioning) is in `contrib/grafana/`, and
`contrib/docker-compose.yml` runs the Prometheus + Grafana pair for it.

The same port answers `/readyz` (and `/healthz`) with `200 ready` while a
synced node is in use and work is being handed out, and `503` with the reason
otherwise, for a load balancer or an uptime checker.

## Troubleshooting

**In plain English:** the usual problems and what they mean.

| what you see | what to do |
|---|---|
| `cannot decode payout address` or `address check FAILED` | the address is mistyped, or it belongs to a different network than the node (mainnet / testnet) |
| `validateaddress failed` or `getblocktemplate failed` | the bridge cannot reach or log in to the node: check `rpc_url`, the cookie path or user and password, and that the node is running and synced |
| `no node is answering` | none of the nodes answers: mining is paused until one does. The Node line and the settings screen's node list say why for each one |
| `switching node` in the log | the node in use stopped answering or fell out of sync and the bridge moved to the next one; it moves back by itself |
| `initial block download` or `no peers` for a node | that node is still syncing or has lost its network connections: Mercatura hands out no work then |
| the bridge refuses to start and mentions the config file's mode | run `chmod 600 config.yaml` |
| the miner cannot connect | check the IP address and port 3333, and that a firewall between the rig and the bridge allows it |
| the rig is connected but shows no hashrate | wait two or three minutes: the bridge starts with hard shares and eases them until the rig reports a few times a minute |
| many invalid shares | the miner is not mining MCA's current algorithm, or its stratum dialect is not supported: see `docs/stratum.md` |
| no blocks | that is solo mining. Compare your hashrate with the network hashrate under the table |

## Docs

**In plain English:** deeper reference material, for when you need detail.

- `docs/stratum.md` - MCA-STRATUM protocol support, dialects, timeouts, and
  spec deviations (read this if a miner will not connect or its shares are
  refused).
- `docs/metrics.md` - the full `mca_*` metric reference with PromQL examples
  (read this if you build your own graphs).
- `docs/testing.md` - what each test suite proves and how to run it.

## Tests

**In plain English:** the program comes with its own checks, so you (or
anyone reviewing it) can confirm it builds correct blocks before trusting it
with real mining. `make test` runs the quick ones in under a minute and needs
no node. All test data is invented; no real addresses or keys are used.

`make test` is the default, node-free gate. See `docs/testing.md` for the full
matrix (regtest e2e, keepalive, robustness, dialects, loadtest). In short:

- `tests/bridge_selftest.c` - unit tests (hash vectors, coinbase, block
  assembly against a golden block, de-dup, target math, solo difficulty,
  node URLs, the failover rules, config parsing and save/read-back, screen
  rendering).
- `tests/mock_selfcheck.py` - the mock node's block decoder against a golden
  block plus tamper cases (bad merkle root, payout spk, value, commitment).
- `tests/run_mock_e2e.sh` - full loop: mock node + bridge + CPU test miner;
  asserts an accepted share, a stale resubmit, a node-accepted block,
  Prometheus counters, and clean SIGTERM shutdown.
- `tests/run_failover_e2e.sh` - backup nodes: two mock nodes; the main one
  goes into initial sync, comes back, is stopped and restarted; asserts each
  switch, that shares and blocks keep flowing, and the switch count.
- `tests/tui_pty_test.py` - the text interface in a pseudo-terminal: the main
  screen and its colours, the settings keys, a refused value, `W` save (and
  what the file holds), the log screen, and quitting.
- `tests/run_regtest_e2e.sh` - acceptance against a real `mercaturad` regtest
  node with on-chain verification (`getblock`/`getrawtransaction`/`gettxout`,
  verbatim resubmit -> `duplicate`). SKIPs when the node binary is absent.
  `DEVFEE=1` also checks the developer-fee output on chain.
- `tests/powcheck.c` - small MercaHash V2 verifier used by the mock node.

All tests use invented data only (fake addresses, fake keys, loopback).

## Words used here

**In plain English:** a short glossary.

- **Node**: the Mercatura program that holds the blockchain and talks to the
  network.
- **Synced**: a node that has caught up with the rest of the network.
- **Backup node**: another node the bridge can use when the main one is down.
- **Solo mining**: mining for yourself; you keep every block you find.
- **Stratum**: the language mining software uses to receive work and send
  results.
- **Share**: a near-miss result a miner sends to prove it is working.
- **Share difficulty**: how hard a share is to find. Harder shares arrive
  less often but each one counts for more.
- **Block reward**: the new coins and fees paid to whoever finds a block.
- **Coinbase**: the first transaction in a block, the one that pays the
  block reward.
- **Payout address**: your address, where the block reward is sent.

## Licence

MIT. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
