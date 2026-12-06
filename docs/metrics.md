# Prometheus metrics

mercabridge serves a single-scrape Prometheus endpoint on
`prom_host:prom_port` (config keys `prom_host`, `prom_port`; `prom_port: 0`
disables it). Each HTTP GET reads one request, answers one text exposition in
`text/plain; version=0.0.4`, and closes the connection. There is no state, no
auth (bind it to a private interface or put a proxy in front), and at most one
scrape is served per event-loop pass.

All worker series carry the labels `worker` (sanitized username), `wallet`
(first `.` segment of the username, or `-`), and `ip` (last known source IP of
the worker).

## Units

- Share difficulty is in MCA units: **1.0 = 2^32 = 4,294,967,296 hashes**
  (Bitcoin diff 1). See `docs/stratum.md`.
- Hashrate is hashes/second. The per-worker hashrate over a window `W` is:

  ```
  rate(mca_valid_share_diff{worker="w"}[W]) * 4294967296
  ```

  (the counter accumulates share difficulty, so its rate times 2^32 is H/s).
- `mca_estimated_network_hashrate` is the bridge's estimate of the whole
  network in H/s, derived from the node's reported network difficulty and
  block time.
- `mca_network_difficulty` is the current network target difficulty in the
  same units as share difficulty (1.0 = 2^32 hashes).

## Metric families

### Per worker (labels: worker, wallet, ip)

| Metric | Type | Meaning |
|---|---|---|
| `mca_worker_active` | gauge | 1 if the worker had any activity in the last 60 s, else 0 |
| `mca_valid_shares` | counter | Valid shares accepted (total) |
| `mca_valid_share_diff` | counter | Share difficulty accumulated over valid shares |
| `mca_invalid_shares` | counter | Invalid shares, labeled `type`: `invalid` (below difficulty), `duplicate`, `stale` (job no longer current) |
| `mca_blocks_mined` | counter | Blocks found and submitted to the node (total) |
| `mca_blocks_accepted` | counter | Blocks the node accepted (`submitblock` result null) |
| `mca_worker_disconnects` | counter | Connection drops (total, all reasons) |
| `mca_worker_jobs` | counter | `mining.notify` jobs sent to the worker (total) |
| `mca_worker_difficulty` | gauge | Effective share difficulty currently set for the worker |
| `mca_worker_uptime_seconds` | gauge | Seconds since the worker first connected |

### Global (no labels)

| Metric | Type | Meaning |
|---|---|---|
| `mca_checks_total` | counter | Merkle checks (share verifications) performed |
| `mca_estimated_network_hashrate` | gauge | Estimated network hash rate, H/s |
| `mca_network_difficulty` | gauge | Current network target difficulty (1.0 = 2^32 hashes) |
| `mca_network_block_height` | gauge | Highest block height seen by the bridge |

### Global (labeled)

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `mca_errors_total` | counter | `wallet`, `type` | Worker errors by type (`unauthorized`, `malformed`, `not_subscribed`, `bad_json`, `queue_full`, ...) |
| `mca_node_block_rejects_total` | counter | `reason` | Node `submitblock` rejections: `duplicate`, `inconclusive`, or the node's error message (truncated to 47 chars) |

## Useful queries

```promql
# Total farm hashrate, H/s
sum(rate(mca_valid_share_diff[1m])) * 4294967296

# Per-worker hashrate, H/s
sum by (worker) (rate(mca_valid_share_diff[1h])) * 4294967296

# Active workers
count(mca_worker_active == 1)

# Valid share rate (shares/min)
sum(rate(mca_valid_shares[5m])) * 60

# Rejection ratio (invalid + duplicate + stale) vs accepted
sum(rate(mca_invalid_shares[1h])) /
(sum(rate(mca_valid_shares[1h])) + sum(rate(mca_invalid_shares[1h])))

# Blocks found vs accepted
sum(mca_blocks_mined)
sum(mca_blocks_accepted)

# Our share of the network (fraction)
sum(rate(mca_valid_share_diff[1h])) * 4294967296 / mca_estimated_network_hashrate

# Expected blocks per hour (our fraction x observed network block rate)
(sum(rate(mca_valid_share_diff[1h])) * 4294967296 / mca_estimated_network_hashrate)
  * (rate(mca_network_block_height[1h]) * 3600)
```

## Console stats table

With `print_stats` / `log_stats` on, the bridge renders the same data as a
fixed-width table every stats interval:

```
Rig | <unit> 10m | 1h | 24h | Accepted | Stale | Invalid | Blocks | Last share | Online
```

Above the table is a summary (network hashrate and difficulty, expected and found blocks, last
block); see "Reading the screen" in the README.
