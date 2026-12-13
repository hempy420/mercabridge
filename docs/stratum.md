# MCA-STRATUM protocol support in mercabridge

mercabridge speaks the Mercatura stratum variant (MCA-STRATUM) as described in
the Mercatura stratum spec. This document records what the bridge implements,
what it tolerates from the common miner dialects, and where it differs from a
strict reading of the spec.

## Transport and framing

- One JSON object per line, newline-delimited, over TCP. No HTTP, no length
  prefix.
- The read buffer must start with `{` (whitespace tolerated). Any other leading
  byte is a protocol violation: the connection is closed and logged.
- Client objects must be small. An object larger than the receive buffer
  (1 MB) closes the connection and is logged as "object too large".
- Non-JSON input (e.g. `GET / HTTP/1.0`) closes the connection and is logged as
  "non-JSON input".
- A partially received object is not an error. If no full object arrives and
  the client dribbles bytes, the stall timer applies (see Timeouts).

## Difficulty units

Difficulty uses the MCA convention: **1.0 equals 2^32 = 4,294,967,296
hashes per share** (Bitcoin "diff 1"). A share of difficulty `1e-6` therefore
expects about 4,295 hashes on average. The bridge exposes effective share
difficulty to the miner through `mining.set_difficulty` and reports
hashrate as `rate * 4294967296` hashes/second in its console table and the
`mca_*_hashrate` metrics.

## Job format

`mining.notify` params (in order):

```
[ job_id, prevhash, coinb1, coinb2, merkle_branch, version, nbits, ntime, clean_jobs ]
```

- `job_id` is a 16-hex-character string, unique per job.
- `prevhash` is sent with each 4-byte group reversed (as in Bitcoin Stratum v1).
- `merkle_branch` hashes are sent in raw internal byte order (not group-reversed),
  as in Bitcoin Stratum v1. Exception (since 0.4.3): a miner whose subscribe
  name starts with `mercaminer/` gets them group-reversed, the form mercaminer
  0.8.x and earlier reads. Bridges before 0.4.3 sent every miner that form.
  mercaminer 0.8.4a and later tells a bridge from a pool by the `"mca"` tag on
  the subscriptions in the `mining.subscribe` answer: group-reversed from a
  bridge, raw from anything else. So the tag and the exception are one contract:
  the exception can only be dropped in a release that also changes the tag.
- `coinb1` / `coinb2` are hex fragments of the coinbase script. The miner builds
  the final coinbase as `coinb1 || extranonce1 || extranonce2 || coinb2`.
- The bridge only ever issues `job_id`s from the node's current or previous job.
  A submit against any other (older) `job_id` is rejected as stale (code 21).

## Request/response

All replies echo the request `id`. Pushed notifications use `"id": null`.

### mining.subscribe

Result:

```
[ [["mining.set_difficulty","mca"],["mining.notify","mca"]], "<extranonce1_hex>", <extranonce2_size> ]
```

- `res[1]` is the hex extranonce1 (a 4-byte random value per connection, 8 hex
  chars, fixed for the life of the connection).
- `res[2]` is the extranonce2 size **in bytes** (default 4, configurable via
  `extranonce_size`, max 8).
- The empty-params dialect is tolerated: `mining.subscribe` with no params
  works and is replayed in the dialect test.
- A new `mining.notify` (current job) is pushed immediately after subscribe.

### mining.authorize

Params: `[ username, password ]`.

- The password must be exactly `x`/`X`, or `d=<number>` (the `d=<diff>` dialect
  pins the worker's share difficulty to `<number>`, floored at
  `min_share_diff`). Any other password is accepted and ignored.
- The username is sanitized to `[A-Za-z0-9._-]` (other chars become `_`) and
  used as the worker label. The first `.` segment is treated as a wallet group
  for per-wallet accounting.
- A new `mining.notify` (current job) is pushed immediately after authorize.

### mining.submit

Params: `[ worker, job_id, extranonce2, ntime, nonce ]` (all hex strings).

- `job_id` must be 16 hex chars; `extranonce2` must be `2*extranonce_size` hex
  chars; `ntime` and `nonce` at most 8 hex chars.
- The 6th parameter (some dialects send a `clean jobs` flag) is ignored.
- Validation order (synchronous, before hashing): malformed params (20) ->
  not subscribed (25) -> not authorized (24) -> malformed field lengths (20) ->
  unknown/stale job (21) -> stale ntime window (21) -> queue full (20).
- The share is then verified asynchronously by a verifier thread. The reply is
  sent after verification: `true` for an accepted valid share, or an error:
  - `21 "stale job"` (a newer job with a different prevhash is now current)
  - `23 "low difficulty"` (hash does not meet the worker's effective share
    difficulty, current or previous)
  - `22 "duplicate share"` (same (en1, en2, ntime, nonce) already counted)

### mining.suggest_difficulty

Params: `[ difficulty ]`. Pins the worker's share difficulty to the value
(floored at `min_share_diff`). This is the standard stratum "suggest" dialect.
The bridge always answers `null`.

### mining.set_difficulty (Kobold dialect)

Some miners (Kobold) send `mining.set_difficulty [attempts]` **as a request**
where `attempts` is a hash-count, not a difficulty. The bridge converts
`diff = attempts / 2^32`, floors at `min_share_diff`, pins the worker to it,
and answers `null`. (The bridge also *sends* `mining.set_difficulty` as a
push with the effective difficulty whenever the vardiff logic changes it.)

### mining.configure

Answered with `{}`. The bridge does not honour configuration requests; a
conforming miner that receives `{}` falls back to its defaults.

### mining.extranonce.subscribe

Not supported. Answered with error `20 not supported`. The extranonce1 never
changes for the life of a connection, so there is nothing to subscribe to.

### Any other method

Answered with error `20 unknown method`. The connection stays open.

## Pushed notifications

- `mining.notify` on subscribe, authorize, and every new job from the node
  (clean_jobs true) or periodic refresh (clean_jobs false).
- `mining.set_difficulty` whenever the worker's effective difficulty changes
  (suggest, Kobold set, `d=` password, or vardiff retarget).

## Timeouts

- **Idle timeout** (`idle_timeout_s`, default 300): a connection that neither
  sends nor receives a *complete* object for this long is closed and logged as
  "idle timeout".
- **Stall timeout** (`stall_timeout_s`, default 60): a connection that is
  dribbling partial bytes without ever completing an object is closed and
  logged as "stalled". Dribbling a byte does not reset this clock (anti
  slow-loris).
- **Per-IP connection cap** (`max_conns_per_ip`): additional connections from an
  IP at the cap are refused and logged as "per-IP connection cap reached".
- **Max workers** (`max_workers`): once the worker table is full, new distinct
  workers are not tracked (their shares are still counted under a generic
  label).

## Dialect summary

| Dialect | Method | Bridge behaviour |
|---|---|---|
| Standard stratum | subscribe/authorize/submit | fully supported |
| suggest difficulty | `mining.suggest_difficulty [d]` | supported, pins diff |
| Kobold set | `mining.set_difficulty [attempts]` | supported, attempts/2^32 |
| `d=<diff>` password | `authorize [user, "d=N"]` | supported, pins diff |
| empty subscribe params | `subscribe []` / no params | tolerated |
| 6-param submit | `submit [.., clean]` | 6th param ignored |
| extranonce subscribe | `mining.extranonce.subscribe` | refused, code 20 |
| `mining.configure` | `configure` | answered `{}` |

The dialect test (`make dialects`) replays the first four against a live
mock+bridge with the CPU test miner and asserts each one still produces a
verified, accepted share.

## Spec deviations

- The spec allows a miner to request a difficulty via `mining.configure`; the
  bridge ignores that and only honours difficulty through the three supported
  pinning paths (suggest, Kobold, `d=` password) plus the server-side vardiff
  logic. A miner that relies on `configure` to set difficulty will be left at
  the bridge-assigned difficulty.
- `mining.extranonce.subscribe` is explicitly unsupported (code 20) because the
  extranonce1 is connection-scoped and immutable.
