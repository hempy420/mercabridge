#!/usr/bin/env python3
"""Passive stratum listener for the quiet-chain keepalive test.

Subscribes and authorizes, then listens for --duration seconds while the
node/bridge never advances the tip. Records every mining.notify the bridge
sends. Exits 0 only if:
  - at least --min-notifies notifies were received (1 initial + keepalives),
  - the largest gap between consecutive notifies is <= --max-gap seconds,
  - the connection is still open when the window ends (session survived).
"""
import argparse
import json
import socket
import sys
import time


def recv_line(sock, buf, deadline):
    while b"\n" not in buf:
        left = deadline - time.time()
        if left <= 0:
            return None
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            return None
        if not chunk:
            return "CLOSED"
        buf += chunk
    line, buf = buf.split(b"\n", 1)
    return line.decode("utf-8", "replace"), buf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("user")
    ap.add_argument("--duration", type=float, required=True)
    ap.add_argument("--min-notifies", type=int, default=4)
    ap.add_argument("--max-gap", type=float, default=30.0)
    a = ap.parse_args()

    s = socket.create_connection((a.host, a.port), timeout=a.duration + 30)
    s.settimeout(a.duration + 30)

    def send(method, rid, params):
        s.sendall((json.dumps({"id": rid, "method": method,
                               "params": params}) + "\n").encode())

    send("mining.subscribe", 0, ["keepalive/0.1", "2"])
    send("mining.authorize", 1, [a.user, "x"])

    sub_ok = auth_ok = False
    notifs = []
    buf = b""
    start = time.time()
    deadline = start + a.duration
    alive = True
    closed_at = None

    while True:
        r = recv_line(s, buf, deadline)
        if r is None:
            break  # window ended
        if r == "CLOSED":
            closed_at = time.time()
            alive = False
            break
        buf = r[1]
        try:
            msg = json.loads(r[0])
        except Exception:
            continue
        if msg.get("id") == 0:
            sub_ok = msg.get("result") is not None
        elif msg.get("id") == 1:
            auth_ok = msg.get("result") is True
        elif msg.get("method") == "mining.notify":
            notifs.append(time.time())

    if not sub_ok or not auth_ok:
        print(json.dumps({"pass": False, "reason": "handshake failed",
                          "sub_ok": sub_ok, "auth_ok": auth_ok}))
        return 1

    gaps = [b - a for a, b in zip(notifs, notifs[1:])]
    max_gap = max(gaps) if gaps else (notifs and (notifs[0] - start) or 0.0)
    ok = (len(notifs) >= a.min_notifies and max_gap <= a.max_gap and alive)
    out = {
        "pass": ok,
        "duration": a.duration,
        "notifies": len(notifs),
        "min_notifies": a.min_notifies,
        "first_notify_s": round(notifs[0] - start, 1) if notifs else None,
        "max_gap_s": round(max_gap, 1),
        "max_gap_limit_s": a.max_gap,
        "alive_at_end": alive,
        "closed_at_s": round(closed_at - start, 1) if closed_at else None,
    }
    print(json.dumps(out))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
