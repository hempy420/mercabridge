#!/usr/bin/env python3
"""Robustness checks for mercabridge (one scenario per hardening item).

Usage: robustness_check.py HOST PORT USER WAIT IP_CAP WHICH
  WHICH = abuse   -> too_large_object, non_json, bad_json, bad_submit,
                     idle_timeout, slow_loris      (bridge: normal per-IP cap)
          ipcap   -> per_ip_cap only               (bridge: small per-IP cap)
          all     -> abuse + ipcap (single bridge; only if caps allow)

Why two groups: the bridge reaps dead connections only on its 10 s tick and
dead connections still count against the per-IP cap, so the per-IP-cap check
must run against a bridge whose cap it is meant to exercise, with no dead
peers left over. The bash harness starts one bridge per group.

Each check opens fresh connection(s), plays its scenario, and asserts the
bridge's actual behaviour. Prints one JSON object per check, then a final
{"all_pass": bool}. Exits 0 only if every check passes.

Scenarios:
  too_large_object  object > 16 KiB          -> connection closed (OBJ_CAP)
  non_json          non-JSON first byte      -> connection closed
  bad_json          invalid JSON object      -> connection closed (counted)
  bad_submit        valid JSON, wrong params -> error 20, connection kept
  idle_timeout      subscribed, then silent  -> closed after idle_timeout_s
  slow_loris        partial JSON, dribbled   -> closed after stall_timeout_s
  per_ip_cap        N simultaneous conns     -> excess refused immediately
"""
import json
import socket
import sys
import time


def dial(host, port, timeout=5.0):
    return socket.create_connection((host, port), timeout=timeout)


def read_until_close(s, timeout):
    """Read until EOF/RST or timeout. Returns (data, closed)."""
    s.settimeout(timeout)
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        except ConnectionResetError:
            return buf, True  # RST is a valid "server closed" outcome
        if not chunk:
            return buf, True
        buf += chunk
    return buf, False


def read_line(s):
    s.settimeout(15.0)
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            return None
        buf += chunk
    return buf.split(b"\n", 1)[0]


def read_reply(s, want_id, timeout_lines=20):
    """Read lines until the reply with the given id arrives (or the line
    budget is spent). Pushed notifications (mining.notify, set_difficulty,
    ...) carry a null id and are skipped."""
    for _ in range(timeout_lines):
        line = read_line(s)
        if line is None:
            return None
        try:
            r = json.loads(line)
        except ValueError:
            continue
        rid = r.get("id")
        if rid == want_id:
            return r
    return None


def handshake(s, user):
    s.sendall(b'{"id":0,"method":"mining.subscribe","params":["robust/0.1","2"]}\n')
    r = read_reply(s, 0)
    assert r is not None and r.get("result"), "subscribe failed"
    s.sendall(('{"id":1,"method":"mining.authorize","params":["%s","x"]}\n' % user).encode())
    r = read_reply(s, 1)
    assert r is not None and r.get("result") is True, "authorize failed"


def check_too_large(host, port):
    pad = "A" * 17000  # object > OBJ_CAP (16 KiB)
    s = dial(host, port)
    s.sendall(('{"id":0,"m":"%s"}\n' % pad).encode())
    _, closed = read_until_close(s, 10)
    s.close()
    return {"name": "too_large_object", "pass": closed, "closed": closed}


def check_non_json(host, port):
    s = dial(host, port)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    _, closed = read_until_close(s, 10)
    s.close()
    return {"name": "non_json", "pass": closed, "closed": closed}


def check_bad_json(host, port):
    s = dial(host, port)
    s.sendall(b"{this is not json}\n")
    _, closed = read_until_close(s, 10)
    s.close()
    return {"name": "bad_json", "pass": closed, "closed": closed}


def check_bad_submit(host, port, user):
    s = dial(host, port)
    handshake(s, user)
    s.sendall(b'{"id":9,"method":"mining.submit","params":["u","abc"]}\n')
    r = read_reply(s, 9)
    code = (r or {}).get("error", {}).get("code")
    if code != 20:
        s.close()
        return {"name": "bad_submit", "pass": False, "code": code}
    # Connection must survive: a real subscribe still works afterwards.
    s.sendall(b'{"id":10,"method":"mining.subscribe","params":["robust/0.1","2"]}\n')
    r2 = read_reply(s, 10)
    ok = r2 is not None and r2.get("result")
    s.close()
    return {"name": "bad_submit", "pass": bool(ok), "code": code, "kept_open": ok}


def check_idle(host, port, user, wait):
    s = dial(host, port)
    handshake(s, user)
    _, closed = read_until_close(s, wait)
    s.close()
    return {"name": "idle_timeout", "pass": closed, "closed": closed, "waited_s": wait}


def check_slow_loris(host, port, user, wait):
    s = dial(host, port)
    s.sendall(b'{"id":0,"method":"mining.')  # partial object
    time.sleep(1.0)
    s.sendall(b"s")  # dribble one byte (does not restart the stall clock)
    time.sleep(1.0)
    _, closed = read_until_close(s, wait)
    s.close()
    return {"name": "slow_loris", "pass": closed, "closed": closed, "waited_s": wait}


def check_per_ip_cap(host, port, cap):
    socks = []
    for _ in range(cap + 2):
        socks.append(dial(host, port))
    time.sleep(1.0)
    results = []
    for s in socks:
        s.settimeout(1.0)
        try:
            chunk = s.recv(64)
            results.append("closed" if not chunk else "open")
        except socket.timeout:
            results.append("open")
        except ConnectionResetError:
            results.append("closed")
        s.close()
    open_n = results.count("open")
    # At most `cap` connections may survive; the excess must be refused.
    ok = open_n <= cap and open_n >= 1
    return {"name": "per_ip_cap", "pass": ok, "cap": cap,
            "opened": len(socks), "survived": open_n, "states": results}


def main():
    host, port, user = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    wait = float(sys.argv[4]) if len(sys.argv) > 4 else 25.0
    cap = int(sys.argv[5]) if len(sys.argv) > 5 else 3
    which = sys.argv[6] if len(sys.argv) > 6 else "all"

    checks = []
    if which in ("all", "abuse"):
        checks += [
            check_too_large(host, port),
            check_non_json(host, port),
            check_bad_json(host, port),
            check_bad_submit(host, port, user),
            check_idle(host, port, user, wait),
            check_slow_loris(host, port, user, wait),
        ]
    if which in ("all", "ipcap"):
        checks.append(check_per_ip_cap(host, port, cap))

    for c in checks:
        print(json.dumps(c), flush=True)
    print(json.dumps({"all_pass": all(c["pass"] for c in checks)}), flush=True)
    return 0 if all(c["pass"] for c in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
