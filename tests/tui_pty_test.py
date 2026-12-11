#!/usr/bin/env python3
"""Text interface test: runs the bridge in a pseudo-terminal against the mock node with the CPU test miner,
reads the screens, and drives the keys (S settings, toggles, a typed value, W save, L log, Q + Y quit).

Usage: tui_pty_test.py BUILD_DIR [--show]   (works in a temporary folder that it removes)
Loopback only, throwaway regtest address, no secrets. --show prints the screens it saw.
"""
import fcntl
import os
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

B = sys.argv[1]
_tmp = tempfile.TemporaryDirectory(prefix="mb_tui_")
WORK = _tmp.name
SHOW = "--show" in sys.argv
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADDR = "mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
SPK = "5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
MPORT, SPORT, BPORT = 18091, 18092, 18094
COLS, ROWS = 150, 40

fails = 0


def say(msg):
    print("[tui] " + msg, flush=True)


def check(cond, name):
    global fails
    if cond:
        say("ok: " + name)
    else:
        say("FAIL: " + name)
        fails += 1


SGR = re.compile(r"\x1b\[[0-9;]*m")


def last_frame_raw(raw):
    """The last complete frame (a frame starts at cursor-home and has ROWS lines; the newest may be half read)."""
    parts = raw.split("\x1b[H")
    for fr in reversed(parts[1:]):
        if fr.count("\r\n") >= ROWS - 1:
            return fr
    return parts[-1] if len(parts) > 1 else ""


def screen(raw):
    """The last complete frame as text lines, colour codes removed."""
    return [SGR.sub("", ln) for ln in last_frame_raw(raw).split("\r\n")][:ROWS]


mock = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests/mocknode.py"), "--port", str(MPORT),
                         "--user", "u", "--pass", "p", "--payout-spk", SPK, "--payout-addr", ADDR,
                         "--status", os.path.join(WORK, "st.jsonl"), "--powcheck", os.path.join(B, "powcheck")],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.8)
cfgp = os.path.join(WORK, "config.yaml")
with open(cfgp, "w") as f:
    f.write("rpc_url: http://127.0.0.1:%d\nrpc_user: u\nrpc_pass: \"p\"\npayout_address: %s\n"
            "listen: 127.0.0.1:%d\nprom_port: 0\ninit_share_diff: 5e-8\nmin_share_diff: 1e-8\n"
            "var_diff: true\nlog_dir: %s\nverifier_threads: 2\n"
            "backup_nodes: [http://127.0.0.1:%d]\n" % (MPORT, ADDR, SPORT, WORK, BPORT))
os.chmod(cfgp, 0o600)

pid, fd = os.forkpty()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.environ.pop("NO_COLOR", None)
    os.execv(os.path.join(B, "mercabridge"), [os.path.join(B, "mercabridge"), "--config", cfgp])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

buf = ""


def pump(secs):
    global buf
    end = time.time() + secs
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try:
                d = os.read(fd, 65536)
            except OSError:
                return False
            if not d:
                return False
            buf += d.decode("ascii", "replace")
    return True


def key(s, wait=0.8):
    os.write(fd, s.encode())
    pump(wait)


def show(title):
    if SHOW:
        print("----- " + title + " " + "-" * (COLS - 8 - len(title)))
        for ln in screen(buf):
            print(ln.rstrip())


miner = None
try:
    pump(3)
    miner = subprocess.Popen([os.path.join(B, "testminer"), "127.0.0.1", str(SPORT), "rig.tuirig", "1", "40"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pump(12)
    s = screen(buf)
    txt = "\n".join(s)
    show("main screen")
    check("\x1b[?1049h" in buf, "alternate screen on")
    check(any("mercabridge 0.4." in ln for ln in s[:2]), "title line")
    check(any(ln.startswith(" Node") and "main, synced" in ln for ln in s), "node line: main, synced")
    check("other nodes: 0 ready, 1 down" in txt, "backup node counted as down")
    check(any("tuirig" in ln and "testminer" in ln for ln in s), "rig row with miner software")
    check(any(ln.lstrip().startswith("All") for ln in s), "totals row")
    check(len(s) == ROWS and all(len(ln) == COLS for ln in s[:-1]), "frame fills the terminal (%d lines)" % len(s))
    check("S settings" in s[-1] and "Q quit" in s[-1], "key line at the bottom")
    raw = last_frame_raw(buf)
    check("\x1b[32m127.0.0.1:%d main, synced" % MPORT in raw, "node in use shown green")
    check("\x1b[1;36m" in raw, "table header bold cyan")
    check("\x1b[7m S settings" in raw, "key line in reverse video")

    key("s")
    show("settings")
    s = screen(buf)
    txt = "\n".join(s)
    check("settings" in s[0], "settings screen")
    check(" > Auto-tune share difficulty" in txt, "first item selected")
    check("How much it matters:" in txt, "help text shown")
    check("nodes, in the order they are used" in txt and "* 1. 127.0.0.1:%d" % MPORT in txt, "node list with the one in use")
    check("2. 127.0.0.1:%d" % BPORT in txt and "down:" in txt, "backup listed as down with the reason")
    check("\x1b[1;33mOnly affects the hashrate" in last_frame_raw(buf), "how much it matters, coloured by level")

    # Solo on (item 5: four Downs), then check the log line and the mode line.
    key("\x1b[B\x1b[B\x1b[B\x1b[B")
    check(" > Solo difficulty (blocks only)" in "\n".join(screen(buf)), "moved to solo")
    key("\r", 1.5)
    s = screen(buf)
    check(any("Solo difficulty (blocks only)" in ln and " on" in ln for ln in s), "solo toggled on")
    check("applied - press W" in "\n".join(s), "applied message")
    check("(settings changed, not saved)" in s[-1], "unsaved marker")

    # Shares per minute: type a bad value, then a good one.
    key("\x1b[A\x1b[A\x1b[A")
    key("\r")
    key("\x7f\x7f\x7f" + "abc\r")
    check("enter a number from 1 to 600" in "\n".join(screen(buf)), "bad value refused")
    key("\x7f\x7f\x7f" + "30\r")
    check(any("Shares per minute to aim for" in ln and " 30" in ln for ln in screen(buf)), "shares per minute set to 30")

    # Colours off and back on (auto -> on -> off), then save.
    for _ in range(11):  # from "Shares per minute" (1) to "Colours" (12)
        key("\x1b[B", 0.2)
    key("\r\r", 1.0)
    check(any("Colours" in ln and " off" in ln for ln in screen(buf)), "colours off")
    raw = last_frame_raw(buf)
    check("\x1b[1;36m" not in raw, "no colour codes when off")
    key("\r", 1.0)
    check(any("Colours" in ln and " auto" in ln for ln in screen(buf)), "colours back to auto")

    key("w", 1.0)
    s = screen(buf)
    check(any("saved to " + cfgp in ln for ln in s), "W saved the config")
    with open(cfgp) as f:
        saved = f.read()
    check("solo_mining: true" in saved and "shares_per_min: 30" in saved, "saved values in the file")
    check('rpc_pass: p' in saved or 'rpc_pass: "p"' in saved, "login kept (it came from the file)")
    check("backup_nodes:\n  - http://127.0.0.1:%d" % BPORT in saved, "backup list written as a YAML list")
    check(oct(os.stat(cfgp).st_mode & 0o777) == "0o600", "config file mode 0600")
    check(os.path.exists(cfgp + ".bak"), "previous config kept as .bak")
    check("(settings changed, not saved)" not in screen(buf)[-1], "unsaved marker cleared")
    show("settings after save")

    key("\x1b", 1.0)
    s = screen(buf)
    show("main screen, solo")
    check(any(ln.startswith(" Mode") and "solo difficulty" in ln for ln in s), "mode line says solo")

    key("l", 1.0)
    s = screen(buf)
    show("log")
    check("- log" in s[0] and any("BLOCK FOUND" in ln for ln in s), "log screen")
    check("\x1b[1;32m" in last_frame_raw(buf), "accepted blocks green in the log")
    with open(os.path.join(WORK, "mercabridge.log")) as f:
        lg = f.read()
    check("settings: solo difficulty" in lg and "settings saved to" in lg, "settings changes in the log file")
    check("\x1b[" not in lg, "no colour codes in the log file")
    key("\x1b", 0.8)

    key("q", 0.8)
    check("Stop the bridge?" in "\n".join(screen(buf)), "quit asks first")
    key("n", 0.8)
    check(pump(1), "any other key carries on")
    key("q", 0.5)
    key("y", 0.5)
    alive = pump(4)
    check("\x1b[?1049l" in buf, "terminal restored on quit")
    wpid, status = os.waitpid(pid, 0)
    check(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, "bridge exited cleanly (status %r)" % status)
    pid = 0
finally:
    if pid:
        os.kill(pid, signal.SIGTERM)
        os.waitpid(pid, 0)
    if miner:
        miner.kill()
    mock.kill()

_tmp.cleanup()
say("TUI PASS" if fails == 0 else "TUI FAILED (%d failures)" % fails)
sys.exit(1 if fails else 0)
