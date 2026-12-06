# regression: a newline sent on its own after a message must not start the stall clock
import socket, sys, time, json
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b'{"id":1,"method":"mining.subscribe","params":["t"]}'); time.sleep(0.3); s.sendall(b"\n")
s.sendall(b'{"id":2,"method":"mining.authorize","params":["addr.rig1","x"]}'); time.sleep(0.3); s.sendall(b"\n")
s.settimeout(1.0); t0 = time.time(); closed = False
while time.time() - t0 < float(sys.argv[2]):
    try:
        d = s.recv(65536)
        if not d: closed = True; break
    except socket.timeout: pass
print("CLOSED after %.0f s" % (time.time() - t0) if closed else "still connected after %s s" % sys.argv[2])
sys.exit(1 if closed else 0)
