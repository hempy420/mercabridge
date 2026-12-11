# mercabridge: JSON-RPC -> stratum bridge for Mercatura solo mining.
# Build with GNU make (Linux) or mingw32-make.
CC      := gcc
CFLAGS  ?= -O2 -std=gnu11 -Wall -Wextra
LDLIBS  := -lpthread -lm
B       := build

.PHONY: all test failover tui-test regtest-e2e keepalive robustness dialects loadtest dist clean

all: $(B)/mercabridge$(EXE)

$(B):
	mkdir -p $(B)

# The bridge is CPU-only: raw sockets + threads + the reference MercaHash V2.
$(B)/mercabridge$(EXE): src/mercabridge.c src/mercahash2.c src/sha3.c src/sha256.c \
    $(wildcard src/*.h) | $(B)
	$(CC) $(CFLAGS) -D_GNU_SOURCE -o $@ src/mercabridge.c src/mercahash2.c src/sha3.c src/sha256.c $(LDLIBS)

$(B)/bridge_selftest$(EXE): tests/bridge_selftest.c src/mercabridge.c \
    src/mercahash2.c src/sha3.c src/sha256.c $(wildcard src/*.h) | $(B)
	$(CC) $(CFLAGS) -O1 -D_GNU_SOURCE -Dmain=bridge_main -o $@ tests/bridge_selftest.c src/mercahash2.c src/sha3.c src/sha256.c $(LDLIBS)

$(B)/powcheck$(EXE): tests/powcheck.c src/mercahash2.c src/sha3.c src/sha256.c \
    src/mercahash2.h src/sha3.h src/sha256.h | $(B)
	$(CC) $(CFLAGS) -o $@ tests/powcheck.c src/mercahash2.c src/sha3.c src/sha256.c $(LDLIBS)

$(B)/testminer$(EXE): tests/testminer.c src/mercahash2.c src/sha3.c src/sha256.c \
    src/mercahash2.h src/sha3.h src/sha256.h | $(B)
	$(CC) $(CFLAGS) -o $@ tests/testminer.c src/mercahash2.c src/sha3.c src/sha256.c $(LDLIBS)

$(B)/loadtest$(EXE): tests/loadtest.c | $(B)
	$(CC) $(CFLAGS) -o $@ tests/loadtest.c $(LDLIBS)

# No node needed: C selftest, mock decoder selfcheck, then mock-node e2e
# (mock node + bridge + CPU test miner) with the tamper tests.
test: $(B)/bridge_selftest$(EXE) $(B)/mercabridge$(EXE) $(B)/powcheck$(EXE)
	$(B)/bridge_selftest$(EXE)
	python3 tests/mock_selfcheck.py
	./tests/run_mock_e2e.sh

# Backup nodes: two mock nodes; main goes into initial sync, comes back, is stopped and restarted, and the
# bridge must move to the backup and back while shares and blocks keep going. ~2 min, own target.
failover: build/mercabridge build/powcheck build/testminer
	./tests/run_failover_e2e.sh

# Text interface in a pseudo-terminal: screens, colours, settings keys, W save, L log, Q quit. ~1 min.
tui-test: build/mercabridge build/powcheck build/testminer
	python3 -I tests/tui_pty_test.py "$$(pwd)/build"

# Real regtest acceptance: needs mercaturad under $(MCA_DL) (default ~/dl/mercatura)
# or MERCATURAD=/path/to/mercaturad. SKIPs (exit 0) when the binary is absent.
regtest-e2e:
	./tests/run_regtest_e2e.sh

# Quiet-chain keepalive: >3 min, own target (not in 'make test').
keepalive: build/mercabridge build/powcheck
	./tests/keepalive_test.sh

# Abuse/robustness: oversize object, non-JSON, bad submit, idle + slow-loris
# timeouts, per-IP cap. ~2 min, own target (not in 'make test').
robustness: build/mercabridge build/powcheck
	./tests/robustness_test.sh

# Dialect replay: kobold / suggest_difficulty / d=<diff> / no-subscribe-params
# each against a live mock+bridge, verifying real shares. ~4 min.
dialects: build/mercabridge build/powcheck build/testminer
	./tests/run_dialect_replay.sh

# 500 fake workers x 1 share/s x 5 min against an ASan bridge.
loadtest:
	./tests/run_loadtest.sh

# Static x86-64 Linux binary + checksums, tagged mercabridge-<version>.tgz.
dist: $(B)/mercabridge
	@V=$$(./$(B)/mercabridge --version | awk '{print $$2}'); \
	rm -rf $(B)/dist; mkdir -p $(B)/dist/mercabridge-$$V; \
	cp $(B)/mercabridge $(B)/dist/mercabridge-$$V/mercabridge; \
	cp contrib/mercabridge.service $(B)/dist/mercabridge-$$V/; \
	cp README.md CHANGELOG.md LICENSE THIRD_PARTY_NOTICES.md $(B)/dist/mercabridge-$$V/; \
	cp -r docs contrib $(B)/dist/mercabridge-$$V/; \
	( cd $(B)/dist/mercabridge-$$V && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS ); \
	tar czf $(B)/mercabridge-$$V.tgz -C $(B)/dist mercabridge-$$V; \
	rm -rf $(B)/dist; \
	( cd $(B) && sha256sum mercabridge-$$V.tgz ); \
	echo "dist: $(B)/mercabridge-$$V.tgz"

clean:
	rm -rf $(B)
