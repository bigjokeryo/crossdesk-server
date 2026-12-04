#!/usr/bin/env bash
# End-to-end captcha chain against the STUB sidecar (no real puzzle needed).
#
#   stub sidecar on 127.0.0.1:18080
#   server      on 127.0.0.1:$PORT with CROSSDESK_CAPTCHA_ADDR pointed at it
#   driver      scripts/e2e_captcha_stub.py
#
# Uses its own database on purpose: the live DB has a real account, and an
# account-gated server answers "account REQUIRED" to any unbound device, which
# would mask the captcha behaviour we are testing here.
set -u
ROOT=/mnt/d/Work/Workspaces/crossdesk/crossdesk-server
cd "$ROOT" || exit 1
BIN=$ROOT/build/linux/x86_64/release/crossdesk_server
PORT=${1:-18496}
SLOG=/tmp/e2e-stub-server.log
STUBLOG=/tmp/e2e-stub-sidecar.log
DB=/tmp/e2e-captcha-stub.db
# The server needs a real certificate chain and key; reuse the ones the dev
# deployment already has unless the caller points at another directory.
CERTS=${CROSSDESK_CERTS_DIR:-/var/lib/crossdesk/certs}

fail() { echo "FATAL: $*"; exit 1; }

# A stale server on the port silently hijacks the test; always start clean.
pkill -9 -f 'crossdesk_server' >/dev/null 2>&1
pkill -9 -f 'stub_captcha_sidecar\.py' >/dev/null 2>&1
sleep 2
rm -f "$DB" "$DB-wal" "$DB-shm" "$SLOG" "$STUBLOG"

echo "=== boot stub sidecar ==="
nohup python3 scripts/stub_captcha_sidecar.py 18080 >"$STUBLOG" 2>&1 &
STUB_PID=$!
for _ in $(seq 1 20); do
  code=$(curl -s -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:18080/api/v1/public/get-data?id=slide-default")
  [ "$code" = "200" ] && break
  sleep 0.3
done
[ "$code" = "200" ] || fail "stub sidecar did not come up (HTTP $code)"
echo "  stub PID=$STUB_PID http=$code"

echo "=== boot server ==="
CROSSDESK_CAPTCHA_ADDR=127.0.0.1:18080 \
CROSSDESK_CAPTCHA_BUILDER=slide-default \
CROSSDESK_CERTS_DIR="$CERTS" \
CROSSDESK_DB_PATH="$DB" \
"$BIN" "$PORT" >"$SLOG" 2>&1 &
SRV_PID=$!
cleanup() {
  kill -9 "$SRV_PID" >/dev/null 2>&1
  kill -9 "$STUB_PID" >/dev/null 2>&1
}
trap cleanup EXIT
for _ in $(seq 1 40); do
  grep -q 'waiting for connections' "$SLOG" && break
  sleep 0.3
done
kill -0 "$SRV_PID" 2>/dev/null || { tail -20 "$SLOG"; fail "server died on boot"; }
grep -E 'Captcha gate|TLS material|waiting for connections' "$SLOG" | head -4

echo "=== drive the chain ==="
python3 scripts/e2e_captcha_stub.py "$PORT"
drv=$?

echo "=== server log (captcha/account lines) ==="
grep -E 'CAPTCHA|captcha|login' "$SLOG" | tail -15

echo
echo "=== stub sidecar hits ==="
curl -s http://127.0.0.1:18080/__stub/seen | head -c 600; echo

if [ $drv -ne 0 ]; then
  echo "E2E FAILED"
  exit 1
fi
echo "E2E PASSED"
