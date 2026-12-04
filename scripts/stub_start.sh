#!/usr/bin/env bash
# Start the stub captcha sidecar on 127.0.0.1:18080 and prove get-data works.
set -u
cd /mnt/d/Work/Workspaces/crossdesk/crossdesk-server || exit 1

pkill -f 'stub_captcha_sidecar\.py' >/dev/null 2>&1
pkill -f 'crossdesk_server 18' >/dev/null 2>&1
sleep 1

nohup python3 scripts/stub_captcha_sidecar.py 18080 >/tmp/stub.log 2>&1 &
sleep 2

echo "--- get-data ---"
curl -s "http://127.0.0.1:18080/api/v1/public/get-data?id=slide-default" | head -c 300
echo
echo "--- unknown builder ---"
curl -s "http://127.0.0.1:18080/api/v1/public/get-data?id=nope"
echo
echo "--- missing id ---"
curl -s "http://127.0.0.1:18080/api/v1/public/get-data"
echo
echo "--- stub log ---"
cat /tmp/stub.log
