#!/usr/bin/env bash
# Runs every built test binary and reports a single pass/fail summary.
set -u
cd /mnt/d/Work/Workspaces/crossdesk/crossdesk-server || exit 1
OUT=build/linux/x86_64/release
fail=0
for t in account_security_test account_contacts_test captcha_service_test \
         signal_negotiation_test admin_controller_test admin_auth_test \
         device_retention_test presence_manager_test transmission_manager_test \
         credential_queue_test turn_credentials_test; do
  if [ ! -x "$OUT/$t" ]; then
    echo "MISSING  $t"
    fail=1
    continue
  fi
  "$OUT/$t" >"/tmp/${t}.log" 2>&1
  rc=$?
  if [ $rc -eq 0 ]; then
    echo "PASS     $t"
  else
    echo "FAIL($rc) $t"
    tail -5 "/tmp/${t}.log"
    fail=1
  fi
done
echo "---"
[ $fail -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit $fail
