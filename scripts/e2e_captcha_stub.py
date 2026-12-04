#!/usr/bin/env python3
"""End-to-end proof of the captcha login chain against a stub sidecar.

Flow the server is supposed to enforce:

  0. register           user_id "" + device key  -> server mints a device id
  1. login, no ticket   -> CAPTCHA_REQUIRED / captcha_ticket_state=missing
  2. solve the puzzle   GET /api/captcha/challenge, POST /api/captcha/verify
  3. login with ticket  -> success, and a long-lived device_login_ticket
  4. replay the ticket  -> rejected again (tickets are single use)
  5. login with the device ticket -> success, no puzzle

Everything talks to the real server binary over wss://; only the captcha
sidecar is stubbed (see stub_captcha_sidecar.py).

Usage: e2e_captcha_stub.py <port> [host]
"""
import asyncio
import json
import ssl
import sys
import urllib.request

import websockets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

SOLVE = "135,131"
FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name}  {detail}")
        FAILURES.append(name)


def http_json(method, url, payload=None):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    # The dev server uses a self-signed cert; real clients pin the key instead.
    insecure = ssl.create_default_context()
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=10, context=insecure) as resp:
        return json.loads(resp.read().decode())


def make_identity():
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return key, pub.hex()


def sign(key, device_id, public_key, nonce):
    transcript = json.dumps(
        ["crossdesk.device-login.v1", device_id, public_key, nonce],
        separators=(",", ":"),
    )
    return key.sign(transcript.encode()).hex()


async def recv(ws, timeout=10):
    raw = await asyncio.wait_for(ws.recv(), timeout=timeout)
    return json.loads(raw)


async def login(url, ctx, device_id, key, public_key, captcha_ticket=None):
    """One login attempt: ask for a nonce, sign it, submit."""
    async with websockets.connect(url, ssl=ctx, max_size=None) as ws:
        await ws.send(json.dumps({
            "type": "login",
            "user_id": device_id,
            "device_key": {"version": 1, "public_key": public_key},
        }))
        reply = await recv(ws)
        if reply.get("type") != "login_challenge":
            return reply, None
        nonce = reply.get("nonce", "")
        proof = {
            "version": 1,
            "public_key": public_key,
            "signature": sign(key, device_id, public_key, nonce),
            "nonce": nonce,
        }
        message = {"type": "login", "user_id": device_id, "device_key": proof}
        if captcha_ticket is not None:
            message["captcha_ticket"] = captcha_ticket
        await ws.send(json.dumps(message))
        return await recv(ws), reply


async def main():
    port = sys.argv[1] if len(sys.argv) > 1 else "18496"
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    base = f"https://{host}:{port}"
    url = f"wss://{host}:{port}"

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    key, public_key = make_identity()

    print("== 0. register a brand new device ==")
    reply, _ = await login(url, ctx, "", key, public_key)
    check("registration succeeded", reply.get("status") == "success", reply)
    assigned = reply.get("user_id", "")
    device_id = assigned.split("@", 1)[0]
    check("server assigned a device id", bool(device_id), assigned)
    check("registration returns no device ticket yet",
          not reply.get("device_login_ticket"), reply)
    if FAILURES:
        return

    print("== 1. a known device must solve the puzzle before logging in ==")
    reply, _ = await login(url, ctx, device_id, key, public_key)
    check("login refused", reply.get("status") == "fail", reply)
    check("error_code is CAPTCHA_REQUIRED",
          reply.get("error_code") == "CAPTCHA_REQUIRED", reply)
    check("captcha_ticket_state is missing",
          reply.get("captcha_ticket_state") == "missing", reply)

    print("== 2. challenge + verify ==")
    challenge = http_json("GET", f"{base}/api/captcha/challenge")
    check("challenge builder", challenge.get("builder") == "slide-default", challenge)
    check("challenge image is bare base64",
          not challenge.get("master_image", "").startswith("data:"), "prefix leaked")
    check("challenge has display position",
          isinstance(challenge.get("display_x"), int), challenge)
    check("challenge leaks no sidecar key",
          "captcha_key" not in challenge and "captchaKey" not in challenge, challenge)
    challenge_id = challenge.get("challenge_id", "")

    verdict = http_json("POST", f"{base}/api/captcha/verify",
                        {"challenge_id": challenge_id, "value": SOLVE})
    check("verify returns a ticket", len(verdict.get("ticket", "")) == 43, verdict)
    check("verify reports a 5 minute ttl", verdict.get("expires_in") == 300, verdict)
    ticket = verdict.get("ticket", "")

    print("== 3. login with the one-shot ticket ==")
    reply, _ = await login(url, ctx, device_id, key, public_key, ticket)
    check("login succeeded", reply.get("status") == "success", reply)
    check("login reports the device id", reply.get("user_id") == device_id, reply)
    device_ticket = reply.get("device_login_ticket", "")
    check("server issued a long-lived device ticket", bool(device_ticket), reply)
    check("device ticket expiry is reported",
          isinstance(reply.get("device_login_ticket_expires_at"), int), reply)

    print("== 4. the one-shot ticket must not work twice ==")
    reply, _ = await login(url, ctx, device_id, key, public_key, ticket)
    check("replayed ticket is rejected",
          reply.get("error_code") == "CAPTCHA_REQUIRED", reply)

    print("== 5. the device ticket skips the puzzle ==")
    reply, _ = await login(url, ctx, device_id, key, public_key, device_ticket)
    check("device ticket logs in without a puzzle",
          reply.get("status") == "success", reply)
    check("no new one-shot ticket leaked",
          reply.get("captcha_ticket_state") is None, reply)

    with urllib.request.urlopen("http://127.0.0.1:18080/__stub/seen", timeout=5) as resp:
        seen = json.loads(resp.read().decode())
    gets = [s for s in seen["seen"] if "get-data" in s[1]]
    posts = [s for s in seen["seen"] if s[0] == "POST"]
    check("sidecar served get-data", len(gets) >= 1, gets)
    check("sidecar served check-data", len(posts) >= 1, posts)
    print(f"  (sidecar saw {len(gets)} get-data, {len(posts)} check-data)")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        print()
        if FAILURES:
            print(f"FAILED {len(FAILURES)}: {FAILURES}")
            sys.exit(1)
        print("ALL PASSED")
