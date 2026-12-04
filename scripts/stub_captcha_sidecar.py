#!/usr/bin/env python3
"""A stub go-captcha-service sidecar.

Speaks the subset of the 1.0.5 public API that the CrossDesk server uses, so the
real server binary can be driven end to end without a real captcha in the loop:

  GET  /api/v1/public/get-data?id=<builder>
       -> one fixed challenge. The answer is always SOLVE_X,SOLVE_Y.
  POST /api/v1/public/check-data  {id, captchaKey, value}
       -> {"code":200,"data":"ok"} when value == SOLVE_X,SOLVE_Y, else failure.
  GET  /api/v1/public/check-status?captchaKey=<key>
  GET  /__stub/seen
       -> diagnostics: every request received, so a test can prove the server
          actually talked to this sidecar.

Deliberately strict in the same places the real sidecar is: code 200 on success
(not 0), data URI prefixes on the images, camelCase check-data fields, and one
shot per captchaKey.
"""
import base64
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

SOLVE_X = 135
SOLVE_Y = 131

# A 4x4 JPEG and a 2x2 PNG would be dishonest; keep tiny but valid headers so a
# client that sniffs magic bytes still sees the right formats.
MASTER_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a"
    "HBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPDIzM//AABEIAAEAAQMBIgACEQEDEQH/xAAVAAEB"
    "AAAAAAAAAAAAAAAAAAAAB//EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAQUCf//EABQQAQAA"
    "AAAAAAAAAAAAAAAAAAD/2gAIAQMBAT8Bf//EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQIBAT8B"
    "f//EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEABj8Cf//EABQQAQAAAAAAAAAAAAAAAAAAAAD/"
    "2gAIAQEAAT8hf//Z"
)
TILE_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAFElEQVR4nGP8z8DAwMDAxMDAwMAA"
    "AAAPAAH8n4mAAAAAAElFTkSuQmCC"
)

_lock = threading.Lock()
_issued = []
_seen = []
_used = set()
_counter = [0]


def _ok(data):
    return {"code": 200, "message": "success", "data": data}


def _err(code, message):
    return {"code": code, "message": message}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[stub] " + (fmt % args) + "\n")

    def _send(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        with _lock:
            _seen.append(("GET", self.path))

        if parsed.path == "/api/v1/public/get-data":
            builder = (query.get("id") or [""])[0]
            if not builder:
                self._send(_err(400, "missing id parameter"))
                return
            if builder != "slide-default":
                self._send(_err(404, "captcha type not found"))
                return
            with _lock:
                _counter[0] += 1
                key = str(2128834988286676000 + _counter[0])
                _issued.append(key)
            self._send(_ok({
                "captcha_key": key,
                "master_image_base64": "data:image/jpeg;base64,"
                                        + base64.b64encode(MASTER_JPEG).decode(),
                "thumb_image_base64": "data:image/png;base64,"
                                      + base64.b64encode(TILE_PNG).decode(),
                "master_width": 300,
                "master_height": 220,
                "thumb_width": 65,
                "thumb_height": 65,
                "display_x": 19,
                "display_y": 17,
                "id": builder,
            }))
            return

        if parsed.path == "/api/v1/public/check-status":
            key = (query.get("captchaKey") or [""])[0]
            with _lock:
                if key in _used:
                    status = 2
                elif key in _issued:
                    status = 0
                else:
                    status = 1
            self._send(_ok({"status": status}))
            return

        if parsed.path == "/__stub/seen":
            with _lock:
                self._send({"seen": _seen, "issued": _issued,
                            "used": sorted(_used)})
            return

        self._send(_err(404, "not found"), status=404)

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        with _lock:
            _seen.append(("POST", self.path, raw.decode("utf-8", "replace")))

        if parsed.path == "/__stub/reset":
            with _lock:
                _used.clear()
            self._send({"reset": True})
            return

        if parsed.path != "/api/v1/public/check-data":
            self._send(_err(404, "not found"), status=404)
            return

        try:
            body = json.loads(raw.decode())
        except Exception:
            self._send(_err(400, "invalid json"))
            return

        key = body.get("captchaKey") or ""
        value = body.get("value") or ""
        with _lock:
            already = key in _used
            if not already:
                _used.add(key)

        if not key or not value:
            self._send(_err(400, "missing parameter"))
            return
        if already:
            # Exactly like the real sidecar: the key is spent, answer or not.
            self._send(_ok("failure"))
            return
        expect = f"{SOLVE_X},{SOLVE_Y}"
        self._send(_ok("ok" if value == expect else "failure"))


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"[stub] listening on 127.0.0.1:{port}, "
                     f"answer is {SOLVE_X},{SOLVE_Y}\n")
    sys.stderr.flush()
    server.serve_forever()


if __name__ == "__main__":
    main()
