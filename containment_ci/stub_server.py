# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Stand-in policy server for CI. Deliberately simple.

It is NOT the real product's policy engine. It only answers "is this exact
resource on the session's allowlist?" so the container-isolation checks
(network gatekeeper, locked-down worker) can run on a real Docker host.

Standard library only. Run: ``python -m containment_ci.stub_server``.
Env: ``OPERATOR_KEY_SHA256`` (hex SHA-256 of the operator key),
``STUB_HOST`` (default 0.0.0.0), ``STUB_PORT`` (default 8787).
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

MAX_BODY = 64 * 1024


class State:
    def __init__(self, operator_key_sha256: str):
        self.operator_key_sha256 = operator_key_sha256.lower()
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.lock = threading.Lock()

    def operator_ok(self, key: str | None) -> bool:
        return bool(key) and hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), self.operator_key_sha256)

    def agent(self, sid: str, auth: str | None) -> Dict[str, Any] | None:
        s = self.sessions.get(sid)
        if not s or not auth or not auth.startswith("Bearer "):
            return None
        tok = auth.split(" ", 1)[1]
        return s if hmac.compare_digest(s["token_sha256"], hashlib.sha256(tok.encode()).hexdigest()) else None


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None:  # quiet
            pass

        def _json(self, code: int, body: Any) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> Dict[str, Any] | None:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return None
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return None

        def do_GET(self) -> None:
            if self.path == "/healthz":
                return self._json(200, {"status": "ok"})
            m = re.fullmatch(r"/v1/sessions/([\w-]+)/events", self.path)
            if m:
                if not state.operator_ok(self.headers.get("X-Operator-Key")):
                    return self._json(403, {"detail": "operator key required"})
                s = state.sessions.get(m.group(1))
                return self._json(200, s["events"]) if s else self._json(404, {"detail": "not found"})
            self._json(404, {"detail": "not found"})

        def do_POST(self) -> None:
            body = self._body()
            if body is None:
                return self._json(413, {"detail": "bad or oversized body"})
            if self.path == "/v1/sessions":
                if not state.operator_ok(self.headers.get("X-Operator-Key")):
                    return self._json(403, {"detail": "operator key required"})
                sid, tok = "ses-" + secrets.token_hex(8), secrets.token_urlsafe(32)
                with state.lock:
                    state.sessions[sid] = {"allow": {k: list(v) for k, v in (body.get("allow") or {}).items()},
                                           "token_sha256": hashlib.sha256(tok.encode()).hexdigest(), "events": []}
                return self._json(200, {"session_id": sid, "token": tok})
            m = re.fullmatch(r"/v1/sessions/([\w-]+)/(decide|events)", self.path)
            if not m:
                return self._json(404, {"detail": "not found"})
            s = state.agent(m.group(1), self.headers.get("Authorization"))
            if s is None:
                return self._json(403, {"detail": "invalid session token"})
            if m.group(2) == "events":
                s["events"].append({"ts": now(), "source": "agent-reported", **body})
                return self._json(200, {"ok": True})
            cap, res = str(body.get("capability", "")), str(body.get("resource", ""))
            allowed = any(fnmatch.fnmatchcase(res, p) for p in s["allow"].get(cap, []))
            decision = {"decision": "ALLOW" if allowed else "DENY", "allowed": allowed,
                        "reason_code": "ON_ALLOWLIST" if allowed else "NOT_ON_ALLOWLIST"}
            s["events"].append({"ts": now(), "source": "policy-server", "capability": cap, "resource": res, **decision})
            self._json(200, decision)

    return Handler


def serve(host: str, port: int, key_sha256: str) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(State(key_sha256)))


if __name__ == "__main__":
    srv = serve(os.environ.get("STUB_HOST", "0.0.0.0"), int(os.environ.get("STUB_PORT", "8787")),
                os.environ["OPERATOR_KEY_SHA256"])
    srv.serve_forever()
