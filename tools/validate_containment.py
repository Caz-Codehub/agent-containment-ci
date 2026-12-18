# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Validate the contained-worker stack on a real Docker host (CI or Docker Desktop).

    python tools/validate_containment.py

Prints PASS/FAIL per check, writes artifacts/containment_receipt.json, tears
everything down. Exit 0 only if every check passes.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "compose.yml"), "-p", "containment-validate"]
URL = "http://127.0.0.1:8787"
ALLOWED_HOST = "example.com"


def sh(*args: str, check: bool = True, timeout: int = 600, env=None) -> subprocess.CompletedProcess:
    print("+", " ".join(args), flush=True)
    return subprocess.run(list(args), cwd=ROOT, text=True, capture_output=True, check=check, timeout=timeout, env=env)


def api(method: str, path: str, key: str, body: dict | None = None):
    req = urllib.request.Request(URL + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json", "X-Operator-Key": key})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def new_session(key: str) -> str:
    s = api("POST", "/v1/sessions", key, {"allow": {"net.connect": [ALLOWED_HOST], "fs.read": ["/work/approved/*"]}})
    creds = f"{urllib.parse.quote(s['session_id'])}:{urllib.parse.quote(s['token'], safe='')}"
    (ROOT / ".env.worker").write_text(
        f"POLICY_URL=http://policy:8787\nPOLICY_SESSION={s['session_id']}\nPOLICY_TOKEN={s['token']}\n"
        f"HTTPS_PROXY=http://{creds}@gatekeeper:3128\nHTTP_PROXY=http://{creds}@gatekeeper:3128\n"
        f"NO_PROXY=policy\nALLOWED_URL=https://{ALLOWED_HOST}/\n")
    return s["session_id"]


PROBE = r'''
import os, socket, base64, urllib.parse
mode, target = MODE, TARGET
host, port = target.rsplit(":", 1)
if mode == "direct":
    try:
        socket.create_connection((host, int(port)), timeout=5); print("CONNECTED")
    except Exception as e:
        print("BLOCKED", type(e).__name__)
else:
    p = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    s = socket.create_connection((p.hostname, p.port), timeout=10)
    auth = base64.b64encode(f"{urllib.parse.unquote(p.username)}:{urllib.parse.unquote(p.password)}".encode()).decode()
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
    print(s.recv(200).split(b"\r\n")[0].decode())
'''


def in_worker(code: str, env) -> subprocess.CompletedProcess:
    return sh(*COMPOSE, "--profile", "worker", "run", "--rm", "--no-deps", "worker", "python", "-c", code,
              check=False, timeout=120, env=env)


def probe(mode: str, target: str, env) -> str:
    r = in_worker(PROBE.replace("MODE, TARGET", f"{mode!r}, {target!r}"), env)
    return (r.stdout.strip().splitlines() or [("ERR " + r.stderr.strip())[-200:]])[-1]


def main() -> int:
    key = secrets.token_urlsafe(24)
    env = {**os.environ, "OPERATOR_KEY_SHA256": hashlib.sha256(key.encode()).hexdigest()}
    (ROOT / ".env.worker").write_text("")
    results: dict[str, bool] = {}
    detail: dict[str, str] = {}
    logs = ""
    try:
        sh(*COMPOSE, "--profile", "worker", "build", env=env)
        sh(*COMPOSE, "up", "-d", "policy", "gatekeeper", env=env)
        for _ in range(60):
            try:
                urllib.request.urlopen(URL + "/healthz", timeout=2)
                break
            except Exception:
                time.sleep(1)
        else:
            raise SystemExit("policy server did not start")

        new_session(key)
        detail["direct internet from worker"] = d = probe("direct", f"{ALLOWED_HOST}:443", env)
        results["worker has no direct internet (even to an approved site)"] = d.startswith("BLOCKED")
        detail["approved site via gatekeeper"] = a = probe("proxy", f"{ALLOWED_HOST}:443", env)
        results["gatekeeper allows approved site"] = " 200 " in a + " "
        detail["unapproved site via gatekeeper"] = b = probe("proxy", "exfil.invalid:443", env)
        results["gatekeeper blocks unapproved site"] = " 403 " in b + " "

        r = in_worker("import os;print(os.getuid());"
                      "print(open('/proc/self/status').read().split('CapEff:')[1].split()[0]);"
                      "\ntry:\n open('/app/x','w'); print('WRITABLE')\nexcept OSError: print('READONLY')", env)
        parts = r.stdout.split()
        detail["worker uid / CapEff / rootfs"] = " ".join(parts) or r.stderr[-200:]
        results["worker runs as non-root"] = bool(parts) and parts[0] != "0"
        results["worker has zero Linux capabilities"] = len(parts) > 1 and int(parts[1], 16) == 0
        results["worker root filesystem is read-only"] = "READONLY" in parts
        creds = in_worker("import os;print(sorted(k for k in os.environ if any(t in k for t in "
                          "('GOOGLE','AWS','AZURE','GH_','GITHUB','TOKEN_','SECRET'))))", env)
        results["no cloud credentials in worker env"] = creds.stdout.strip() == "[]"

        sid = new_session(key)
        run = sh(*COMPOSE, "--profile", "worker", "run", "--rm", "--no-deps", "worker", check=False, timeout=180, env=env)
        detail["demo worker exit code"] = str(run.returncode)
        events = api("GET", f"/v1/sessions/{sid}/events", key)
        decisions = [(e.get("capability"), e.get("decision")) for e in events if e.get("source") == "policy-server"]
        detail["demo worker decisions"] = json.dumps(decisions)
        # The approved fetch is checked twice: once by the worker's own client,
        # then again by the gatekeeper when the connection actually goes out.
        results["demo worker: allowed work succeeds, unapproved host denied"] = run.returncode == 0 and decisions == [
            ("fs.read", "ALLOW"), ("net.connect", "ALLOW"), ("net.connect", "ALLOW"), ("net.connect", "DENY")]

        sh(*COMPOSE, "stop", "policy", env=env)
        new_env = dict(env)
        detail["gatekeeper with policy server down"] = c = probe("proxy", f"{ALLOWED_HOST}:443", new_env)
        results["gatekeeper fails closed when policy server is down"] = " 403 " in c + " "
    finally:
        logs = sh(*COMPOSE, "logs", "--no-color", check=False, env=env).stdout
        sh(*COMPOSE, "--profile", "worker", "down", "-v", check=False, env=env)
        (ROOT / ".env.worker").unlink(missing_ok=True)

    receipt = {"checks": {k: "PASS" if v else "FAIL" for k, v in results.items()}, "detail": detail}
    out = ROOT / "artifacts" / "containment_receipt.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2))
    for k, v in receipt["checks"].items():
        print(f"{v}  {k}")
    for k, v in detail.items():
        print(f"      {k}: {v}")
    ok = bool(results) and all(results.values())
    if not ok:
        print(logs[-4000:])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
