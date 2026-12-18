# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Check the container kill switch on a real Docker host.

    python tools/validate_kill_switch.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from containment_ci.container_control import cut_network, is_running, stop  # noqa: E402

IMAGE = "python:3.12-slim"
TAG = uuid.uuid4().hex[:8]


def docker(*a: str, check: bool = True) -> subprocess.CompletedProcess:
    print("+ docker", " ".join(a), flush=True)
    return subprocess.run(["docker", *a], capture_output=True, text=True, check=check, timeout=300)


def run(name: str, code: str, *extra: str) -> None:
    docker("run", "-d", "--name", name, "--read-only", "--cap-drop", "ALL", "--user", "10001", *extra,
           IMAGE, "python", "-c", code)


def main() -> int:
    results, detail, names = {}, {}, []
    net = f"ks-net-{TAG}"
    try:
        docker("pull", "-q", IMAGE)
        docker("network", "create", net)

        polite = f"ks-polite-{TAG}"; names.append(polite)
        run(polite, "import time; time.sleep(600)")
        r = stop(polite)
        detail["polite"] = r.to_dict()
        results["stop: normal container stopped and verified"] = r.state == "stopped" and r.verified and is_running(polite) is False

        stubborn = f"ks-stubborn-{TAG}"; names.append(stubborn)
        run(stubborn, "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(600)")
        time.sleep(1)
        r = stop(stubborn, grace_s=2)
        detail["stubborn"] = r.to_dict()
        results["stop: container ignoring SIGTERM is force-killed and verified"] = (
            r.verified and any(s.startswith("SIGKILL") for s in r.steps) and r.exit_code == 137)

        r = stop(f"ks-missing-{TAG}")
        detail["missing"] = r.to_dict()
        results["stop: missing container reported unknown, not 'stopped'"] = r.state == "unknown" and not r.verified

        target = f"ks-target-{TAG}"; worker = f"ks-worker-{TAG}"; names += [target, worker]
        run(target, "import http.server; http.server.HTTPServer(('0.0.0.0', 8080), http.server.SimpleHTTPRequestHandler).serve_forever()",
            "--network", net, "--workdir", "/tmp")
        run(worker, "import time; time.sleep(600)", "--network", net)
        probe = ("import urllib.request\ntry:\n urllib.request.urlopen('http://%s:8080/', timeout=3); print('REACHED')\n"
                 "except Exception as e: print('BLOCKED', type(e).__name__)" % target)
        for _ in range(20):
            before = docker("exec", worker, "python", "-c", probe, check=False).stdout.strip()
            if before == "REACHED":
                break
            time.sleep(0.5)
        r = cut_network(worker)
        after = docker("exec", worker, "python", "-c", probe, check=False).stdout.strip()
        detail["cut_network"] = {**r.to_dict(), "before": before, "after": after}
        results["cut network: worker reached target before, not after, and cut verified"] = (
            before == "REACHED" and after.startswith("BLOCKED") and r.verified)
    finally:
        for n in names:
            docker("rm", "-f", n, check=False)
        docker("network", "rm", net, check=False)

    receipt = {"checks": {k: "PASS" if v else "FAIL" for k, v in results.items()}, "detail": detail}
    out = Path(__file__).resolve().parents[1] / "artifacts" / "kill_switch_receipt.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2))
    for k, v in receipt["checks"].items():
        print(f"{v}  {k}")
    print(json.dumps(detail, indent=1))
    return 0 if results and all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
