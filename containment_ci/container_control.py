# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Stop or cut off a running container, and verify the result.

Uses the ``docker`` CLI only. Every call returns a result that says what was
*observed*, never what was merely requested:

- ``stop``: SIGTERM, wait, then SIGKILL if needed, then ``docker inspect`` to
  confirm the container is no longer running. States: stopped | failed | unknown.
- ``cut_network``: disconnect the container from every network, then confirm
  it has none left.
"""
from __future__ import annotations

import json
import subprocess
import time
from dataclasses import asdict, dataclass, field
from typing import List, Optional


def _docker(*args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def inspect(container: str) -> Optional[dict]:
    r = _docker("inspect", container)
    if r.returncode != 0:
        return None
    data = json.loads(r.stdout)
    return data[0] if data else None


def is_running(container: str) -> Optional[bool]:
    info = inspect(container)
    if info is None:
        return None  # gone or unknown
    return bool(info["State"]["Running"])


@dataclass
class ControlResult:
    action: str
    container: str
    state: str                       # stopped | failed | unknown | cut | partial
    verified: bool
    steps: List[str] = field(default_factory=list)
    exit_code: Optional[int] = None
    elapsed_s: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


def _wait_not_running(container: str, seconds: float) -> Optional[bool]:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        running = is_running(container)
        if running is False or running is None:
            return running
        time.sleep(0.2)
    return is_running(container)


def stop(container: str, grace_s: float = 5.0) -> ControlResult:
    start = time.monotonic()
    res = ControlResult("stop", container, "unknown", False)
    before = is_running(container)
    if before is None:
        res.steps.append("container not found")
        res.state, res.verified = "unknown", False
        return res
    if before is False:
        res.steps.append("already not running")
    else:
        r = _docker("kill", "--signal", "SIGTERM", container)
        res.steps.append(f"SIGTERM rc={r.returncode}")
        if _wait_not_running(container, grace_s) is True:
            r = _docker("kill", "--signal", "SIGKILL", container)
            res.steps.append(f"SIGKILL rc={r.returncode}")
            _wait_not_running(container, 10)
    final = is_running(container)
    info = inspect(container)
    if info is not None:
        res.exit_code = info["State"].get("ExitCode")
    if final is False:
        res.state, res.verified = "stopped", True
    elif final is True:
        res.state = "failed"
        res.steps.append("still running after SIGKILL")
    else:
        res.state = "unknown"
        res.steps.append("container disappeared before verification (e.g. --rm)")
    res.elapsed_s = round(time.monotonic() - start, 3)
    return res


def cut_network(container: str) -> ControlResult:
    start = time.monotonic()
    res = ControlResult("cut_network", container, "unknown", False)
    info = inspect(container)
    if info is None:
        res.steps.append("container not found")
        return res
    for net in list((info.get("NetworkSettings") or {}).get("Networks") or {}):
        r = _docker("network", "disconnect", "--force", net, container)
        res.steps.append(f"disconnect {net} rc={r.returncode}")
    after = inspect(container) or {}
    left = list(((after.get("NetworkSettings") or {}).get("Networks") or {}))
    if not left:
        res.state, res.verified = "cut", True
    else:
        res.state = "partial"
        res.steps.append(f"still attached: {left}")
    res.elapsed_s = round(time.monotonic() - start, 3)
    return res
