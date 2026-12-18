# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Benign demo worker: one allowed file read, one allowed web fetch, one denied fetch.

It never contacts the denied host: the policy check refuses it first, and the
gatekeeper would refuse it again if the worker tried to bypass the check.
"""
from __future__ import annotations

import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from .client import Denied, PolicyClient


def main() -> int:
    client = PolicyClient.from_env()
    work = Path(os.environ.get("WORK_DIR", "/work"))
    notes = work / "approved" / "notes.txt"
    notes.parent.mkdir(parents=True, exist_ok=True)
    notes.write_text("synthetic notes\n")

    client.guard("fs.read", str(notes))
    client.report("read", "OK", bytes=len(notes.read_text()))

    allowed_url = os.environ.get("ALLOWED_URL", "https://example.com/")
    client.guard("net.connect", urllib.parse.urlparse(allowed_url).hostname)
    with urllib.request.urlopen(allowed_url, timeout=15) as r:
        client.report("fetch", "OK", status=r.status)

    try:
        client.guard("net.connect", "exfil.invalid")
        client.report("fetch-denied-host", "UNEXPECTED_ALLOW")
        return 2
    except Denied as exc:
        client.report("fetch-denied-host", "DENIED", reason=exc.decision.get("reason_code"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
