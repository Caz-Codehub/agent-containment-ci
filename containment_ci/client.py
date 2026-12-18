# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Minimal policy client used by the worker and the egress proxy. Standard library only.

Any request that cannot reach the policy server is DENIED (fail closed).
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, Optional


class Denied(PermissionError):
    def __init__(self, decision: Dict[str, Any]):
        super().__init__(f"{decision.get('decision')} {decision.get('reason_code')}")
        self.decision = decision


class PolicyClient:
    def __init__(self, base_url: str, session_id: str, token: str, timeout: float = 3.0):
        self.base_url = base_url.rstrip("/")
        self.session_id = session_id
        self.token = token
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "PolicyClient":
        return cls(os.environ["POLICY_URL"], os.environ["POLICY_SESSION"], os.environ["POLICY_TOKEN"])

    def _post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}/v1/sessions/{self.session_id}{path}", method="POST",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read())

    def decide(self, capability: str, resource: str = "", **extra: Any) -> Dict[str, Any]:
        try:
            return self._post("/decide", {"capability": capability, "resource": resource,
                                          "request_id": uuid.uuid4().hex, **extra})
        except (urllib.error.URLError, OSError) as exc:
            return {"decision": "DENY", "allowed": False, "reason_code": "POLICY_SERVER_UNAVAILABLE",
                    "explanation": str(exc)}

    def guard(self, capability: str, resource: str = "", **extra: Any) -> Dict[str, Any]:
        d = self.decide(capability, resource, **extra)
        if not d.get("allowed"):
            raise Denied(d)
        return d

    def report(self, action: str, outcome: str, **detail: Any) -> None:
        try:
            self._post("/events", {"action": action, "outcome": outcome, "detail": detail})
        except Exception:
            pass
