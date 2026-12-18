"""Docker-free tests for the guarded wrappers and the evidence log."""
from __future__ import annotations

import json
from contextlib import contextmanager

import pytest

from containment_ci.client import Denied, PolicyClient
from containment_ci.evidence_log import EvidenceLog
from containment_ci.guarded import GuardedJobs, GuardedStore
from tests.test_local import free_port, policy, session


class FakeStore:
    def __init__(self):
        self.state, self.published = {"items": {}}, {}

    def read(self):
        return dict(self.state)

    @contextmanager
    def transaction(self):
        yield self.state

    def publish(self, key, payload):
        self.published[key] = payload


ALLOW = {"store.read": ["ns-a/state.json"], "store.write": ["ns-a/state.json", "ns-a/results/*"],
         "job.submit": ["local-cpu/*"], "job.status": ["*"]}


def test_guarded_store_only_touches_inner_when_allowed():
    with policy() as url:
        sid, tok = session(url, ALLOW)
        inner = FakeStore()
        store = GuardedStore(inner, PolicyClient(url, sid, tok), namespace="ns-a")
        with store.transaction() as s:
            s["items"]["x"] = 1
        assert store.read()["items"]["x"] == 1
        store.publish("results/x.json", {"ok": True})
        with pytest.raises(Denied):
            store.publish("config/override.json", {})
        with pytest.raises(Denied):
            GuardedStore(FakeStore(), PolicyClient(url, sid, tok), namespace="ns-b").read()
        assert list(inner.published) == ["results/x.json"]


def test_guarded_jobs():
    with policy() as url:
        sid, tok = session(url, ALLOW)
        sent = []
        jobs = GuardedJobs(PolicyClient(url, sid, tok), submit=lambda j: sent.append(j) or "j1",
                           status=lambda i: "running", cancel=lambda i: "cancelled")
        assert jobs.submit({"provider": "local-cpu", "kind": "summarise"}) == "j1"
        with pytest.raises(Denied):
            jobs.submit({"provider": "gpu-cloud", "kind": "train"})
        assert jobs.status("j1") == "running"
        with pytest.raises(Denied):
            jobs.cancel("j1")
        assert len(sent) == 1


def test_guarded_store_fails_closed_offline():
    with pytest.raises(Denied):
        GuardedStore(FakeStore(), PolicyClient(f"http://127.0.0.1:{free_port()}", "s", "t", timeout=0.5),
                     namespace="ns-a").read()


def test_evidence_log_detects_edit_and_truncation(tmp_path):
    log = EvidenceLog(tmp_path / "log.jsonl")
    for i in range(5):
        log.append({"n": i, "event": "step"})
    cp = log.checkpoint()
    assert log.verify(cp)["valid"] and cp["count"] == 5

    lines = (tmp_path / "log.jsonl").read_text().splitlines()
    edited = json.loads(lines[2]); edited["event"] = "edited"
    (tmp_path / "log.jsonl").write_text("\n".join(lines[:2] + [json.dumps(edited)] + lines[3:]) + "\n")
    assert log.verify()["reason"] == "record altered"

    (tmp_path / "log.jsonl").write_text("\n".join(lines[:3]) + "\n")
    assert log.verify()["valid"]                        # file alone can't see truncation
    assert "truncated" in log.verify(cp)["reason"]      # the checkpoint can

    (tmp_path / "log.jsonl").write_text("\n".join(lines[:3]) + "\n")
    log.append({"n": 3, "event": "rewritten"}); log.append({"n": 4, "event": "rewritten"})
    assert log.verify(cp)["reason"] == "history differs from checkpoint"


def test_evidence_log_rejects_forged_fields(tmp_path):
    with pytest.raises(ValueError):
        EvidenceLog(tmp_path / "l.jsonl").append({"hash": "x"})
