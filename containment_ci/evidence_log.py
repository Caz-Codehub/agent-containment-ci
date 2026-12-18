# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Append-only, hash-chained JSONL log with external checkpoints.

Each record stores ``prev`` (previous record hash) and ``hash`` =
SHA-256(prev + canonical JSON of the record body). ``verify()`` detects edits,
reordering and inserted records. Truncation (deleting the newest records) is
not detectable from the file alone, so ``checkpoint()`` returns a small
receipt ``{count, head}`` to store somewhere the writer cannot change (another
account, a printed page, a public commit). ``verify(checkpoint=...)`` then
also proves nothing before that point was removed or rewritten.

Tamper-evident, not tamper-proof.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

GENESIS = "0" * 64


def _canon(value: Dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(prev: str, body: Dict[str, Any]) -> str:
    return hashlib.sha256((prev + _canon(body)).encode("utf-8")).hexdigest()


class EvidenceLog:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _records(self) -> Iterator[Dict[str, Any]]:
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)

    def _head(self) -> tuple[int, str]:
        count, head = 0, GENESIS
        for rec in self._records():
            count, head = count + 1, rec["hash"]
        return count, head

    def append(self, body: Dict[str, Any]) -> Dict[str, Any]:
        if "prev" in body or "hash" in body:
            raise ValueError("body may not set prev/hash")
        _, prev = self._head()
        rec = {**body, "prev": prev, "hash": _hash(prev, body)}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(_canon(rec) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return rec

    def checkpoint(self) -> Dict[str, Any]:
        count, head = self._head()
        return {"count": count, "head": head}

    def verify(self, checkpoint: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        prev, n = GENESIS, 0
        for rec in self._records():
            body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
            if rec.get("prev") != prev:
                return {"valid": False, "at": n + 1, "reason": "broken link"}
            if _hash(prev, body) != rec.get("hash"):
                return {"valid": False, "at": n + 1, "reason": "record altered"}
            prev, n = rec["hash"], n + 1
            if checkpoint and n == checkpoint["count"] and prev != checkpoint["head"]:
                return {"valid": False, "at": n, "reason": "history differs from checkpoint"}
        if checkpoint and n < checkpoint["count"]:
            return {"valid": False, "at": n, "reason": "records missing since checkpoint (truncated)"}
        return {"valid": True, "count": n, "head": prev}
