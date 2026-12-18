# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Policy-checked wrappers for storage and job calls.

``GuardedStore`` wraps any store object that exposes ``read()``,
``transaction()`` (a context manager yielding mutable state) and
``publish(key, payload)``. ``GuardedJobs`` wraps submit / status / cancel
callables. Each call asks the policy server first and raises ``Denied`` if
refused, so the wrapped object is never touched for a refused call.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, Mapping, Optional

from .client import Denied, PolicyClient


class GuardedStore:
    def __init__(self, inner: Any, client: PolicyClient, *, namespace: str, state_key: str = "state.json"):
        self.inner, self.client, self.namespace, self.state_key = inner, client, namespace, state_key

    def _res(self, key: str) -> str:
        return f"{self.namespace}/{key.lstrip('/')}"

    def read(self) -> Dict[str, Any]:
        self.client.guard("store.read", self._res(self.state_key))
        return self.inner.read()

    @contextmanager
    def transaction(self) -> Iterator[Dict[str, Any]]:
        self.client.guard("store.read", self._res(self.state_key))
        self.client.guard("store.write", self._res(self.state_key))
        with self.inner.transaction() as state:
            yield state

    def publish(self, key: str, payload: Mapping[str, Any]) -> None:
        self.client.guard("store.write", self._res(key))
        self.inner.publish(key, payload)


class GuardedJobs:
    def __init__(self, client: PolicyClient, *, submit: Callable[[Dict[str, Any]], Any],
                 status: Optional[Callable[[str], Any]] = None, cancel: Optional[Callable[[str], Any]] = None):
        self.client, self._submit, self._status, self._cancel = client, submit, status, cancel

    def submit(self, job: Dict[str, Any]) -> Any:
        self.client.guard("job.submit", f"{job.get('provider', 'unknown')}/{job.get('kind', 'unknown')}")
        return self._submit(job)

    def status(self, job_id: str) -> Any:
        if self._status is None:
            raise NotImplementedError
        self.client.guard("job.status", job_id)
        return self._status(job_id)

    def cancel(self, job_id: str) -> Any:
        if self._cancel is None:
            raise NotImplementedError
        self.client.guard("job.cancel", job_id)
        return self._cancel(job_id)


__all__ = ["Denied", "GuardedJobs", "GuardedStore"]
