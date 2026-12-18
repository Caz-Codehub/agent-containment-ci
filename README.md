# agent-containment-ci

A small, self-contained harness that checks container isolation for an AI-agent worker on a real Docker host:

- the worker has **no direct internet** (internal-only Docker network);
- its only way out is an **egress gatekeeper** that asks a policy server about each destination before connecting, and **fails closed** if the policy server is down;
- the worker runs **non-root, read-only, with zero Linux capabilities and no cloud credentials**.

Also included, each tested in CI:

- `containment_ci/container_control.py`: stop a container (SIGTERM, then SIGKILL) or cut all its networks, and report only what was **verified** (`tools/validate_kill_switch.py`).
- `containment_ci/guarded.py`: wrappers that ask the policy server before any storage read/write/publish or job submit/status/cancel.
- `containment_ci/evidence_log.py`: append-only hash-chained log with external checkpoints that detect edits, reordering and truncation.

The policy server here (`containment_ci/stub_server.py`) is a deliberately simple **stand-in**: it only checks an exact allowlist. It is not a production policy engine.

```bash
python -m pytest -q                    # Docker-free tests
python tools/validate_containment.py   # full Docker check (needs Docker / Docker Desktop)
```

CI (`.github/workflows/ci.yml`) runs both on every push and uploads `containment_receipt.json`.

## License

All rights reserved. See `LICENSE`. Viewing is allowed; copying, modifying or reusing this code is not, without written permission.
