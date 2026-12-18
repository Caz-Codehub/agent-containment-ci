# agent-containment-ci

A small, self-contained harness that checks container isolation for an AI-agent worker on a real Docker host:

- the worker has **no direct internet** (internal-only Docker network);
- its only way out is an **egress gatekeeper** that asks a policy server about each destination before connecting, and **fails closed** if the policy server is down;
- the worker runs **non-root, read-only, with zero Linux capabilities and no cloud credentials**.

The policy server here (`containment_ci/stub_server.py`) is a deliberately simple **stand-in**: it only checks an exact allowlist. It is not a production policy engine.

```bash
python -m pytest -q                    # Docker-free tests
python tools/validate_containment.py   # full Docker check (needs Docker / Docker Desktop)
```

CI (`.github/workflows/ci.yml`) runs both on every push and uploads `containment_receipt.json`.
