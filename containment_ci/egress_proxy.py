# Copyright (c) 2026 the owner of the Caz-Codehub GitHub account. All rights reserved. See LICENSE.
"""Egress gatekeeper: the only network path out of a contained worker.

The worker sits on an internal-only Docker network. Its sole route out is this
proxy, which asks the policy server about every destination *before* opening
any upstream connection. Missing credentials: 407. Denied, unknown session or
policy server down: 403, and nothing is dialled.

HTTPS via ``CONNECT host:port``; plain HTTP via absolute-URI requests. The
worker authenticates with ``HTTPS_PROXY=http://SESSION:TOKEN@gatekeeper:3128``.
Standard library only. Run: ``python -m containment_ci.egress_proxy``.
"""
from __future__ import annotations

import asyncio
import base64
import os
import urllib.parse
from typing import Optional, Tuple

from .client import PolicyClient

MAX_HEADER = 16 * 1024


def _parse_auth(headers: dict) -> Optional[Tuple[str, str]]:
    value = headers.get("proxy-authorization", "")
    if not value.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(value.split(" ", 1)[1].strip()).decode("utf-8")
    except Exception:
        return None
    session, _, token = raw.partition(":")
    return (urllib.parse.unquote(session), urllib.parse.unquote(token)) if session and token else None


class EgressProxy:
    def __init__(self, control_plane_url: str, decision_timeout: float = 3.0):
        self.control_plane_url = control_plane_url
        self.decision_timeout = decision_timeout
        self.decisions: list = []  # in-process record for tests / diagnostics

    async def _decide(self, auth: Tuple[str, str], host: str, port: int) -> dict:
        client = PolicyClient(self.control_plane_url, auth[0], auth[1], timeout=self.decision_timeout)
        # urllib is blocking: run in a thread so one slow decision doesn't stall others.
        return await asyncio.to_thread(client.decide, "net.connect", host)

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, code: int, reason: str, body: str = "") -> None:
        payload = body.encode()
        writer.write(f"HTTP/1.1 {code} {reason}\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n"
                     f"Content-Type: text/plain\r\n\r\n".encode() + payload)
        try:
            await writer.drain()
        finally:
            writer.close()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            writer.close()
            return
        if len(head) > MAX_HEADER:
            return await self._reply(writer, 431, "Request Header Fields Too Large")
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            return await self._reply(writer, 400, "Bad Request")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if method.upper() == "CONNECT":
            host, _, port_s = target.rpartition(":")
            port = int(port_s) if port_s.isdigit() else 443
        else:
            parsed = urllib.parse.urlsplit(target)
            if parsed.scheme != "http" or not parsed.hostname:
                return await self._reply(writer, 400, "Bad Request", "absolute http:// URI or CONNECT required")
            host, port = parsed.hostname, parsed.port or 80
        host = host.strip("[]").lower()

        auth = _parse_auth(headers)
        if auth is None:
            writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"gatekeeper\"\r\n"
                         b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        decision = await self._decide(auth, host, port)
        self.decisions.append((host, port, decision.get("decision"), decision.get("reason_code")))
        if not decision.get("allowed"):
            return await self._reply(writer, 403, "Forbidden by policy",
                                     f"{decision.get('decision')} {decision.get('reason_code')}\n")

        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10)
        except Exception as exc:
            return await self._reply(writer, 502, "Bad Gateway", f"{type(exc).__name__}\n")

        if method.upper() == "CONNECT":
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
        else:
            # Forward the request line in origin form, minus proxy credentials.
            parsed = urllib.parse.urlsplit(target)
            path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
            kept = [l for l in lines[1:] if l and not l.lower().startswith(("proxy-authorization", "proxy-connection"))]
            up_writer.write((f"{method} {path} {version}\r\n" + "\r\n".join(kept) + "\r\n\r\n").encode("latin-1"))
            await up_writer.drain()

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while data := await src.read(65536):
                    dst.write(data)
                    await dst.drain()
            except (ConnectionError, asyncio.CancelledError):
                pass
            finally:
                dst.close()

        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    async def serve(self, host: str = "0.0.0.0", port: int = 3128) -> asyncio.base_events.Server:
        return await asyncio.start_server(self.handle, host, port, limit=MAX_HEADER * 2)


async def _main() -> None:
    proxy = EgressProxy(os.environ.get("POLICY_URL", "http://policy:8787"))
    server = await proxy.serve(os.environ.get("PROXY_HOST", "0.0.0.0"),
                               int(os.environ.get("PROXY_PORT", "3128")))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
