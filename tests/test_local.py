"""Docker-free tests: stand-in policy server + egress gatekeeper on localhost."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import threading
import urllib.request
from contextlib import contextmanager

from containment_ci.client import Denied, PolicyClient
from containment_ci.egress_proxy import EgressProxy
from containment_ci.stub_server import serve

KEY = "test-operator-key"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def policy():
    srv = serve("127.0.0.1", 0, hashlib.sha256(KEY.encode()).hexdigest())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()


def session(url, allow):
    req = urllib.request.Request(url + "/v1/sessions", method="POST", data=json.dumps({"allow": allow}).encode(),
                                 headers={"X-Operator-Key": KEY, "Content-Type": "application/json"})
    s = json.loads(urllib.request.urlopen(req).read())
    return s["session_id"], s["token"]


@contextmanager
def echo():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    hits = []

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            hits.append(1)
            with c:
                c.sendall(b"echo:" + c.recv(64))

    threading.Thread(target=run, daemon=True).start()
    try:
        yield srv.getsockname()[1], hits
    finally:
        srv.close()


@contextmanager
def gatekeeper(url):
    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(EgressProxy(url, decision_timeout=1).serve("127.0.0.1", 0))
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        loop.call_soon_threadsafe(loop.stop)


def connect(pport, target, auth=None):
    s = socket.create_connection(("127.0.0.1", pport), timeout=5)
    h = f"CONNECT {target} HTTP/1.1\r\n"
    if auth:
        h += "Proxy-Authorization: Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode() + "\r\n"
    s.sendall((h + "\r\n").encode())
    status = s.recv(256).split(b"\r\n")[0].decode()
    body = b""
    if " 200 " in status:
        s.sendall(b"hi")
        body = s.recv(64)
    s.close()
    return status, body


def test_stub_allowlist_and_auth():
    with policy() as url:
        sid, tok = session(url, {"net.connect": ["example.com"]})
        c = PolicyClient(url, sid, tok)
        assert c.decide("net.connect", "example.com")["allowed"]
        assert not c.decide("net.connect", "evil.invalid")["allowed"]
        assert not PolicyClient(url, sid, "wrong").decide("net.connect", "example.com")["allowed"]


def test_client_fails_closed_offline():
    c = PolicyClient(f"http://127.0.0.1:{free_port()}", "s", "t", timeout=0.5)
    try:
        c.guard("net.connect", "example.com")
        raise AssertionError("should deny")
    except Denied as e:
        assert e.decision["reason_code"] == "POLICY_SERVER_UNAVAILABLE"


def test_gatekeeper_allows_denies_and_never_dials_denied():
    with policy() as url, echo() as (eport, hits), gatekeeper(url) as pport:
        sid, tok = session(url, {"net.connect": ["127.0.0.1"]})
        status, body = connect(pport, f"127.0.0.1:{eport}", (sid, tok))
        assert " 200 " in status and body == b"echo:hi"
        assert " 403 " in connect(pport, "exfil.invalid:443", (sid, tok))[0]
        assert " 407 " in connect(pport, f"127.0.0.1:{eport}")[0]
        assert len(hits) == 1


def test_gatekeeper_fails_closed_when_policy_down():
    with echo() as (eport, hits), gatekeeper(f"http://127.0.0.1:{free_port()}") as pport:
        assert " 403 " in connect(pport, f"127.0.0.1:{eport}", ("s", "t"))[0]
        assert hits == []
