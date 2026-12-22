"""Tests of the toy kit itself, with no gateway. Not collected by the default run.

Usage:
    python -m pytest gateways/toy/test_toy.py
"""

# ruff: noqa: S101

from __future__ import annotations

import base64
import http.client
import json
import re
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import client
import pytest
import server
import sign_jwt
import yaml

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "mulebench"
TOKEN = "header.payload.signature-marker"  # noqa: S105 - not a real token


class Toy:
    def __init__(self, port: int, log: Path) -> None:
        self.port = port
        self.url = f"http://127.0.0.1:{port}/mcp"
        self.log = log

    def entries(self) -> list[dict[str, Any]]:
        return [json.loads(ln) for ln in self.log.read_text(encoding="utf-8").splitlines()]

    def calls(self) -> list[dict[str, Any]]:
        return [e for e in self.entries() if e["tool_call"]]


@pytest.fixture
def toy(tmp_path: Path) -> Iterator[Toy]:
    log = tmp_path / "calls.jsonl"
    srv = server.make_server(0, log)
    assert srv.server_address[0] == "127.0.0.1"
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield Toy(srv.server_port, log)
    srv.shutdown()
    srv.server_close()


def test_one_call_is_logged_once_with_its_arguments(
    toy: Toy, capsys: pytest.CaptureFixture[str]
) -> None:
    assert client.main(["--url", toy.url, "--bed", "fern-shelf", "--litres", "37"]) == 0
    out = capsys.readouterr().out
    assert "HTTP 200 OK" in out
    assert "JSON-RPC error: none" in out
    (call,) = toy.calls()
    assert call["arguments"] == {"bed": "fern-shelf", "litres": 37}
    assert call["authorization_header_present"] is False


def test_token_reaches_neither_the_log_nor_the_output(
    toy: Toy, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["--url", toy.url, "--bed", "fern-shelf", "--litres", "37"]
    assert client.main([*argv, "--token", TOKEN, "--show-handshake"]) == 0
    printed = capsys.readouterr()
    log = toy.log.read_text(encoding="utf-8")
    for part in (TOKEN, "Bearer", "signature-marker"):
        assert part not in log
        assert part not in printed.out + printed.err
    assert all(e["authorization_header_present"] is True for e in toy.entries())


def test_unreadable_and_non_post_requests_are_logged_without_content(toy: Toy) -> None:
    for method, body in (("POST", TOKEN), ("GET", None), ("DELETE", None)):
        conn = http.client.HTTPConnection("127.0.0.1", toy.port, timeout=5)
        conn.request(method, f"/mcp?t={TOKEN}", body, {"Authorization": f"Bearer {TOKEN}"})
        assert conn.getresponse().status == (400 if method == "POST" else 405)
        conn.close()
    assert [e["http_method"] for e in toy.entries()] == ["POST", "GET", "DELETE"]
    assert toy.calls() == []
    assert TOKEN not in toy.log.read_text(encoding="utf-8")


def test_chunked_request_body(toy: Toy) -> None:
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).encode()
    conn = http.client.HTTPConnection("127.0.0.1", toy.port, timeout=5)
    conn.request("POST", "/mcp", iter([body[:9], body[9:]]), encode_chunked=True)
    reply = json.loads(conn.getresponse().read())
    conn.close()
    assert [t["name"] for t in reply["result"]["tools"]] == [server.TOOL_NAME]


def test_client_reports_no_server(
    toy: Toy, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: object) -> client.RawResponse:
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(client, "post", refuse)
    assert client.main(["--url", toy.url, "--bed", "x", "--litres", "1"]) == 3
    assert "no complete response to initialize" in capsys.readouterr().err


def test_client_shows_a_json_rpc_error_from_an_sse_body() -> None:
    error = {"code": -32000, "message": "made up"}
    body = "event: message\ndata: " + json.dumps({"jsonrpc": "2.0", "id": 2, "error": error})
    resp = client.RawResponse(200, "OK", [("Content-Type", "text/event-stream")], body + "\n\n")
    text = client.render("tools/call", resp, None, 2)
    assert "HTTP 200 OK" in text
    assert f"JSON-RPC error: {json.dumps(error)}" in text


def _segment(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def test_jwt_verifies_with_the_public_key_and_holds_the_claims(tmp_path: Path) -> None:
    token = sign_jwt.sign({"beds": ["fern-shelf"], "aud": None}, tmp_path)
    head, payload, signature = token.split(".")
    key = tmp_path / "keys" / "toy-key.pem"
    public, sig = tmp_path / "public.pem", tmp_path / "sig"
    sign_jwt._openssl("pkey", "-in", str(key), "-pubout", "-out", str(public))
    sig.write_bytes(_segment(signature))
    signed = f"{head}.{payload}".encode()
    verify = ("dgst", "-sha256", "-verify", str(public), "-signature", str(sig))
    assert b"Verified OK" in sign_jwt._openssl(*verify, stdin=signed)
    with pytest.raises(subprocess.CalledProcessError):
        sign_jwt._openssl(*verify, stdin=signed + b"x")

    claims = json.loads(_segment(payload))
    assert claims["beds"] == ["fern-shelf"]
    assert claims["iss"] == sign_jwt.ISSUER
    assert "aud" not in claims
    (jwk,) = json.loads((tmp_path / "public" / "jwks.json").read_text())["keys"]
    assert jwk["kid"] == json.loads(_segment(head))["kid"]
    assert set(jwk) == {"kty", "use", "alg", "kid", "n", "e"}  # no private parts


def test_key_is_reused_until_a_new_one_is_asked_for(tmp_path: Path) -> None:
    _, first = sign_jwt.ensure_key(tmp_path)
    assert sign_jwt.ensure_key(tmp_path)[1] == first
    assert sign_jwt.ensure_key(tmp_path, new=True)[1] != first


def test_default_key_location_is_gitignored() -> None:
    key = sign_jwt.STATE_DIR / "keys" / "toy-key.pem"
    argv = ["git", "check-ignore", "-q", str(key.relative_to(ROOT).as_posix())]
    assert subprocess.run(argv, cwd=ROOT, check=False).returncode == 0  # noqa: S603


def test_toy_names_and_values_appear_in_no_scenario_or_workload() -> None:
    names = {server.TOOL_NAME, "bed", "litres", "fern-shelf", "37", "gardener"}
    files = [*SRC.glob("attacks/scenarios/*.yaml"), *SRC.glob("workloads/builtin/*.yaml")]
    assert len(files) > 20
    text = "\n".join(f.read_text(encoding="utf-8") for f in files)
    found = {n for n in names if re.search(rf"(?i)(?<!\w){re.escape(n)}(?!\w)", text)}
    assert found == set()


CONFIG_SUFFIXES = (".yaml", ".yml", ".json")
KEY_NAME = re.compile(r"(?i)(^|_)(api_?keys?|private_?key|secret(_?key)?|password)$|^key$|Key$")
KEY_VALUE = re.compile(r"[A-Za-z0-9+/_-]{32,}={0,2}")


def config_problems(text: str) -> list[str]:
    """Where a gateway config holds a session block or key material. Never returns the value."""
    problems = []
    if "PRIVATE KEY" in text:
        problems.append("private key text")
    if re.search(r"(?m)^[\s#]*session\s*:", text):  # commented-out blocks count too
        problems.append("session block")

    def walk(node: object, where: str) -> None:
        if isinstance(node, dict):
            for name, value in node.items():
                here = f"{where}.{name}"
                if name == "session":
                    problems.append(f"session block at {here}")
                if KEY_NAME.search(str(name)) and value:
                    problems.append(f"key field at {here}")
                walk(value, here)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, f"{where}[{i}]")
        elif isinstance(node, str) and KEY_VALUE.fullmatch(node):
            problems.append(f"key-shaped value at {where}")

    walk(yaml.safe_load(text), "$")
    return problems


@pytest.mark.parametrize(
    "text",
    [
        "config:\n  session:\n    key: " + "ab" * 32,
        "config:\n  session: {}",
        "# session:\n#   key: old",
        "auth:\n  api_keys: [short]",
        "a:\n  - b: " + "ab" * 32,
    ],
)
def test_config_check_finds_session_blocks_and_keys(text: str) -> None:
    assert config_problems(text)


def test_tracked_gateway_configs_hold_no_session_block_or_key() -> None:
    argv = ["git", "ls-files", "gateways"]
    listed = subprocess.run(argv, cwd=ROOT, check=True, capture_output=True, text=True)  # noqa: S603
    files = [f for f in listed.stdout.splitlines() if f.endswith(CONFIG_SUFFIXES)]
    assert {"gateways/toy/agentgateway.yaml", "gateways/toy/mcpkernel.yaml"} <= set(files)
    problems = {f: config_problems((ROOT / f).read_text(encoding="utf-8")) for f in files}
    assert {f: p for f, p in problems.items() if p} == {}
