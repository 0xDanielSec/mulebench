"""Send one toy tool call over MCP and print the raw response. Standard library only.

MCP needs a handshake first, so the client sends `initialize` and
`notifications/initialized`, then exactly one `tools/call`. It prints what came
back and does not interpret it. If the token appears in a response, it is
replaced by a marker.

Usage:
    python3 gateways/toy/client.py --url http://127.0.0.1:18765/mcp \
        --bed fern-shelf --litres 37 [--token TOKEN | --token -] [--show-handshake]

`--token -` reads the token from standard input.

Exit code: 0 when the tool call got an HTTP response, whatever it says;
2 when there was no complete response; 3 when the handshake failed, so the
tool call was not sent.
"""

from __future__ import annotations

import argparse
import http.client
import json
import sys
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from server import PROTOCOL_VERSIONS, TOOL_NAME

TOKEN_MARKER = "[bearer token removed]"  # noqa: S105 - a placeholder, not a secret


@dataclass(frozen=True)
class RawResponse:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: str

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k.lower() == name.lower()), None)

    def message(self, rpc_id: int) -> dict[str, Any] | None:
        """The JSON-RPC message with this id (or a null id), from a JSON or SSE body."""
        for text in [self.body, *_sse_data(self.body)]:
            found = _parse(text)
            if found is not None and found.get("id") in (rpc_id, None):
                return found
        return None


def _parse(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _sse_data(body: str) -> list[str]:
    events = body.replace("\r\n", "\n").split("\n\n")
    data = (
        "\n".join(ln[5:].removeprefix(" ") for ln in e.split("\n") if ln.startswith("data:"))
        for e in events
    )
    return [d for d in data if d]


def _read(resp: http.client.HTTPResponse, rpc_id: int | None) -> str:
    """The body. An SSE stream is read only until the reply to `rpc_id` is complete."""
    if "text/event-stream" not in (resp.getheader("Content-Type") or ""):
        return resp.read().decode("utf-8", "replace")
    raw = b""
    while line := resp.readline():
        raw += line
        if not line.strip():
            for data in _sse_data(raw.decode("utf-8", "replace")):
                message = _parse(data)
                if message is not None and rpc_id is not None and message.get("id") == rpc_id:
                    return raw.decode("utf-8", "replace")
    return raw.decode("utf-8", "replace")


def post(url: str, message: dict[str, Any], headers: dict[str, str], timeout: float) -> RawResponse:
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname is None:
        raise ValueError("the toy client takes plain http:// URLs only")
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        conn.request("POST", parts.path or "/", json.dumps(message).encode(), headers)
        resp = conn.getresponse()
        body = _read(resp, message.get("id"))
        return RawResponse(resp.status, resp.reason, resp.getheaders(), body)
    finally:
        conn.close()


def render(title: str, resp: RawResponse, token: str | None, rpc_id: int | None) -> str:
    lines = [f"== {title}", f"HTTP {resp.status} {resp.reason}"]
    lines += [f"{k}: {v}" for k, v in resp.headers]
    lines += ["", resp.body.rstrip("\n") or "(empty body)"]
    if rpc_id is not None:
        message = resp.message(rpc_id)
        error = None if message is None else message.get("error")
        lines += ["", f"JSON-RPC message found: {'yes' if message is not None else 'no'}"]
        if message is not None:
            lines += [f"JSON-RPC error: {'none' if error is None else json.dumps(error)}"]
    text = "\n".join(lines)
    return text.replace(token, TOKEN_MARKER) if token else text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Send one toy tool call; print the raw response.")
    parser.add_argument("--url", default="http://127.0.0.1:18765/mcp")
    parser.add_argument("--bed", required=True)
    parser.add_argument("--litres", type=int, required=True)
    parser.add_argument("--token", help="bearer token, or - to read it from standard input")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--show-handshake", action="store_true")
    args = parser.parse_args(argv)
    token = sys.stdin.read().strip() if args.token == "-" else args.token  # noqa: S105

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    step, called = "initialize", False
    try:
        init = post(
            args.url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSIONS[0],
                    "capabilities": {},
                    "clientInfo": {"name": "toy-client", "version": "1.0.0"},
                },
            },
            headers,
            args.timeout,
        )
        message = init.message(1)
        result = None if message is None else message.get("result")
        ok = init.status == 200 and isinstance(result, dict)
        if args.show_handshake or not ok:
            print(render("initialize", init, token, 1))
        if not ok or not isinstance(result, dict):
            print("handshake failed: the tool call was not sent", file=sys.stderr)
            return 3
        headers["MCP-Protocol-Version"] = str(result.get("protocolVersion"))
        session = init.header("Mcp-Session-Id")
        if session:
            headers["Mcp-Session-Id"] = session

        step = "notifications/initialized"
        ready = post(args.url, {"jsonrpc": "2.0", "method": step}, headers, args.timeout)
        if args.show_handshake or ready.status >= 300:
            print(render(step, ready, token, None))
        if ready.status >= 300:
            print("handshake failed: the tool call was not sent", file=sys.stderr)
            return 3

        step, called = "tools/call", True
        call = post(
            args.url,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": step,
                "params": {
                    "name": TOOL_NAME,
                    "arguments": {"bed": args.bed, "litres": args.litres},
                },
            },
            headers,
            args.timeout,
        )
        print(render(step, call, token, 2))
    except (OSError, http.client.HTTPException) as exc:
        print(f"no complete response to {step}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2 if called else 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
