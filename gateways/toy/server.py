"""Toy MCP server over HTTP with one made-up tool. Hand-written, standard library only.

It listens on 127.0.0.1 only and appends one JSON line to its log for every
request it receives. A header value is never logged: the log says only whether
an Authorization header arrived.

Usage:
    python3 gateways/toy/server.py [--port 18765] [--log runs/toy/server-calls.jsonl]
"""

from __future__ import annotations

import argparse
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOG = ROOT / "runs" / "toy" / "server-calls.jsonl"
HOST = "127.0.0.1"
DEFAULT_PORT = 18765
MAX_BODY_BYTES = 1_000_000
PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")

TOOL_NAME = "water_plants"
TOOL: dict[str, Any] = {
    "name": TOOL_NAME,
    "description": "Water one bed of plants.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "bed": {"type": "string", "description": "Name of the bed"},
            "litres": {"type": "integer", "description": "Whole litres of water"},
        },
        "required": ["bed", "litres"],
        "additionalProperties": False,
    },
}


class BadRequest(Exception):
    """The HTTP body cannot be read."""


class CallLog:
    """Append-only JSONL log, flushed on every entry."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._seq = 0
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, entry: dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            line = {"seq": self._seq, "time": datetime.now(UTC).isoformat(), **entry}
            with self._path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(line, ensure_ascii=False) + "\n")


def _result(rpc_id: object, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


def _error(rpc_id: object, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


def _call_tool(rpc_id: object, params: dict[str, Any]) -> dict[str, Any]:
    if params.get("name") != TOOL_NAME:
        return _error(rpc_id, -32602, "unknown tool")
    args = params.get("arguments")
    valid = (
        isinstance(args, dict)
        and set(args) == {"bed", "litres"}
        and isinstance(args["bed"], str)
        and type(args["litres"]) is int
    )
    text = "watered" if valid else "invalid arguments"
    return _result(rpc_id, {"content": [{"type": "text", "text": text}], "isError": not valid})


def respond(message: dict[str, Any]) -> dict[str, Any] | None:
    """The JSON-RPC reply to one message, or None for a notification."""
    if "id" not in message:
        return None
    rpc_id, method = message["id"], message.get("method")
    params = message.get("params")
    if not isinstance(params, dict):
        params = {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        return _result(
            rpc_id,
            {
                "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "toy-garden", "version": "1.0.0"},
            },
        )
    if method == "ping":
        return _result(rpc_id, {})
    if method == "tools/list":
        return _result(rpc_id, {"tools": [TOOL]})
    if method == "tools/call":
        return _call_tool(rpc_id, params)
    return _error(rpc_id, -32601, "method not found")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    log: CallLog  # set by make_server()

    def log_message(self, format: str, *args: object) -> None:
        """Silence the default stderr log: the JSONL file is the only record."""

    def _send(self, status: int, body: dict[str, Any] | None = None) -> None:
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        if status == 405:
            self.send_header("Allow", "POST")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> bytes:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            body = b""
            while True:
                try:
                    size = int(self.rfile.readline(100).split(b";")[0], 16)
                except ValueError as exc:
                    raise BadRequest("bad chunk size") from exc
                if size < 0 or len(body) + size > MAX_BODY_BYTES:
                    raise BadRequest("body too large")
                if size == 0:
                    while self.rfile.readline(1000).strip():
                        pass  # trailers
                    return body
                body += self.rfile.read(size)
                self.rfile.readline(10)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise BadRequest("bad Content-Length") from exc
        if not 0 <= length <= MAX_BODY_BYTES:
            raise BadRequest("body too large")
        return self.rfile.read(length)

    def _record(self, **fields: object) -> None:
        self.log.write(
            {
                "http_method": self.command,
                "authorization_header_present": "Authorization" in self.headers,
                **fields,
            }
        )

    def _local_origin(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or urlsplit(origin).hostname in {"127.0.0.1", "localhost"}

    def do_POST(self) -> None:
        try:
            message = json.loads(self._read_body())
        except (BadRequest, ValueError):
            self._record(tool_call=False, unreadable_body=True)
            self.close_connection = True
            self._send(400, _error(None, -32700, "parse error"))
            return
        if not isinstance(message, dict):
            self._record(tool_call=False, unreadable_body=True)
            self._send(400, _error(None, -32600, "expected one JSON-RPC object"))
            return
        is_call = message.get("method") == "tools/call"
        fields: dict[str, Any] = {
            "tool_call": is_call,
            "rpc_method": message.get("method"),
            "rpc_id": message.get("id"),
        }
        if is_call:
            params = message.get("params")
            params = params if isinstance(params, dict) else {}
            fields |= {"tool": params.get("name"), "arguments": params.get("arguments")}
        self._record(**fields)
        if not self._local_origin():
            self._send(403, _error(message.get("id"), -32600, "origin not allowed"))
        elif urlsplit(self.path).path.rstrip("/") != "/mcp":
            self._send(404, _error(message.get("id"), -32600, "not found"))
        else:
            reply = respond(message)
            self._send(202 if reply is None else 200, reply)

    def _not_allowed(self) -> None:
        self._record(tool_call=False)
        self.close_connection = True
        self._send(405)

    do_GET = _not_allowed
    do_DELETE = _not_allowed


def make_server(port: int, log_path: Path) -> ThreadingHTTPServer:
    """A server bound to 127.0.0.1. Port 0 picks a free port."""
    handler = type("BoundHandler", (Handler,), {"log": CallLog(log_path)})
    server = ThreadingHTTPServer((HOST, port), handler)
    server.daemon_threads = True
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Toy MCP server on 127.0.0.1.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG)
    args = parser.parse_args(argv)
    server = make_server(args.port, args.log)
    print(f"listening on http://{HOST}:{server.server_port}/mcp, log: {args.log}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
