#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise an actual CLI binary with two disposable MCP profiles and a local app."""
from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import tempfile
import threading
import time
from urllib.request import ProxyHandler, build_opener
from urllib.parse import urlsplit


class Mcp:
    def __init__(self, binary: Path, root: Path):
        self.env = dict(os.environ, AUTOYOU_TEST_ROOT=str(root), COMPUTERNAME="SyntheticDevice", HOSTNAME="synthetic-device")
        self.errors = tempfile.TemporaryFile()
        self.child = subprocess.Popen([str(binary), "mcp", "--network", "loopback"], env=self.env,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errors, text=True)
        self.responses = queue.Queue()
        self.next_id = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.child.stdout:
            self.responses.put(line)
        self.responses.put(None)

    def request(self, method: str, params: dict):
        self.next_id += 1
        self.child.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}) + "\n")
        self.child.stdin.flush()
        line = self.responses.get(timeout=45)
        if line is None:
            raise RuntimeError(f"MCP exited during {method}")
        response = json.loads(line)
        if response.get("id") != self.next_id or "error" in response:
            raise RuntimeError(f"Invalid MCP response to {method}")
        return response["result"]

    def initialize(self):
        result = self.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                             "clientInfo": {"name": "synthetic-binary-smoke", "version": "1"}})
        if result["protocolVersion"] != "2025-11-25":
            raise RuntimeError("Unexpected MCP protocol version")
        self.child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.child.stdin.flush()
        return result

    def call(self, name: str, args: dict):
        result = self.request("tools/call", {"name": name, "arguments": args})
        if result.get("isError"):
            raise RuntimeError(f"MCP tool failed: {name}")
        return json.loads(result["content"][0]["text"])

    def finish(self):
        self.child.stdin.close()
        if self.child.wait(timeout=10) != 0:
            raise RuntimeError("MCP did not exit successfully on stdin EOF")

    def close(self):
        if self.child.poll() is None:
            self.child.kill()
            self.child.wait(timeout=10)
        for stream in (self.child.stdin, self.child.stdout):
            if stream and not stream.closed:
                stream.close()
        self.errors.close()


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers["Sec-WebSocket-Key"]
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            header = self.rfile.read(2)
            if len(header) != 2 or header[0] != 0x81 or not header[1] & 0x80 or header[1] & 0x7f > 125:
                self.close_connection = True
                return
            mask = self.rfile.read(4)
            payload = self.rfile.read(header[1] & 0x7f)
            payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            self.wfile.write(bytes([0x81, len(payload)]) + payload)
            self.close_connection = True
            return
        body = b"synthetic binary smoke" if self.path == "/demo" else b"unexpected path"
        self.send_response(200 if self.path == "/demo" else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def websocket_echo(url: str):
    address = urlsplit(url)
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    with socket.create_connection((address.hostname, address.port), timeout=10) as connection:
        connection.sendall((f"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode())
        with connection.makefile("rb") as response:
            status = response.readline()
            headers = {}
            for line in iter(response.readline, b"\r\n"):
                if not line:
                    raise RuntimeError("WebSocket upgrade ended before its response headers")
                name, value = line.decode().split(":", 1)
                headers[name.lower()] = value.strip()
            if b" 101 " not in status or headers.get("sec-websocket-accept") != expected:
                raise RuntimeError("The binary did not forward the WebSocket upgrade")
            payload, mask = b"synthetic websocket", b"test"
            masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            connection.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
            if response.read(2) != bytes([0x81, len(payload)]) or response.read(len(payload)) != payload:
                raise RuntimeError("The forwarded WebSocket did not echo the synthetic frame")


def wait_for_message(client: Mcp, conversation: str, text: str):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        messages = client.call("connect_read_messages", {"conversation": conversation})
        if text in json.dumps(messages):
            return
        time.sleep(0.05)
    raise RuntimeError("The synthetic chat message did not reach the other binary")


def smoke(binary: Path) -> dict:
    with binary.open("rb") as stream:
        binary_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    version = subprocess.check_output([str(binary), "--version"], text=True, timeout=10).strip()
    checks = ["binary_version"]
    with tempfile.TemporaryDirectory(prefix="ayc-binary-smoke-") as temporary, ExitStack() as cleanup:
        root = Path(temporary)
        app = ThreadingHTTPServer(("127.0.0.1", 0), App)
        cleanup.callback(app.server_close)
        cleanup.callback(app.shutdown)
        threading.Thread(target=app.serve_forever, daemon=True).start()
        host = Mcp(binary, root / "host")
        cleanup.callback(host.close)
        peer = Mcp(binary, root / "peer")
        cleanup.callback(peer.close)
        host.initialize()
        peer.initialize()
        checks.append("mcp_initialization")
        if len(host.request("tools/list", {})["tools"]) != 9:
            raise RuntimeError("Expected the nine Connect MCP tools")
        checks.append("nine_mcp_tools")
        duplicate = subprocess.run([str(binary), "mcp", "--network", "loopback"], env=host.env,
                                   input="", capture_output=True, text=True, timeout=10)
        if duplicate.returncode == 0 or "already running" not in duplicate.stderr:
            raise RuntimeError("The binary did not reject a second writer to its MCP profile")
        checks.append("profile_writer_lock")
        rejected = host.request("tools/call", {"name": "connect_share_app",
                                               "arguments": {"name": "invalid", "target": "http://192.0.2.1:80"}})
        if not rejected.get("isError"):
            raise RuntimeError("The binary accepted a non-loopback MCP app origin")
        checks.append("loopback_origin_guard")
        host.call("connect_share_app", {"name": "demo", "target": f"http://127.0.0.1:{app.server_port}"})
        host_id = host.call("connect_status", {})["me"]["id"]
        invite = host.call("connect_create_invite", {})["link"]
        peer.call("connect_join", {"link": invite})
        checks.append("invite_pairing")
        local = peer.call("connect_open_app", {"conversation": host_id, "app": "demo"})
        with build_opener(ProxyHandler({})).open(local["url"].rstrip("/") + "/demo", timeout=10) as response:
            if response.read() != b"synthetic binary smoke":
                raise RuntimeError("The shared HTTP app response did not match")
        checks.append("http_app_forwarding")
        websocket_echo(local["url"])
        checks.append("websocket_upgrade_and_echo")
        peer_id = peer.call("connect_status", {})["me"]["id"]
        peer.call("connect_send_message", {"conversation": host_id, "text": "Synthetic peer to host"})
        wait_for_message(host, peer_id, "Synthetic peer to host")
        host.call("connect_send_message", {"conversation": peer_id, "text": "Synthetic host to peer"})
        wait_for_message(peer, host_id, "Synthetic host to peer")
        checks.append("bidirectional_chat")
        peer.call("connect_disconnect", {"id": host_id})
        if peer.call("connect_status", {})["hosts"][0]["status"] != "paused":
            raise RuntimeError("The disconnected host did not become paused")
        checks.append("disconnect")
        peer.finish()
        host.finish()
        checks.append("eof_shutdown")
    return {"result": "passed", "binary": str(binary), "binary_sha256": binary_sha256, "version": version, "checks": checks,
            "scope": "Two local CLI processes with synthetic, temporary profiles; no physical hardware or external accounts"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = smoke(args.binary.resolve(strict=True))
    output = json.dumps(result, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(output, encoding="utf-8")
    print(output, end="")


if __name__ == "__main__":
    main()
