#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Opt-in, isolated real-engine fixture for product screenshots.

No installed profile, account, live server, microphone or camera is used.
Only loopback is enabled. Private demo capabilities remain in the temp folder.
"""
from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import urllib.request


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


class DemoNode:
    def __init__(self, binary, root, name, share=None):
        self.root = root
        root.mkdir(parents=True)
        env = dict(os.environ, AUTOYOU_TEST_ROOT=str(root), AUTOYOU_CONNECT_HOME=str(root / "profile"),
                   COMPUTERNAME="SyntheticCapture", HOSTNAME="synthetic-capture")
        args = [str(binary), "--state", str(root / "profile"), "host", "--name", name,
                "--network", "loopback", "--dashboard", "127.0.0.1:0", "--no-browser"]
        if share:
            args += ["--share", share]
        self.log = (root / "process.log").open("w", encoding="utf-8")
        self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.log, env=env, text=True, encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.url = None
        threading.Thread(target=self.read, daemon=True).start()
        deadline = time.monotonic() + 30
        while self.url is None:
            if self.process.poll() is not None:
                raise RuntimeError("Demo CLI exited before opening its loopback dashboard")
            if time.monotonic() > deadline:
                raise TimeoutError("Demo dashboard startup timed out")
            time.sleep(.05)
        self.base, fragment = self.url.split("/#", 1)
        self.token = fragment.split("token=", 1)[1]

    def read(self):
        for line in self.process.stdout:
            self.log.write(line)
            self.log.flush()
            match = re.search(r"Open AutoYou Connect in a browser: (http://127\.0\.0\.1:\d+/#token=[A-Za-z0-9_-]+)", line)
            if match:
                self.url = match.group(1)

    def call(self, name, body=None):
        request = urllib.request.Request(self.base + "/api/" + name,
            data=json.dumps(body or {}).encode(),
            headers={"Content-Type": "application/json", "x-connect-token": self.token})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)

    def close(self):
        try:
            self.process.stdin.write("/quit\n")
            self.process.stdin.flush()
            self.process.wait(timeout=8)
        except (BrokenPipeError, OSError, subprocess.TimeoutExpired):
            self.process.terminate()
            self.process.wait(timeout=5)
        self.log.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start-demo", action="store_true", required=True)
    parser.add_argument("--lifetime", type=int, default=3600)
    args = parser.parse_args()
    root_source = Path(__file__).resolve().parents[3]
    binary = root_source / "target/release" / ("autoyou-connect.exe" if os.name == "nt" else "autoyou-connect")
    if not binary.is_file():
        raise SystemExit("Build the release Connect CLI first.")
    root = Path(tempfile.mkdtemp(prefix="autoyou-connect-capture-"))
    game_root = root_source / "site/demo"
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(QuietHandler, directory=str(game_root)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    game_url = f"http://127.0.0.1:{server.server_port}"
    nodes = []
    try:
        creator = DemoNode(binary, root / "creator", "Creator Studio", f"local-rally={game_url}")
        nodes.append(creator)
        friend = DemoNode(binary, root / "friend", "Friend Device")
        nodes.append(friend)
        creator_id = creator.call("state")["me"]["id"]
        friend_id = friend.call("state")["me"]["id"]
        invite = creator.call("invite")["link"]
        started = time.monotonic()
        joined = friend.call("join", {"link": invite})
        local = friend.call("open-app", {"conversation": joined["conversation"], "app": "local-rally"})["url"]
        with urllib.request.urlopen(local, timeout=10) as response:
            assert "Local Rally" in response.read().decode()
        elapsed = round((time.monotonic() - started) * 1000)
        for node, peer, message in [
            (creator, friend_id, "I made a browser game. Want to try it?"),
            (friend, creator_id, "Yes. I have Connect open."),
            (creator, friend_id, "Open local-rally in Apps. It runs on my computer."),
            (friend, creator_id, "It works in my browser. No project clone or build."),
        ]:
            node.call("chat", {"conversation": peer, "text": message})
        metadata = {"creator_url": creator.url, "friend_url": friend.url,
            "creator_id": creator_id, "friend_id": friend_id, "game_url": game_url,
            "forwarded_game_url": local, "network": "loopback only", "local_join_and_http_ms": elapsed,
            "evidence_scope": "Two isolated real CLI engines on one Windows machine. Not a WAN, mobile, microphone or camera test.",
            "stop_file": str(root / "stop")}
        (root / "private-fixture.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        pointer = Path(tempfile.gettempdir()) / "autoyou-connect-story-fixture-pointer.txt"
        pointer.write_text(str(root), encoding="utf-8")
        print("Isolated capture fixture ready. Actual local HTTP forwarding and chat passed.", flush=True)
        deadline = time.monotonic() + min(max(args.lifetime, 60), 7200)
        while time.monotonic() < deadline and not (root / "stop").exists():
            if any(node.process.poll() is not None for node in nodes):
                raise RuntimeError("A capture node stopped")
            time.sleep(.5)
    finally:
        for node in reversed(nodes):
            node.close()
        server.shutdown()
        # Retain this explicitly temporary evidence folder for review. It does
        # not contain operator profiles or secrets, and its capabilities expire
        # when the nodes stop. Never copy private-fixture.json to public assets.


if __name__ == "__main__":
    main()
