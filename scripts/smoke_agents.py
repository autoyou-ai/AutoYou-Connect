#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Opt-in two-process test of personal agents on a private loopback network."""
import argparse
import base64
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import time
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docs/launch/tools"))
from capture_demo import DemoNode


def check(owner, visitor):
    host = owner.call("state")["me"]["id"]
    guest = visitor.call("state")["me"]["id"]

    def here(op, **body):
        return owner.call("personal-agent", dict(op=op, **body))

    def remote(op, **body):
        return visitor.call("personal-agent", dict(op=op, peer=host, **body))

    def denied(op, **body):
        try:
            remote(op, **body)
        except urllib.error.HTTPError as err:
            assert 400 <= err.code < 500 and json.load(err).get("error")
        else:
            raise AssertionError("Unexpected access to " + op)

    assert not here("list")["agents"]
    agent = here("configure", name="Byte Club", provider="ollama", instructions="Owner context")["agent"]
    note = dict(kind="note", title="Saturday", text="Meet by the library.")
    here("put", agent=agent, **note)
    assert not remote("list")["agents"]
    denied("open", agent=agent)
    here("grant", agent=agent, device=guest, access="view")
    assert remote("list")["agents"][0]["agent_name"] == agent
    pane = remote("open", agent=agent)
    assert not set(pane).intersection({"instructions", "grants", "threads", "model", "provider"})
    assert pane["access_mode"] == "view"
    assert remote("open", agent=agent, known=pane["tag"]) == {"unchanged": True}
    assert remote("get", agent=agent, id=pane["items"][0]["id"])["text"] == note["text"]
    denied("put", agent=agent, **note)
    denied("begin", agent=agent, title="example.txt", size=1)
    denied("grant", agent=agent, device=guest, access="admin")
    denied("configure", agent=agent, instructions="Replace")
    assert remote("ask", agent=agent, message="What time?")["pending"]
    assert here("list")["agents"][0]["waiting"] == 1
    assert not here("open", agent=agent)["messages"]
    assert remote("open", agent=agent, known=pane["tag"])["messages"][-1]["content"] == "What time?"
    here("reply", agent=agent, message="At noon.", thread=guest)
    assert remote("open", agent=agent, thread="")["messages"][-1]["content"] == "At noon."
    here("grant", agent=agent, device=guest, access="edit")
    remote("put", agent=agent, kind="event", title="Game night", text="Bring a controller.", date="2030-05-24T16:00")
    data = os.urandom(402103)
    start = remote("begin", agent=agent, title="games/party.aygame", size=len(data))
    for i in range(0, len(data), start["chunk"]):
        raw = data[i:i + start["chunk"]]
        r = remote("chunk", agent=agent, upload=start["upload"], offset=i, data=base64.b64encode(raw).decode())
        assert r["offset"] == i + len(raw)
    file = here("open", agent=agent)["items"][-1]
    assert file["title"] == "games/party.aygame"
    actual = bytearray()
    while len(actual) < len(data):
        part = remote("read", agent=agent, id=file["id"], offset=len(actual))
        assert part["data"]
        actual.extend(base64.b64decode(part["data"], validate=True))
    assert actual == data
    denied("delete", agent=agent, id=file["id"])
    here("grant", agent=agent, device=guest, access="admin")
    remote("delete", agent=agent, id=file["id"])
    denied("remove", agent=agent)
    assert here("open", agent=agent)["instructions"] == "Owner context"
    here("grant", agent=agent, device=guest, access="none")
    denied("open", agent=agent)
    here("grant", agent=agent, device=guest, access="view")
    for _ in range(50):
        peers = visitor.call("pap-status")["offline_peers"]
        if any(a["agent_name"] == agent for p in peers for a in p.get("advertised_agents", [])):
            break
        time.sleep(.1)
    else:
        raise AssertionError("Missing live advertisement")
    owner.call("pap-kill-switch")
    denied("open", agent=agent)
    here("remove", agent=agent)
    print("PASS", owner.call("state")["role"], "manual reply, content, device permissions and withdrawal", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    args = parser.parse_args()
    nodes = []
    with tempfile.TemporaryDirectory(prefix="connect-agent-") as td:
        os.environ["AUTOYOU_TEST_ROOT"] = td
        try:
            for name in ["Cache Captain", "Pixel Pilot"]:
                nodes.append(DemoNode(args.binary.resolve(), Path(td) / name, name))
            a, b = nodes
            a.call("role", {"role": "host"})
            b.call("role", {"role": "client"})
            b.call("join", {"link": a.call("invite")["link"]})
            check(a, b)
            check(b, a)
            guest = b.call("state")["me"]["id"]
            def cli(*command):
                return subprocess.check_output(
                    [str(args.binary.resolve()), "--state", str(a.root / "profile"), *command],
                    text=True, timeout=20,
                )
            assert guest in cli("peers")
            cli("revoke", guest)
            assert all(device["id"] != guest for device in a.call("state")["devices"])
            assert guest not in cli("peers")
            print("PASS live CLI revocation", flush=True)
        except urllib.error.HTTPError as err:
            print("Agent request failed", err.code, json.load(err).get("error"), file=sys.stderr)
            raise
        finally:
            for node in reversed(nodes):
                node.close()


if __name__ == "__main__":
    main()
