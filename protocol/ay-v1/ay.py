#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Dependency-free AY/1 envelope codec. Decoding grants no access."""
from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass
import json
import re
import secrets
import time

MODES = {
    "p": {"request", "reply", "live"},
    "c": {"invite", "password", "password_totp", "link"},
    "a": {"pap"},
    "l": {"peer"},
}
PREFIXES = {
    ("p", "request"): ("/autopair\n", "/autopair_hello\n"),
    ("p", "reply"): ("/",),
    ("p", "live"): ("{",),
    ("c", "invite"): ("ayc1.",),
    ("c", "password"): ("ayc1.",),
    ("c", "password_totp"): ("ayc1.",),
    ("c", "link"): ("ayc1.",),
    ("a", "pap"): ("aypap1.",),
    ("l", "peer"): ("/peerpair\nv3.", "/peerpair_answer\nv3."),
}


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def decode(value: str, limit: int) -> bytes:
    if len(value) > (limit * 4 + 2) // 3 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid ticket field")
    data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(data) > limit or encode(data) != value:
        raise ValueError("Noncanonical ticket field")
    return data


@dataclass(frozen=True)
class Ticket:
    action: str
    expires: int
    nonce: str
    mode: str
    key: str
    quic: str
    iroh: str
    lan: str
    webrtc: str
    payload: str


def parse(uri: str, *, now: int | None = None) -> Ticket:
    now = int(time.time()) if now is None else now
    if len(uri) > 131072 or not uri.isascii():
        raise ValueError("Invalid ticket size or encoding")
    prefix, separator, fragment = uri.partition("#")
    fields = fragment.split(".")
    if not separator or prefix not in ("ay://p", "ay://c", "ay://a", "ay://l") or len(fields) != 11:
        raise ValueError("Invalid ticket structure")
    version, action, expiry, nonce, mode, key, *rest = fields
    if (version != "1" or prefix != "ay://" + action or mode not in MODES[action]
            or not re.fullmatch(r"[1-9][0-9]{9}", expiry) or not now < int(expiry) <= now + 600
            or len(decode(nonce, 16)) != 16 or (key != "-" and len(decode(key, 32)) != 32)):
        raise ValueError("Invalid or expired ticket")
    routes = [decode(route, 4096).decode("ascii") if route != "-" else "" for route in rest[:4]]
    if any(routes) and key == "-":
        raise ValueError("Routes require an identity")
    if any(route and not re.fullmatch(r"[!-~]+", route) for route in routes):
        raise ValueError("Invalid route")
    quic, iroh, lan, webrtc = routes
    if ((quic and not quic.startswith("quic://")) or (iroh and not iroh.startswith("endpoint"))
            or (lan and not re.fullmatch(r"[\[\]0-9a-fA-F:.]+:[0-9]{1,5}", lan))
            or (webrtc and not webrtc.startswith(("https://", "wss://")))):
        raise ValueError("Invalid route format")
    payload = decode(rest[4], 65536).decode("utf-8")
    if "\0" in payload or not payload.startswith(PREFIXES[(action, mode)]):
        raise ValueError("Invalid inner message")
    return Ticket(action, int(expiry), nonce, mode, "" if key == "-" else key, *routes, payload)


def issue(action: str, mode: str, payload: str, *, now: int | None = None, expires: int | None = None,
          key: str = "", quic: str = "", iroh: str = "", lan: str = "", webrtc: str = "") -> str:
    now = int(time.time()) if now is None else now
    expiry = min(expires, now + 600) if expires is not None else now + 600
    fields = ["1", action, str(expiry), secrets.token_urlsafe(16), mode, key or "-"]
    fields.extend(encode(route.encode()) if route else "-" for route in (quic, iroh, lan, webrtc))
    fields.append(encode(payload.encode()))
    uri = "ay://" + action + "#" + ".".join(fields)
    parse(uri, now=now)
    return uri


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--now", type=int, help="Unix seconds for deterministic examples")
    args = parser.parse_args()
    # Read from stdin to keep invitations out of shell history and process arguments.
    import sys
    try:
        ticket = parse(sys.stdin.read(131074).rstrip("\r\n"), now=args.now)
    except (ValueError, UnicodeError):
        parser.exit(1, "Invalid or expired invitation.\n")
    print(json.dumps(asdict(ticket), ensure_ascii=True))


if __name__ == "__main__":
    main()
