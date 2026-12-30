# SPDX-License-Identifier: Apache-2.0
"""Portable checks for the published AY/1 examples and reference codec."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ay_reference", ROOT / "protocol/ay-v1/ay.py")
AY = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = AY
SPEC.loader.exec_module(AY)
VECTORS = json.loads((ROOT / "protocol/ay-v1/vectors.json").read_text())


class ReferenceTests(unittest.TestCase):
    def test_valid_vectors(self):
        for case in VECTORS["valid"]:
            with self.subTest(action=case["action"], mode=case["mode"]):
                ticket = AY.parse(case["uri"], now=VECTORS["now"])
                self.assertEqual((ticket.action, ticket.mode, ticket.payload),
                                 (case["action"], case["mode"], case["payload"]))

    def test_invalid_vectors(self):
        for index, uri in enumerate(VECTORS["invalid"]):
            with self.subTest(index=index), self.assertRaises(ValueError):
                AY.parse(uri, now=VECTORS["now"])

    def test_issue_round_trip_and_expiry(self):
        now = VECTORS["now"]
        link = AY.issue("p", "request", "/autopair_hello\nsynthetic", now=now,
                        key=AY.encode(bytes(range(32))), lan="192.0.2.1:444")
        ticket = AY.parse(link, now=now)
        self.assertEqual(ticket.lan, "192.0.2.1:444")
        self.assertEqual(ticket.expires, now + 600)
        with self.assertRaises(ValueError):
            AY.parse(link, now=now + 600)
        with self.assertRaises(ValueError):
            AY.issue("p", "request", "/autopair_hello\nsynthetic", now=now, lan="192.0.2.1:444")


if __name__ == "__main__":
    unittest.main()
