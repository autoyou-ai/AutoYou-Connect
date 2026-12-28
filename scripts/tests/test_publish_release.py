# SPDX-License-Identifier: Apache-2.0
"""Exercise draft creation/resume when release-by-tag excludes unpublished drafts."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import downloads
import publish_release as publisher


class DraftPublication(unittest.TestCase):
    def exercise(self, root: Path, existing: bool, corrupt=False):
        repository, tag, revision = "autoyou-ai/AutoYou-Connect", "v1.2.3", "b" * 40
        receipt = root / "AutoYou-Connect-1.2.3-example.receipt.json"
        receipt.write_text('{"scope":"synthetic publisher lifecycle fixture"}')
        exe = root / "setup.exe"
        exe.write_bytes(b"test installer")
        records = root / "records"
        document = {"id": 42, "tag_name": tag, "draft": True, "assets": [],
                    "html_url": "https://github.com/" + repository + "/releases/tag/" + tag}
        if corrupt:
            document["assets"].append({"name": "setup.exe", "size": receipt.stat().st_size,
                                       "digest": "sha256:" + "0" * 64})
        state = {"release": document if existing else None, "created": 0, "published": 0, "by_id": 0}

        def api(path, *args, missing_ok=False):
            if path.endswith("/git/ref/tags/" + tag):
                return {"object": {"type": "commit", "sha": revision}}
            if path.endswith("/releases/tags/" + tag):
                if state["release"] and not state["release"]["draft"]:
                    return copy.deepcopy(state["release"])
                if missing_ok:
                    return None
                raise RuntimeError("A draft is not visible through release-by-tag")
            if "/releases?per_page=100&page=" in path:
                if state["created"] and not state.get("delay_seen"):
                    state["delay_seen"] = True
                    return []
                return [copy.deepcopy(state["release"])] if state["release"] else []
            if path.endswith("/releases/42"):
                state["by_id"] += 1
                if "PATCH" in args:
                    state["release"]["draft"] = False
                    state["release"]["published_at"] = "2099-01-01T00:00:00Z"
                    state["published"] += 1
                return copy.deepcopy(state["release"])
            raise AssertionError("Unexpected publisher request: " + path)

        def run(args, **kwargs):
            if args[:3] == ["gh", "release", "create"]:
                self.assertIsNone(state["release"], "A resumed draft must not be recreated")
                state["release"] = copy.deepcopy(document)
                state["created"] += 1
            elif args[:3] == ["gh", "release", "upload"]:
                for filename in args[6:]:
                    filename, label = filename.rsplit("#", 1)
                    self.assertTrue(label)
                    path = Path(filename)
                    self.assertIn(path.name, {"setup.exe", "SHA256SUMS"})
                    if path.name == "SHA256SUMS":
                        self.assertNotIn(b"\r\n", path.read_bytes(), "Draft metadata must resume identically across Windows and Linux")
                    state["release"]["assets"].append({"name": path.name, "size": path.stat().st_size,
                                                        "digest": "sha256:" + publisher.release.sha256(path)})
            else:
                raise AssertionError("Unexpected publisher command")

        qualification = {"result": "passed", "revision": revision, "version": "1.2.3", "targets": [], "assets": []}
        with patch.object(publisher.time, "sleep"), \
                patch.object(publisher.release, "version", return_value="1.2.3"), \
                patch.object(publisher.release, "verify_set", return_value=qualification), \
                patch.object(publisher, "release_notes", return_value="Synthetic release notes"), \
                patch.object(publisher, "labels", return_value={"setup.exe": "Setup", "SHA256SUMS": "Checksums"}), \
                patch("downloads.packages", return_value=[downloads.Package("setup.exe", "Windows", "x64", "Setup", True)]), \
                patch.dict(publisher.release.TARGETS, {"test-target": ("windows", "x64")}, clear=True), \
                patch.object(publisher, "api", side_effect=api), \
                patch.object(publisher.subprocess, "run", side_effect=run), \
                patch.object(publisher.subprocess, "check_output", return_value=json.dumps([{"synthetic": True}])):
            result = publisher.publish(root, revision, repository, records)
        with zipfile.ZipFile(records / "Build-verification.zip") as bundle:
            self.assertEqual(sorted(bundle.namelist()), sorted([receipt.name, "QUALIFICATION.json"]))
            self.assertEqual(bundle.read(receipt.name), receipt.read_bytes())
            self.assertNotIn(b"\r\n", bundle.read("QUALIFICATION.json"))
        self.assertEqual(result, document["html_url"])
        self.assertEqual(state["created"], 0 if existing else 1)
        self.assertEqual(state["published"], 1)
        self.assertGreaterEqual(state["by_id"], 3)
        self.assertEqual({asset["name"] for asset in state["release"]["assets"]},
                         {"setup.exe", "SHA256SUMS"})

    def test_new_and_resumed_drafts_use_id_before_publication(self):
        for existing in [False, True]:
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as temporary:
                self.exercise(Path(temporary), existing)

    def test_a_resumed_draft_with_different_remote_bytes_is_not_published(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(ValueError, "Remote release asset"):
                self.exercise(Path(temporary), True, corrupt=True)


if __name__ == "__main__":
    unittest.main()
