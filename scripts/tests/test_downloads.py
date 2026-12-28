# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import downloads


class Downloads(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        for target, (system, arch) in downloads.release.TARGETS.items():
            kinds = {"windows": ("UNOFFICIAL-UNSIGNED-setup.exe", "UNOFFICIAL-UNSIGNED.zip"),
                     "macos": ("UNOFFICIAL-ADHOC.dmg", "UNOFFICIAL-ADHOC.zip", "CLI.tar.gz"),
                     "linux": ("Ubuntu.deb", "Ubuntu.tar.gz")}[system]
            files = []
            for suffix in kinds:
                name = f"Example-{system}-{arch}-{suffix}"
                for ending in ("", ".sha256", ".sbom.json"):
                    files.append({"name": name + ending})
                    (self.assets / (name + ending)).write_bytes((name + ending).encode())
            (self.assets / (target + ".receipt.json")).write_text(json.dumps({"target": target, "assets": files}))
        (self.root / "1.2.3.md").write_text("# Example\n\n## What's new\n\n- Synthetic news\n\n## Other\n\nHidden\n")
        notes = patch.object(downloads, "NOTES", self.root)
        notes.start()
        self.addCleanup(notes.stop)
        self.report = self.root / "QUALIFICATION.json"
        self.report.write_bytes(b'{"synthetic":true}\n')

    def test_release_links_only_installers_and_one_checksum_list(self):
        notes = downloads.release_notes(self.assets, "example/project", "v1.2.3")
        self.assertEqual(notes.split("<details>")[0].count("/releases/download/"), 6)
        self.assertEqual(notes.count("/releases/download/"), 7)
        self.assertEqual(notes.count("/SHA256SUMS"), 1)
        for item in downloads.packages(self.assets):
            self.assertEqual(notes.count(item.url("example/project", "v1.2.3")), int(item.primary))
            self.assertEqual(item.primary, item.name.endswith((".exe", ".deb", ".dmg")))
        for suffix in downloads.RECORD_TYPES:
            self.assertNotIn(suffix, notes)
        (self.assets / "aarch64-apple-darwin.receipt.json").unlink()
        with self.assertRaisesRegex(ValueError, "target"):
            downloads.release_notes(self.assets, "example/project", "v1.2.3")

    def test_signed_labels_require_matching_receipts(self):
        for receipt in self.assets.glob("*.receipt.json"):
            record = json.loads(receipt.read_text())
            if downloads.release.TARGETS[record["target"]][0] == "linux":
                continue
            record["qualification"] = {"signed": True}
            for asset in record["assets"]:
                old = asset["name"]
                new = old.replace("UNOFFICIAL-UNSIGNED", "signed").replace("UNOFFICIAL-ADHOC", "signed")
                if old != new:
                    (self.assets / old).rename(self.assets / new)
                    asset["name"] = new
            receipt.write_text(json.dumps(record))
        notes = downloads.release_notes(self.assets, "example/project", "v1.2.3")
        self.assertIn("The app is notarized.", notes)
        self.assertNotIn("installer is unsigned", notes)
        receipt = self.assets / "aarch64-apple-darwin.receipt.json"
        record = json.loads(receipt.read_text())
        record["qualification"].clear()
        receipt.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "signing labels"):
            downloads.packages(self.assets)

    def test_each_version_needs_its_own_news(self):
        self.assertEqual(downloads.whats_new("v1.2.3"), "- Synthetic news")
        with self.assertRaisesRegex(ValueError, "1.2.4.md"):
            downloads.whats_new("v1.2.4")

    def test_keep_all_records_but_only_publish_installers_and_sums(self):
        first = downloads.public_files(self.assets, self.root)
        self.assertEqual(set(first), set(downloads.labels(self.assets)))
        self.assertEqual(len(set(downloads.labels(self.assets).values())), 7)
        again = self.root / "again"
        again.mkdir()
        second = downloads.public_files(self.assets, again)
        self.assertEqual(len(first), 7)
        for suffix in (".exe", ".deb", ".dmg"):
            self.assertEqual(sum(name.endswith(suffix) for name in first), 2)
        self.assertEqual(first[downloads.CHECKSUMS].read_bytes(), second[downloads.CHECKSUMS].read_bytes())
        sums = first[downloads.CHECKSUMS].read_text().splitlines()
        self.assertEqual(sums, [downloads.release.sha256(path) + "  " + name
                                for name, path in sorted(first.items()) if name != downloads.CHECKSUMS])
        archive = downloads.verification_archive(self.assets, self.report, self.root)
        other = downloads.verification_archive(self.assets, self.report, again)
        self.assertEqual(archive.read_bytes(), other.read_bytes())
        with zipfile.ZipFile(archive) as records:
            self.assertEqual(len(records.namelist()), 35)
            self.assertEqual(records.read(self.report.name), self.report.read_bytes())
            for path in self.assets.iterdir():
                if path.name.endswith(downloads.RECORD_TYPES):
                    self.assertEqual(records.read(path.name), path.read_bytes())
                elif path.name.endswith((".zip", ".tar.gz")):
                    self.assertNotIn(path.name, first)
                    self.assertNotIn(path.name, records.namelist())
                else:
                    self.assertEqual(first[path.name].read_bytes(), path.read_bytes())

    def test_reject_extra_files_before_publication(self):
        (self.assets / "unreviewed.exe").write_bytes(b"example")
        with self.assertRaisesRegex(ValueError, "Unexpected public download"):
            downloads.public_files(self.assets, self.root)

    def test_install_guides_follow_the_live_release(self):
        for page in ["README.md", "site/index.html"]:
            text = (ROOT / page).read_text(encoding="utf-8")
            self.assertIn("https://github.com/autoyou-ai/AutoYou-Connect/releases/latest", text)
            self.assertNotIn("/releases/download/v", text)
            self.assertNotIn("Mint 22.3", text)
