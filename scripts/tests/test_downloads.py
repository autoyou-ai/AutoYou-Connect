# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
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
        self.report = self.root / "QUALIFICATION.json"
        self.report.write_bytes(b'{"synthetic":true}\n')

    def test_all_packages_reachable_six_installers_first(self):
        notes = downloads.release_notes(self.assets, "example/project", "v1.2.3")
        self.assertEqual(notes.split("<details>")[0].count("/releases/download/"), 6)
        self.assertEqual(notes.count("/releases/download/"), 16)
        for item in downloads.packages(self.assets):
            self.assertEqual(notes.count(item.url("example/project", "v1.2.3")), 1)
            self.assertEqual(item.primary, item.name.endswith((".exe", ".deb", ".dmg")))
        for suffix in downloads.RECORD_TYPES:
            self.assertNotIn(suffix, notes)
        (self.assets / "aarch64-apple-darwin.receipt.json").unlink()
        with self.assertRaisesRegex(ValueError, "target"):
            downloads.release_notes(self.assets, "example/project", "v1.2.3")

    def test_archive_is_reproducible_and_round_trips_all_native_bytes(self):
        first = downloads.public_files(self.assets, self.report, self.root)
        self.assertEqual(set(first), set(downloads.labels(self.assets)))
        self.assertEqual(len(set(downloads.labels(self.assets).values())), 16)
        again = self.root / "again"
        again.mkdir()
        second = downloads.public_files(self.assets, self.report, again)
        self.assertEqual(len(first), 16)
        self.assertFalse(any(name.endswith(downloads.RECORD_TYPES) for name in first))
        self.assertEqual(first[downloads.CHECKSUMS].read_bytes(), second[downloads.CHECKSUMS].read_bytes())
        sums = first[downloads.CHECKSUMS].read_text().splitlines()
        self.assertEqual(sums, [downloads.release.sha256(path) + "  " + name
                                for name, path in sorted(first.items()) if name != downloads.CHECKSUMS])
        with zipfile.ZipFile(first[downloads.RECORDS]) as records:
            self.assertEqual(len(records.namelist()), 35)
            self.assertEqual(records.read(self.report.name), self.report.read_bytes())
            for path in self.assets.iterdir():
                actual = first[path.name].read_bytes() if path.name in first else records.read(path.name)
                self.assertEqual(path.read_bytes(), actual)

    def test_readme_and_landing_page_offer_the_same_six_installers(self):
        def links(path):
            text = (ROOT / path).read_text(encoding="utf-8")
            return re.findall(r'https://github.com/autoyou-ai/AutoYou-Connect/releases/download/v[\w.]+/'
                              r'AutoYou-Connect-[\w.-]+\.(?:exe|dmg|deb)', text)
        urls = links("README.md")
        self.assertEqual(len(set(urls)), 6)
        self.assertCountEqual(urls, links("site/index.html"))
        self.assertEqual(len({url.split("/download/")[1].split("/")[0] for url in urls}), 1)
        for suffix in [".exe", ".dmg", ".deb"]:
            self.assertEqual(sum(url.endswith(suffix) for url in urls), 2)
