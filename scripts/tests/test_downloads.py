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
