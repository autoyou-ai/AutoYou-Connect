# SPDX-License-Identifier: Apache-2.0
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("license_collection", Path(__file__).resolve().parents[1] / "collect_licenses.py")
licenses = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(licenses)


class LockedNotices(unittest.TestCase):
    def test_git_notices_record_the_locked_revision_separately_from_the_registry(self):
        rev = "1" * 40
        package = {"name": "sample", "version": "1.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"}
        self.assertEqual(licenses.notice_source(package), "https://crates.io/api/v1/crates/sample/1.0.0/download")
        package["source"] = f"git+https://github.com/example/sample?rev={rev}#{rev}"
        self.assertEqual(licenses.notice_source(package), f"https://github.com/example/sample/archive/{rev}.tar.gz")
        package["source"] = package["source"].replace("#1", "#2")
        with self.assertRaises(ValueError):
            licenses.notice_source(package)

    def test_checkout_line_endings_preserve_binding_but_dependency_changes_do_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = root / "Cargo.lock"
            lock.write_bytes(b'[[package]]\nname = "synthetic-crate"\nversion = "1.2.3"\n')
            expected = licenses.lock_digest(root)
            lock.write_bytes(lock.read_bytes().replace(b'\n', b'\r\n'))
            self.assertEqual(licenses.lock_digest(root), expected)
            lock.write_bytes(lock.read_bytes().replace(b'1.2.3', b'1.2.4'))
            self.assertNotEqual(licenses.lock_digest(root), expected)


if __name__ == "__main__":
    unittest.main()
