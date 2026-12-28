# SPDX-License-Identifier: Apache-2.0
"""Release qualification rejects wrong architectures, altered payloads and mixed builds."""
from contextlib import redirect_stderr
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("connect_release", Path(__file__).resolve().parents[1] / "release.py")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


def executable(kind: str, arm: bool) -> bytes:
    header = bytearray(128)
    if kind == "elf":
        header[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<H", header, 18, 183 if arm else 62)
    elif kind == "pe":
        header[:2] = b"MZ"
        struct.pack_into("<I", header, 60, 64)
        header[64:68] = b"PE\0\0"
        struct.pack_into("<H", header, 68, 0xAA64 if arm else 0x8664)
    else:
        header[:4] = b"\xcf\xfa\xed\xfe"
        struct.pack_into("<I", header, 4, 0x0100000C if arm else 0x01000007)
    return bytes(header)


def windows_import(dll: str, delay=False) -> bytes:
    data = bytearray(1536)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<HH", data, 68, 0x8664, 1)
    struct.pack_into("<H", data, 84, 240)
    optional = 88
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<IIII", data, optional + 240 + 8, 1024, 0x1000, 1024, 512)
    if delay:
        struct.pack_into("<II", data, optional + 112 + 13 * 8, 0x1000, 64)
        struct.pack_into("<IIIIIIII", data, 512, 1, 0x1100, 0, 0, 0, 0, 0, 0)
    else:
        struct.pack_into("<II", data, optional + 112 + 8, 0x1000, 40)
        struct.pack_into("<IIIII", data, 512, 0x1200, 0, 0, 0x1100, 0x1210)
    name = dll.encode("ascii") + b"\0"
    data[768:768 + len(name)] = name
    return bytes(data)


class Qualification(unittest.TestCase):
    def test_windows_normal_and_delay_imports_reject_unbundled_compiler_runtime(self):
        for delay in [False, True]:
            self.assertEqual(release.release_windows.verify(windows_import("KERNEL32.dll", delay)), ["kernel32.dll"])
            for dll in ["VCRUNTIME140.dll", "MSVCP140_1.dll", "CONCRT140.dll"]:
                with self.assertRaisesRegex(ValueError, "separate Visual C\\+\\+ runtime"):
                    release.release_windows.verify(windows_import(dll, delay))
        with self.assertRaisesRegex(ValueError, "separate Visual C\\+\\+ runtime"):
            release.release_payload.member_hashes("autoyou-connect.exe", io.BytesIO(windows_import("VCRUNTIME140.dll")))

    def test_windows_import_bounds_and_terminators_are_checked(self):
        original = windows_import("kernel32.dll")
        broken_name = bytearray(original)
        struct.pack_into("<I", broken_name, 512 + 12, 0x80000000)
        missing_terminator = bytearray(original)
        struct.pack_into("<II", missing_terminator, 88 + 112 + 8, 0x1000, 20)
        invalid_delay = bytearray(windows_import("kernel32.dll", True))
        struct.pack_into("<I", invalid_delay, 512, 0)
        for data in [original[:100], bytes(broken_name), bytes(missing_terminator), bytes(invalid_delay)]:
            with self.assertRaises(ValueError):
                release.release_windows.verify(data)

    def test_machine_headers_identify_all_six_native_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / "synthetic-binary"
            for kind, os_name in [("elf", "linux"), ("pe", "windows"), ("macho", "macos")]:
                for arm in [False, True]:
                    binary.write_bytes(executable(kind, arm))
                    self.assertEqual(release.binary_identity(binary), (os_name, "arm64" if arm else "x64"))
            for broken in [b"", b"MZ" + bytes(126), bytes(128)]:
                binary.write_bytes(broken)
                with self.assertRaises(ValueError):
                    release.binary_identity(binary)

    def fixture(self, root: Path, target="x86_64-unknown-linux-gnu"):
        artifact = root / "AutoYou-Connect-1.2.3-Ubuntu-x86_64.tar.gz"
        binary = executable("elf", False)
        binary_digest = hashlib.sha256(binary).hexdigest()
        entries = {"autoyou-connect": binary, "autoyou-connect-desktop": binary}
        entries.update({name: (release.ROOT / source).read_bytes() for name, source in release.release_payload.LEGAL.items()})
        def tar_bytes(debian=False):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w:gz") as archive:
                for name, data in entries.items():
                    prefix = ("usr/bin/" if name.startswith("autoyou-connect") else "usr/share/doc/autoyou-connect/") if debian else "AutoYou-Connect-1.2.3/"
                    info = tarfile.TarInfo(prefix + name)
                    info.size, info.mode = len(data), 0o755
                    archive.addfile(info, io.BytesIO(data))
            return output.getvalue()
        artifact.write_bytes(tar_bytes())
        deb = root / "AutoYou-Connect-1.2.3-Ubuntu-x86_64.deb"
        data = tar_bytes(True)
        header = f"{'data.tar.gz/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode("ascii")
        deb.write_bytes(b"!<arch>\n" + header + data + (b"\n" if len(data) % 2 else b""))
        for primary in [artifact, deb]:
            digest = hashlib.sha256(primary.read_bytes()).hexdigest()
            primary.with_name(primary.name + ".sha256").write_text(digest + "  " + primary.name + "\n")
            primary.with_name(primary.name + ".sbom.json").write_text(json.dumps({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {
                    "version": "1.2.3", "hashes": [{"alg": "SHA-256", "content": digest}]}}}))
        receipt = {"schema_version": 1, "product": "AutoYou Connect", "version": "1.2.3", "revision": "b" * 40,
                   "target": target, "binaries": {name: {"bytes": 128, "sha256": binary_digest} for name in ["cli", "desktop"]},
                   "qualification": {"cli": {"result": "passed", "binary_sha256": binary_digest, "version": "autoyou-connect 1.2.3", "checks": sorted(release.CLI_CHECKS)},
                                     "desktop_startup": {"result": "passed", "binary_sha256": binary_digest, "version": "1.2.3", "os": "linux", "ui_ready": True, "main_window": True}},
                   "assets": [{"name": path.name, "bytes": path.stat().st_size, "sha256": release.sha256(path)} for path in sorted(root.iterdir())]}
        path = root / "synthetic.receipt.json"
        path.write_text(json.dumps(receipt))
        return artifact, path, receipt

    def test_executable_sizes_must_be_positive_integers(self):
        for size in [None, True, 0, -1, 1.5, "128"]:
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "positive integer"):
                release.check_executable_size(size, "desktop")

    def test_executable_size_target_is_advisory(self):
        with redirect_stderr(io.StringIO()) as log:
            release.check_executable_size(49_999_999, "desktop")
            release.check_executable_size(50_000_000, "cli")
        self.assertEqual(log.getvalue(), "")
        with redirect_stderr(io.StringIO()) as log:
            release.check_executable_size(50_000_001, "desktop")
        self.assertIn("desktop is 50,000,001 bytes", log.getvalue())
        self.assertIn("50 MB target", log.getvalue())

    def test_size_warnings_allow_recording_and_promotion(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            packages = root / "packages"
            packages.mkdir()
            _, path, receipt = self.fixture(packages)
            path.unlink()  # Replace the fixture receipt with one from record().
            target = receipt["target"]
            cli, desktop = root / "cli", root / "desktop"
            for binary in (cli, desktop):
                binary.write_bytes(executable("elf", False))
            cli_report, desktop_report = root / "cli.json", root / "desktop.json"
            cli_report.write_text(json.dumps(receipt["qualification"]["cli"]))
            desktop_report.write_text(json.dumps(receipt["qualification"]["desktop_startup"]))
            # Exercise both stages with small, matching package contents.
            with patch.object(release, "EXECUTABLE_TARGET_MB", 0), redirect_stderr(io.StringIO()) as log:
                release.record(target, cli, desktop, packages, cli_report, desktop_report, "b" * 40, "1.2.3")
                result = release.verify_set(packages, "b" * 40, {target}, "1.2.3")
            self.assertEqual(result["result"], "passed")
            for component in ("desktop", "cli"):
                self.assertEqual(log.getvalue().count(f"{target} {component} is 128 bytes"), 2)

    def test_exact_payload_and_matrix_qualify_but_replaced_bytes_do_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact, _, _ = self.fixture(root)
            result = release.verify_set(root, "b" * 40, {"x86_64-unknown-linux-gnu"}, "1.2.3")
            self.assertEqual(result["result"], "passed")
            artifact.write_bytes(b"Altered archive contents")
            with self.assertRaises(ValueError):
                release.verify_set(root, "b" * 40, {"x86_64-unknown-linux-gnu"}, "1.2.3")

    def test_missing_target_wrong_revision_and_unqualified_files_stop_promotion(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root)
            for targets, revision in [(set(release.TARGETS), "b" * 40), ({"x86_64-unknown-linux-gnu"}, "c" * 40), (set(), "b" * 40)]:
                with self.assertRaises(ValueError):
                    release.verify_set(root, revision, targets, "1.2.3")
            (root / "identity.key").write_text("Synthetic state must not be distributed")
            with self.assertRaises(ValueError):
                release.verify_set(root, "b" * 40, {"x86_64-unknown-linux-gnu"}, "1.2.3")

    def test_path_traversal_and_forged_startup_proof_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, receipt = self.fixture(root)
            original = json.loads(json.dumps(receipt))
            receipt["assets"][0]["name"] = "../synthetic.tar.gz"
            path.write_text(json.dumps(receipt))
            with self.assertRaises(ValueError):
                release.verify_set(root, "b" * 40, {"x86_64-unknown-linux-gnu"}, "1.2.3")
            original["qualification"]["desktop_startup"]["binary_sha256"] = "d" * 64
            path.write_text(json.dumps(original))
            with self.assertRaises(ValueError):
                release.verify_set(root, "b" * 40, {"x86_64-unknown-linux-gnu"}, "1.2.3")

    def test_missing_notices_or_different_inner_executable_stop_qualification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact, _, receipt = self.fixture(root)
            release.verify_payloads(root, receipt)
            receipt["binaries"]["desktop"]["sha256"] = "e" * 64
            with self.assertRaisesRegex(ValueError, "packaged executable"):
                release.verify_payloads(root, receipt)
            receipt["binaries"]["desktop"]["sha256"] = receipt["binaries"]["cli"]["sha256"]
            receipt["assets"] = [item for item in receipt["assets"] if not item["name"].endswith(".sbom.json")]
            with self.assertRaisesRegex(ValueError, "checksum and SBOM"):
                release.verify_payloads(root, receipt)

    def test_private_state_inside_an_archive_is_rejected_even_with_matching_outer_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact, _, receipt = self.fixture(root)
            with tarfile.open(artifact) as original:
                contents = [(item, original.extractfile(item).read()) for item in original if item.isfile()]
            with tarfile.open(artifact, "w:gz") as archive:
                for item, data in contents:
                    archive.addfile(item, io.BytesIO(data))
                data = b"Synthetic test state, never an operator credential"
                item = tarfile.TarInfo("AutoYou-Connect-1.2.3/identity.key")
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            digest = release.sha256(artifact)
            artifact.with_name(artifact.name + ".sha256").write_text(digest + "  " + artifact.name + "\n")
            sbom_path = artifact.with_name(artifact.name + ".sbom.json")
            sbom = json.loads(sbom_path.read_text())
            sbom["metadata"]["component"]["hashes"][0]["content"] = digest
            sbom_path.write_text(json.dumps(sbom))
            with self.assertRaisesRegex(ValueError, "private state"):
                release.verify_payloads(root, receipt)

    def test_cross_platform_notice_line_endings_preserve_text_but_not_binary_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legal = root / "source"
            binary = executable("elf", False)
            expected = {"autoyou-connect": hashlib.sha256(binary).hexdigest()}
            artifact = root / "synthetic.tar.gz"
            entries = {"autoyou-connect": binary}
            for name, source in release.release_payload.LEGAL.items():
                data = (release.ROOT / source).read_bytes()
                if not name.endswith(".zip"):
                    data = data.replace(b"\r\n", b"\n")
                entries[name] = data
                path = legal / source
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data.replace(b"\n", b"\r\n") if not name.endswith(".zip") else data)
            with tarfile.open(artifact, "w:gz") as archive:
                for name, data in entries.items():
                    item = tarfile.TarInfo("AutoYou-Connect-test/" + name)
                    item.size, item.mode = len(data), 0o755
                    archive.addfile(item, io.BytesIO(data))
            release.release_payload.verify(artifact, expected, legal, "linux")
            (legal / "NOTICE").write_bytes(b"Altered notice")
            with self.assertRaisesRegex(ValueError, "notice is missing or altered"):
                release.release_payload.verify(artifact, expected, legal, "linux")


if __name__ == "__main__":
    unittest.main()

class NativeInstallerChecks(unittest.TestCase):
    def test_match_and_reject_changed_executable(self):
        for system, relative in [("windows", "autoyou-connect-desktop.exe"),
                                 ("macos", "AutoYou Connect.app/Contents/MacOS/autoyou-connect-desktop")]:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                binary = root / relative
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_bytes(b"synthetic desktop")
                expected = release.sha256(binary)
                release.compare_installer(root, expected, system)
                binary.write_bytes(b"other")
                with self.assertRaisesRegex(ValueError, "different desktop"):
                    release.compare_installer(root, expected, system)

    def test_private_build_details_are_excluded_from_export(self):
        from export_source import check_public_content
        for marker in [b"staging-" + b"app.example.invalid", b"partner." + b"example.com/dashboard", b"auto" + b"you-dev"]:
            with self.assertRaisesRegex(ValueError, "Private"):
                check_public_content("docs/guide.md", marker)
