# SPDX-License-Identifier: Apache-2.0
"""Functional release-boundary checks, with synthetic inputs and temp stores."""
import hashlib
import importlib.util
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


exporter = load("export_source")
sbom = load("generate_sbom")


class ReleaseTools(unittest.TestCase):
    def test_local_dependencies_allow_internal_siblings_and_vendor_patches(self):
        exporter.check_cargo_dependencies({
            "Cargo.toml": {"workspace": {"dependencies": {"wire": {"path": "crates/wire"}}},
                           "patch": {"crates-io": {"codec": {"path": "vendor/codec"}}}},
            "crates/wire/Cargo.toml": {},
            "vendor/codec/Cargo.toml": {},
            "crates/client/Cargo.toml": {
                "dependencies": {"wire": {"path": "../wire"}, "remote": "1"},
                "target": {"cfg(windows)": {"build-dependencies": {"codec": {"path": "../../vendor/codec"}}}},
            },
        })

    def test_local_dependencies_reject_escapes_and_missing_exported_sources(self):
        for table in ("dependencies", "dev-dependencies", "build-dependencies", "target", "patch", "replace", "workspace"):
            for path in ("../../../../private", "/private", "C:/private", "..\\private", "missing"):
                with self.subTest(table=table, path=path):
                    dependencies = {"synthetic": {"path": path}}
                    value = {table: dependencies}
                    if table == "target":
                        value = {table: {"cfg(windows)": {"dependencies": dependencies}}}
                    elif table == "patch":
                        value = {table: {"crates-io": dependencies}}
                    elif table == "workspace":
                        value = {table: {"dependencies": dependencies}}
                    with self.assertRaises(ValueError):
                        exporter.check_cargo_dependencies({"crates/client/Cargo.toml": value})

    def test_committed_dependency_escape_cannot_be_hidden_by_worktree_edits(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo = base / "repo"
            connect = repo / "AutoYou-Connect"
            connect.mkdir(parents=True)
            manifest = connect / "Cargo.toml"
            manifest.write_text('[workspace.package]\nversion = "1.2.3"\n'
                                '[workspace.dependencies]\nprivate = {path = "../private"}\n')
            git_env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_NOSYSTEM="1")
            for args in (("init", "-q"), ("add", "."),
                         ("-c", "user.name=Synthetic Contributor", "-c", "user.email=contributor@example.invalid",
                          "-c", "commit.gpgsign=false", "commit", "-qm", "Synthetic dependency boundary")):
                subprocess.run(["git", "-C", str(repo), *args], env=git_env, check=True)
            manifest.write_text('[workspace.package]\nversion = "1.2.3"\n')
            output = base / "refused-export"
            with self.assertRaisesRegex(ValueError, "escapes Connect"):
                exporter.export_source(connect, output)
            self.assertFalse(output.exists(), "validate committed dependencies before extracting any files")

    def test_maintainer_markers_are_rejected_in_paths_and_contents(self):
        name = "app-store-" + "metadata.md"
        with self.assertRaisesRegex(ValueError, "Private maintainer"):
            exporter.check_public_content("docs/" + name, b"")
        with self.assertRaisesRegex(ValueError, "Private maintainer"):
            exporter.check_public_content("README.md", ("private: " + name.upper()).encode())
        exporter.check_public_content("docs/public.md", b"Public packaging instructions")

    def test_local_build_inputs_and_receipts_are_excluded(self):
        for path in ("SOURCE.json", ".env.local", "dist/app.zip", "logs/runtime.LOG",
                     "state/host.json", "state/store.sqlite", "identity.KEY", "certificate.p12"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "forbidden"):
                exporter.check_public_path(Path(path))
        with self.assertRaisesRegex(ValueError, "Private"):
            exporter.check_public_content("README.md", b"C:\\Users\\Example\\project")
        for ref in (b"clients/" + b"android/src", b"AutoYou-Server" + b"/shared/example.py",
                    b"autoyou-website" + b"\\files"):
            with self.assertRaisesRegex(ValueError, "Private"):
                exporter.check_public_content("README.md", ref)
        exporter.check_public_content("README.md", b"https://github.com/autoyou-ai/AutoYou-Connect/")

    def test_committed_export_excludes_parent_untracked_and_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo = base / "repo"
            repo.mkdir()
            git_env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_NOSYSTEM="1")
            def git(*args):
                subprocess.run(["git", "-C", str(repo), *args], env=git_env, check=True)
            connect = repo / "AutoYou-Connect"
            connect.mkdir()
            (connect / "Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n')
            (connect / "README.md").write_text("Synthetic original source")
            (repo / "private-parent.txt").write_text("Synthetic parent content")
            git("init", "-q")
            git("add", ".")
            author = ["-c", "user.name=Synthetic Contributor", "-c", "user.email=contributor@example.invalid", "-c", "commit.gpgsign=false"]
            git(*author, "commit", "-qm", "Synthetic export fixture")
            (connect / "README.md").write_text("Uncommitted change must not escape")
            (connect / "private-fixture.json").write_text("Synthetic untracked content")
            output = base / "output"
            receipt = exporter.export_source(connect, output)
            self.assertEqual(receipt["version"], "1.2.3")
            self.assertEqual((output / "README.md").read_text(), "Synthetic original source")
            self.assertFalse((output / "private-parent.txt").exists())
            self.assertFalse((output / "private-fixture.json").exists())
            self.assertFalse((output / ".git").exists())
            tree = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD:AutoYou-Connect"],
                                           env=git_env, text=True).strip()
            self.assertEqual(receipt, {"product": "AutoYou Connect", "version": "1.2.3", "tree": tree, "files": 2})
            self.assertEqual(sorted(p.name for p in output.iterdir()), ["Cargo.toml", "README.md"])
            (repo / "private-parent.txt").write_text("Unrelated revision")
            git("add", "private-parent.txt")
            git(*author, "commit", "-qm", "Parent-only change")
            self.assertEqual(exporter.export_source(connect, base / "second"), receipt)
            with self.assertRaises(ValueError):
                exporter.export_source(connect, output)
            (connect / "identity.key").write_text("Synthetic sensitive state must not be exported")
            git("add", "AutoYou-Connect/identity.key")
            git(*author, "commit", "-qm", "Synthetic forbidden state fixture")
            with self.assertRaises(ValueError):
                exporter.export_source(connect, base / "refused-export")

    def test_msix_inventory_hashes_real_members_and_rejects_mismatched_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "apps/autoyou-connect-desktop").mkdir(parents=True)
            (root / "docs/launch").mkdir(parents=True)
            (root / "apps/autoyou-connect-desktop/tauri.conf.json").write_text('{"version":"1.2.3"}')
            (root / "docs/launch/dependencies.json").write_text(json.dumps({"packages":[{"name":"example", "version":"1.0.0", "declared_license":"MIT"}]}))
            artifact = root / "example.msix"
            executable = b"Synthetic executable content"
            with zipfile.ZipFile(artifact, "w") as archive:
                archive.writestr("AppxManifest.xml", '<Package><Identity Version="1.2.3.0"/></Package>')
                archive.writestr("autoyou-connect-desktop.exe", executable)
            result = sbom.inventory(artifact, root)
            component = next(c for c in result["components"] if c["name"] == "autoyou-connect-desktop.exe")
            self.assertEqual(component["hashes"][0]["content"], hashlib.sha256(executable).hexdigest())
            self.assertEqual(result["metadata"]["component"]["hashes"][0]["content"], hashlib.sha256(artifact.read_bytes()).hexdigest())
            (root / "apps/autoyou-connect-desktop/tauri.conf.json").write_text('{"version":"1.2.4"}')
            with self.assertRaises(ValueError):
                sbom.inventory(artifact, root)

    @unittest.skipUnless(os.name == "nt", "Windows packaging behavior requires PowerShell")
    def test_failed_or_stale_nsis_never_becomes_a_setup_download(self):
        for bundle_status in (7, 0):
            with self.subTest(bundle_status=bundle_status), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "platforms/windows").mkdir(parents=True)
                (root / "apps/autoyou-connect-desktop").mkdir(parents=True)
                (root / "apps/autoyou-connect-desktop/tauri.conf.json").write_text(json.dumps({
                    "version":"1.2.3", "productName":"Synthetic Connect", "bundle":{"resources":{}}
                }))
                shutil.copyfile(ROOT / "platforms/windows/package-windows.ps1", root / "platforms/windows/package-windows.ps1")
                arm = platform.machine().lower() in {"arm64", "aarch64"}
                target = "aarch64-pc-windows-msvc" if arm else "x86_64-pc-windows-msvc"
                arch = "arm64" if arm else "x64"
                release = root / "target" / target / "release"
                (release / "bundle/nsis").mkdir(parents=True)
                for name in ("autoyou-connect.exe", "autoyou-connect-desktop.exe"):
                    (release / name).write_bytes(b"Synthetic binary")
                stale = release / f"bundle/nsis/Synthetic Connect_1.2.3_{arch}-setup.exe"
                stale.write_bytes(b"Stale synthetic installer")
                os.utime(stale, (1_600_000_000, 1_600_000_000))
                harness = root / "test.ps1"
                harness.write_text('''param([string]$Root, [int]$BundleStatus)
$ErrorActionPreference = 'Stop'
function global:cargo {
    if ($args[0] -eq 'build') {
        if ($args -notcontains '--target') { throw 'CLI static CRT build needs an explicit target' }
        if (($env:RUSTFLAGS + $env:CARGO_ENCODED_RUSTFLAGS) -notmatch 'target-feature=[+]crt-static') {
            throw 'CLI static CRT build flag was not applied'
        }
    }
    if ($args[0] -eq 'metadata') {
        @{target_directory=(Join-Path $Root 'target')} | ConvertTo-Json -Compress
    }
    if ($args[0] -eq 'tauri' -and $args[1] -eq 'bundle') {
        $global:LASTEXITCODE = $BundleStatus
    } else {
        $global:LASTEXITCODE = 0
    }
}
& (Join-Path $Root 'platforms/windows/package-windows.ps1') -UnsignedDev -OutputDir (Join-Path $Root 'output')
''', encoding="utf-8")
                shell = shutil.which("pwsh") or shutil.which("powershell")
                child_env = dict(os.environ)
                child_env.pop("PSModulePath", None)
                result = subprocess.run([shell, "-NoProfile", "-File", str(harness), "-Root", str(root), "-BundleStatus", str(bundle_status)], env=child_env, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse(list((root / "output").glob("*-setup.exe")), "failed/stale NSIS output must never be published as a setup file")
                message = "NSIS bundling failed" if bundle_status else "NSIS did not generate"
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
