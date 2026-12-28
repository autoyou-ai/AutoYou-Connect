#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Record and verify native release artifacts before a GitHub release is published."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import shutil
import sys
import tarfile
import tempfile
import tomllib

import release_payload
import release_windows


ROOT = Path(__file__).resolve().parents[1]
EXECUTABLE_TARGET_MB = 50  # Advisory, per uncompressed executable.
TARGETS = {
    "x86_64-pc-windows-msvc": ("windows", "x64"),
    "aarch64-pc-windows-msvc": ("windows", "arm64"),
    "aarch64-apple-darwin": ("macos", "arm64"),
    "x86_64-apple-darwin": ("macos", "x64"),
    "x86_64-unknown-linux-gnu": ("linux", "x64"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64"),
}
CLI_CHECKS = {"mcp_initialization", "invite_pairing", "http_app_forwarding", "websocket_upgrade_and_echo",
              "bidirectional_chat", "disconnect", "eof_shutdown"}


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_executable_size(size: int, component: str) -> None:
    if type(size) is not int or size <= 0:
        raise ValueError(f"{component} executable size must be a positive integer")
    if size > EXECUTABLE_TARGET_MB * 1_000_000:
        prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "Warning: "
        print(f"{prefix}{component} is {size:,} bytes, above the {EXECUTABLE_TARGET_MB} MB target. "
              "This does not block release.", file=sys.stderr)


def binary_identity(path: Path) -> tuple[str, str]:
    with path.open("rb") as stream:
        header = stream.read(64)
        if len(header) < 64:
            raise ValueError("Executable header is truncated")
        if header[:4] == b"\x7fELF":
            if header[4:7] != b"\x02\x01\x01":
                raise ValueError("Expected a 64-bit little-endian ELF executable")
            machine = struct.unpack_from("<H", header, 18)[0]
            arch = {62: "x64", 183: "arm64"}.get(machine)
            if arch:
                return "linux", arch
        elif header[:2] == b"MZ":
            offset = struct.unpack_from("<I", header, 60)[0]
            if not 64 <= offset <= 1024 * 1024:
                raise ValueError("Invalid PE header offset")
            stream.seek(offset)
            pe = stream.read(6)
            if len(pe) != 6 or pe[:4] != b"PE\0\0":
                raise ValueError("Invalid PE signature")
            arch = {0x8664: "x64", 0xAA64: "arm64"}.get(struct.unpack_from("<H", pe, 4)[0])
            if arch:
                return "windows", arch
        elif header[:4] == b"\xcf\xfa\xed\xfe":
            arch = {0x01000007: "x64", 0x0100000C: "arm64"}.get(struct.unpack_from("<I", header, 4)[0])
            if arch:
                return "macos", arch
    raise ValueError("Unsupported executable format or CPU architecture")


def version(root: Path = ROOT) -> str:
    value = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if json.loads((root / "apps/autoyou-connect-desktop/tauri.conf.json").read_text(encoding="utf-8"))["version"] != value:
        raise ValueError("Desktop and workspace versions differ")
    return value


def read_proof(path: Path, binary: Path) -> dict:
    proof = json.loads(path.read_text(encoding="utf-8"))
    if proof.get("result") != "passed" or proof.get("binary_sha256") != sha256(binary):
        raise ValueError("Qualification report does not match the actual executable")
    return proof


def compare_installer(directory: Path, expected: str, system: str) -> None:
    if system == "macos":
        candidates = [directory / "AutoYou Connect.app/Contents/MacOS/autoyou-connect-desktop"]
    else:
        candidates = [path for path in directory.rglob("*")
                      if path.name.lower() in {"autoyou-connect-desktop.exe", "autoyou connect.exe"}]
    if len(candidates) != 1:
        raise ValueError("Expected exactly one desktop executable in the installer")
    binary = candidates[0]
    if (binary.is_symlink() or not binary.is_file() or not binary.resolve().is_relative_to(directory.resolve())
            or sha256(binary) != expected):
        raise ValueError("The installer contains a different desktop executable")


def inspect_installer(artifact: Path, expected: str, system: str) -> dict:
    """Read the actual distributed payload on the native builder without running it."""
    with tempfile.TemporaryDirectory(prefix="connect-installer-") as tmp:
        directory = Path(tmp)
        if system == "macos":
            subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", tmp, str(artifact)], check=True)
            try:
                compare_installer(directory, expected, system)
            finally:
                subprocess.run(["hdiutil", "detach", tmp], check=True)
        else:
            tool = shutil.which("7z") or shutil.which("7zz")
            if not tool:
                raise ValueError("Install 7-Zip to inspect the NSIS installer")
            subprocess.run([tool, "x", "-y", "-o" + tmp, str(artifact.resolve())], check=True)
            compare_installer(directory, expected, system)
    return {"sha256": sha256(artifact), "desktop_sha256": expected, "result": "passed"}


def verify_payloads(folder: Path, receipt: dict, root: Path = ROOT) -> None:
    system = TARGETS[receipt["target"]][0]
    primary = [item["name"] for item in receipt["assets"] if not item["name"].endswith((".sha256", ".sbom.json"))]
    required = {"windows": [".zip", ".exe"], "macos": [".zip", ".dmg", ".tar.gz"], "linux": [".deb", ".tar.gz"]}[system]
    if len(primary) != len(required) or any(sum(name.endswith(suffix) for name in primary) != 1 for suffix in required):
        raise ValueError("The native installer and portable artifact set is incomplete")
    all_names = {item["name"] for item in receipt["assets"]}
    expected_names = set(primary) | {name + suffix for name in primary for suffix in [".sha256", ".sbom.json"]}
    if all_names != expected_names:
        raise ValueError("Each release artifact requires its checksum and SBOM, without extra files")
    for name in primary:
        artifact = folder / name
        expected_hash = sha256(artifact)
        if (folder / (name + ".sha256")).read_text(encoding="utf-8").strip() != expected_hash + "  " + name:
            raise ValueError("An artifact checksum sidecar is incorrect")
        sbom = json.loads((folder / (name + ".sbom.json")).read_text(encoding="utf-8"))
        component = sbom.get("metadata", {}).get("component", {})
        if (sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.6"
                or component.get("version") != receipt["version"]
                or {"alg": "SHA-256", "content": expected_hash} not in component.get("hashes", [])):
            raise ValueError("An artifact SBOM does not identify the packaged bytes and version")
        binaries = receipt["binaries"]
        if name.endswith((".exe", ".dmg")):
            if receipt.get("qualification", {}).get("installer") != {
                    "sha256": expected_hash, "desktop_sha256": binaries["desktop"]["sha256"], "result": "passed"}:
                raise ValueError("Installer qualification does not match the package and tested desktop")
        if name.endswith((".zip", ".tar.gz", ".deb")):
            if system == "windows":
                expected = {"AutoYou Connect.exe": binaries["desktop"]["sha256"], "autoyou-connect.exe": binaries["cli"]["sha256"]}
            elif system == "macos" and name.endswith(".tar.gz"):
                expected = {"autoyou-connect": binaries["cli"]["sha256"]}
            elif system == "macos":
                expected = {"autoyou-connect-desktop": binaries["desktop"]["sha256"]}
            else:
                expected = {"autoyou-connect": binaries["cli"]["sha256"], "autoyou-connect-desktop": binaries["desktop"]["sha256"]}
            release_payload.verify(artifact, expected, root, system)


def cli_archive(binary: Path, target: str, output: Path, root: Path = ROOT) -> Path:
    if binary_identity(binary) != TARGETS[target]:
        raise ValueError("CLI architecture differs from the portable archive target")
    system, arch = TARGETS[target]
    label = {"macos": "macOS", "linux": "Linux", "windows": "Windows"}[system]
    output.mkdir(parents=True, exist_ok=True)
    path = output / f"AutoYou-Connect-{version(root)}-{label}-{arch}-CLI.tar.gz"
    with tempfile.TemporaryDirectory(prefix="ayc-cli-archive-") as temporary:
        temporary = Path(temporary)
        import shutil
        shutil.copyfile(binary, temporary / binary.name)
        (temporary / binary.name).chmod(0o755)
        for name in ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"]:
            shutil.copyfile(root / name, temporary / name)
        legal = temporary / "licenses/dimpl"
        legal.mkdir(parents=True)
        for name in ["LICENSE-MIT.txt", "LICENSE-APACHE.txt"]:
            shutil.copyfile(root / "vendor/dimpl" / name, legal / name)
        shutil.copyfile(root / "docs/launch/dependencies.json", temporary / "licenses/dependencies.json")
        shutil.copyfile(root / "licenses/cargo-notices.zip", temporary / "licenses/cargo-notices.zip")
        def owner(info):
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            return info
        with tarfile.open(path, "w:gz") as archive:
            for item in sorted(temporary.iterdir()):
                archive.add(item, arcname=item.name, filter=owner)
    path.with_name(path.name + ".sha256").write_text(sha256(path) + "  " + path.name + "\n", encoding="utf-8")
    return path


def record(target: str, cli: Path, desktop: Path, output: Path, cli_report: Path, desktop_report: Path,
           revision: str, source_version: str) -> Path:
    if target not in TARGETS or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a supported native target and full Git revision")
    for component, binary in (("cli", cli), ("desktop", desktop)):
        check_executable_size(binary.stat().st_size, f"{target} {component}")
        if binary_identity(binary) != TARGETS[target]:
            raise ValueError("Executable OS/CPU differs from the release target")
    cli_proof = read_proof(cli_report, cli)
    desktop_proof = read_proof(desktop_report, desktop)
    if cli_proof.get("version") != "autoyou-connect " + source_version or desktop_proof.get("version") != source_version:
        raise ValueError("Tested executable version differs from the source version")
    if not desktop_proof.get("ui_ready") or not desktop_proof.get("main_window"):
        raise ValueError("The native desktop UI was not initialized")
    if not CLI_CHECKS.issubset(cli_proof.get("checks", [])):
        raise ValueError("The packaged CLI did not pass the required protocol smoke checks")
    assets = []
    for path in sorted(output.iterdir()):
        if path.name.endswith(".receipt.json"):
            continue
        if not path.is_file() or path.is_symlink() or not path.name.startswith("AutoYou-Connect-" + source_version + "-"):
            raise ValueError("Unexpected file in the release artifact directory")
        if not path.name.endswith((".exe", ".zip", ".deb", ".tar.gz", ".dmg", ".sha256", ".sbom.json")):
            raise ValueError("Unsupported release artifact type")
        if path.stat().st_size == 0:
            raise ValueError("Release artifact is empty")
        assets.append({"name": path.name, "bytes": path.stat().st_size, "sha256": sha256(path)})
    if not assets or not any(not asset["name"].endswith((".sha256", ".sbom.json")) for asset in assets):
        raise ValueError("There are no release binaries to record")
    receipt = {"schema_version": 1, "product": "AutoYou Connect", "version": source_version,
               "revision": revision, "target": target,
               "binaries": {"cli": {"bytes": cli.stat().st_size, "sha256": sha256(cli)},
                            "desktop": {"bytes": desktop.stat().st_size, "sha256": sha256(desktop)}},
               "qualification": {"cli": {key: value for key, value in cli_proof.items() if key != "binary"},
                                 "desktop_startup": {key: value for key, value in desktop_proof.items() if key != "binary"}},
               "assets": assets}
    if TARGETS[target][0] == "windows":
        receipt["qualification"]["windows_runtime"] = {
            "result": "passed", "imports": {"cli": release_windows.verify_binary(cli),
                                               "desktop": release_windows.verify_binary(desktop)},
            "scope": "Static CRT import verification; the GUI also requires the documented WebView2 runtime"}
    system = TARGETS[target][0]
    if system in {"windows", "macos"}:
        extension = ".exe" if system == "windows" else ".dmg"
        installer, = output.glob("*" + extension)
        receipt["qualification"]["installer"] = inspect_installer(installer, sha256(desktop), system)
        if os.environ.get("AUTOYOU_CONNECT_SIGN") == "1":
            if system == "macos":
                subprocess.run(["xcrun", "stapler", "validate", str(installer)], check=True)
            else:
                # The Windows packager locates the matching SDK and checks all three signatures.
                for executable in [cli, desktop, installer]:
                    subprocess.run(["pwsh", "-NoProfile", "-Command",
                                    "if ((Get-AuthenticodeSignature -LiteralPath $env:CONNECT_VERIFY_PATH).Status -ne 'Valid') {exit 1}"],
                                   env={**os.environ, "CONNECT_VERIFY_PATH": str(executable)}, check=True)
            receipt["qualification"]["signed"] = True
    verify_payloads(output, receipt)
    path = output / f"AutoYou-Connect-{source_version}-{target}.receipt.json"
    path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return path


def verify_set(folder: Path, revision: str, expected_targets: set[str], source_version: str) -> dict:
    if not expected_targets or not expected_targets.issubset(TARGETS) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a nonempty native target matrix and full Git revision")
    found = set()
    assets = {}
    for receipt_path in folder.glob("*.receipt.json"):
        if receipt_path.is_symlink() or not receipt_path.is_file():
            raise ValueError("Build receipts must be regular files")
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        target = receipt.get("target")
        if target not in expected_targets or target in found:
            raise ValueError("Duplicate or unexpected release target")
        if receipt.get("revision") != revision or receipt.get("version") != source_version:
            raise ValueError("Artifacts were built from different versions or Git revisions")
        if receipt.get("schema_version") != 1 or receipt.get("product") != "AutoYou Connect" or not receipt.get("assets"):
            raise ValueError("Invalid native build receipt")
        for component, proof_key in [("cli", "cli"), ("desktop", "desktop_startup")]:
            binary = receipt.get("binaries", {}).get(component, {})
            proof = receipt.get("qualification", {}).get(proof_key, {})
            check_executable_size(binary.get("bytes"), f"{target} {component}")
            if (not re.fullmatch(r"[0-9a-f]{64}", binary.get("sha256", ""))
                    or proof.get("result") != "passed" or proof.get("binary_sha256") != binary["sha256"]):
                raise ValueError("Qualification does not identify the tested native binaries")
        cli_proof = receipt["qualification"]["cli"]
        desktop_proof = receipt["qualification"]["desktop_startup"]
        if (TARGETS[target][0] == "windows"
                and receipt["qualification"].get("windows_runtime", {}).get("result") != "passed"):
            raise ValueError("Required Windows runtime import qualification is missing")
        if (not CLI_CHECKS.issubset(cli_proof.get("checks", []))
                or cli_proof.get("version") != "autoyou-connect " + source_version
                or desktop_proof.get("version") != source_version
                or not desktop_proof.get("ui_ready") or not desktop_proof.get("main_window")
                or desktop_proof.get("os") != TARGETS[target][0]):
            raise ValueError("Required native startup or protocol checks are missing")
        found.add(target)
        for asset in receipt["assets"]:
            name = asset["name"]
            if not isinstance(name, str) or Path(name).name != name or "/" in name or "\\" in name:
                raise ValueError("Unsafe artifact filename")
            if name in assets:
                raise ValueError("An artifact filename is reused by multiple native targets")
            path = folder / name
            if path.is_symlink() or not path.is_file() or path.stat().st_size != asset["bytes"] or sha256(path) != asset["sha256"]:
                raise ValueError("Artifact bytes differ from the native build receipt")
            assets[name] = asset
        verify_payloads(folder, receipt)
    if found != expected_targets:
        raise ValueError("The native release matrix is incomplete")
    expected_files = set(assets) | {path.name for path in folder.glob("*.receipt.json")}
    if {path.name for path in folder.iterdir()} != expected_files:
        raise ValueError("The artifact directory contains unqualified files")
    for name, asset in assets.items():
        if name.endswith(".sha256"):
            target_name = name.removesuffix(".sha256")
            expected = assets.get(target_name)
            if expected is None or (folder / name).read_text(encoding="utf-8").strip() != expected["sha256"] + "  " + target_name:
                raise ValueError("An artifact checksum sidecar is incorrect")
    return {"result": "passed", "revision": revision, "version": source_version,
            "targets": sorted(found), "assets": [assets[name] for name in sorted(assets)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    identify = commands.add_parser("inspect")
    identify.add_argument("binary", type=Path)
    portable = commands.add_parser("cli-archive")
    portable.add_argument("--binary", type=Path, required=True)
    portable.add_argument("--target", choices=TARGETS, required=True)
    portable.add_argument("--output", type=Path, required=True)
    native = commands.add_parser("record")
    native.add_argument("--target", choices=TARGETS, required=True)
    for name in ["cli", "desktop", "output", "cli-report", "desktop-report"]:
        native.add_argument("--" + name, type=Path, required=True)
    native.add_argument("--revision", required=True)
    complete = commands.add_parser("verify-set")
    complete.add_argument("--directory", type=Path, required=True)
    complete.add_argument("--revision", required=True)
    complete.add_argument("--targets", nargs="+", choices=TARGETS, default=list(TARGETS))
    args = parser.parse_args()
    if args.command == "inspect":
        print(json.dumps(dict(zip(["os", "architecture"], binary_identity(args.binary)))))
    elif args.command == "cli-archive":
        print(cli_archive(args.binary, args.target, args.output))
    elif args.command == "record":
        print(record(args.target, args.cli, args.desktop, args.output, args.cli_report, args.desktop_report, args.revision, version()))
    else:
        print(json.dumps(verify_set(args.directory, args.revision, set(args.targets), version()), indent=2))


if __name__ == "__main__":
    main()
