#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and qualify one native Connect release target without the parent repository."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

import release
import smoke_binary
import smoke_desktop
import check_icons
import generate_sbom


ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    subprocess.run([str(arg) for arg in args], cwd=ROOT, check=True)


def build(target: str, output: Path):
    expected = release.TARGETS[target]
    system = {"win32": "windows", "darwin": "macos", "linux": "linux"}.get(sys.platform)
    architecture = {"AMD64": "x64", "x86_64": "x64", "ARM64": "arm64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine())
    if (system, architecture) != expected:
        raise ValueError("Release qualification must run natively on the target OS and architecture")
    if system == "linux" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        raise ValueError("The desktop check needs a display. Run this inside: dbus-run-session -- xvfb-run -a")
    if output.exists() and any(output.iterdir()):
        raise ValueError("Use an empty output directory; stale release files are never promoted")
    output.mkdir(parents=True, exist_ok=True)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    changed = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal", "--", str(ROOT)], cwd=ROOT, text=True)
    if changed.strip():
        raise ValueError("Commit the Connect source before building a release candidate")
    metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"], cwd=ROOT, text=True))
    target_dir = Path(metadata["target_directory"])
    signed = os.environ.get("AUTOYOU_CONNECT_SIGN") == "1"
    if system == "windows":
        run("pwsh", "-NoProfile", "-File", ROOT / "platforms/windows/package-windows.ps1",
            "-Target", target, *([] if signed else ["-UnsignedDev"]), "-OutputDir", output)
        cli = target_dir / target / "release/autoyou-connect.exe"
        desktop = target_dir / target / "release/autoyou-connect-desktop.exe"
    elif system == "macos":
        run("cargo", "build", "--release", "--locked", "--target", target, "-p", "autoyou-connect-cli")
        run("bash", ROOT / "platforms/apple/package-macos.sh", *([] if signed else ["--unsigned-dev"]), "--assemble-app", "--target", target, "--output", output)
        cli = target_dir / target / "release/autoyou-connect"
        desktop = target_dir / target / "release/bundle/macos/AutoYou Connect.app/Contents/MacOS/autoyou-connect-desktop"
        release.cli_archive(cli, target, output)
    else:
        run("bash", ROOT / "platforms/linux-wsl/package-ubuntu.sh", "--output", output)
        cli = target_dir / "release/autoyou-connect"
        desktop = target_dir / "release/autoyou-connect-desktop"
    cli_proof = smoke_binary.smoke(cli.resolve(strict=True))
    run(sys.executable, ROOT / "scripts/smoke_agents.py", "--binary", cli.resolve(strict=True))
    desktop_proof = smoke_desktop.smoke(desktop.resolve(strict=True))
    desktop_proof["packaged_icons"] = check_icons.verify(system, desktop, output)
    for artifact in list(output.iterdir()):
        if not artifact.name.endswith(".sha256"):
            document = generate_sbom.inventory(artifact, ROOT)
            artifact.with_name(artifact.name + ".sbom.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="ayc-release-proofs-") as temporary:
        temporary = Path(temporary)
        cli_report, desktop_report = temporary / "cli.json", temporary / "desktop.json"
        cli_report.write_text(json.dumps(cli_proof), encoding="utf-8")
        desktop_report.write_text(json.dumps(desktop_proof), encoding="utf-8")
        return release.record(target, cli, desktop, output, cli_report, desktop_report, revision, release.version())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=release.TARGETS, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(build(args.target, args.output.resolve()))


if __name__ == "__main__":
    main()
