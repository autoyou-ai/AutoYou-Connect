#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Portable Connect validation from either the monorepo or a standalone export."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import unquote, urlsplit

from export_source import check_cargo_dependencies
import collect_licenses


ROOT = Path(__file__).resolve().parents[1]


def check_source(root: Path = ROOT) -> str:
    manifests = {path.relative_to(root).as_posix(): tomllib.loads(path.read_text(encoding="utf-8"))
                 for path in root.rglob("Cargo.toml")
                 if not {"target", "dist", ".git"}.intersection(path.relative_to(root).parts)}
    check_cargo_dependencies(manifests)
    collect_licenses.verify(root)
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    version = workspace["package"]["version"]
    assert workspace["package"]["license"] == "Apache-2.0"
    assert json.loads((root / "apps/autoyou-connect-desktop/tauri.conf.json").read_text(encoding="utf-8"))["version"] == version
    assert json.loads((root / "platforms/chrome/extension/manifest.json").read_text(encoding="utf-8"))["version"] == version
    locked = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    for package in locked:
        if package["name"].startswith("autoyou-connect"):
            assert package["version"] == version, package["name"]
    config = json.loads((root / "apps/autoyou-connect-desktop/tauri.conf.json").read_text(encoding="utf-8"))
    for source in config["bundle"]["resources"]:
        path = (root / "apps/autoyou-connect-desktop" / source).resolve()
        assert path.is_relative_to(root.resolve()) and path.is_file(), source
    for file in [root / "README.md", root / "CONTRIBUTING.md", *list((root / "docs").rglob("*.md"))]:
        text = file.read_text(encoding="utf-8")
        if file.name == "README.md" and file.parent == root:
            assert text.isascii(), "README must use ASCII"
        for target in re.findall(r'!?\[[^\]]*\]\(([^\s)]+)(?:\s+"[^"]*")?\)', text):
            parsed = urlsplit(target.strip("<>"))
            if parsed.scheme or not parsed.path:
                continue
            path = (file.parent / unquote(parsed.path)).resolve()
            assert path.is_relative_to(root.resolve()), f"Public documentation escapes Connect: {file.name}: {target}"
            assert path.exists(), f"Broken documentation link: {file.name}: {target}"
    for required in ("LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md", "site/demo/index.html", "site/story/autoyou-connect-explainer.mp4"):
        assert (root / required).is_file(), required
    print("Connect source version, license resources, local documentation links and demo inputs: OK")
    return version


LINUX_LIBRARIES = {"dbus-1": "libdbus-1-dev", "alsa": "libasound2-dev", "xkbcommon": "libxkbcommon-dev",
                   "gtk+-3.0": "libgtk-3-dev", "webkit2gtk-4.1": "libwebkit2gtk-4.1-dev",
                   "ayatana-appindicator3-0.1": "libayatana-appindicator3-dev", "librsvg-2.0": "librsvg2-dev"}


def check_build_tools(root: Path = ROOT) -> None:
    """Name everything that is missing before a long build starts."""
    problems = []
    minimum = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["rust-version"]
    if not shutil.which("cargo") or not shutil.which("rustc"):
        problems.append("Rust was not found. Install it from https://rustup.rs")
    else:
        found = re.search(r"(\d+)\.(\d+)", subprocess.check_output(["rustc", "--version"], text=True))
        if tuple(map(int, found.groups())) < tuple(map(int, minimum.split(".")[:2])):
            problems.append(f"Rust {minimum} or newer is needed, found {found[0]}. Run: rustup update stable")
        for tool, component in (("fmt", "rustfmt"), ("clippy", "clippy")):
            if subprocess.run(["cargo", tool, "--version"], capture_output=True).returncode:
                problems.append(f"Run: rustup component add {component}")
    if sys.platform.startswith("linux"):
        if not shutil.which("cc"):
            problems.append("Run: sudo apt-get install build-essential")
        if not shutil.which("pkg-config"):
            problems.append("Run: sudo apt-get install pkg-config " + " ".join(LINUX_LIBRARIES.values()))
        else:
            missing = [package for library, package in LINUX_LIBRARIES.items()
                       if subprocess.run(["pkg-config", "--exists", library]).returncode]
            if missing:
                problems.append("Run: sudo apt-get install " + " ".join(missing))
    if problems:
        raise SystemExit("Before you can build Connect:\n- " + "\n- ".join(problems))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check release inputs and Python contracts without compiling Rust")
    args = parser.parse_args()
    check_source()
    if not args.check:
        check_build_tools()
    with tempfile.TemporaryDirectory(prefix="autoyou-connect-validation-") as temporary:
        env = dict(os.environ, AUTOYOU_TEST_ROOT=temporary, PYTHONDONTWRITEBYTECODE="1")
        commands = [[sys.executable, "-m", "unittest", "discover", "-s", "scripts/tests", "-q"]]
        if not args.check:
            commands += [["cargo", "fmt", "--all", "--", "--check"], ["cargo", "test", "--workspace", "--locked"], ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"]]
        for command in commands:
            subprocess.run(command, cwd=ROOT, env=env, check=True)
    print("CONNECT_VALIDATION_OK")


if __name__ == "__main__":
    main()
