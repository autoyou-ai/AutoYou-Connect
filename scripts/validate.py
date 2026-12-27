#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Portable Connect validation from either the monorepo or a standalone export."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import unquote, urlsplit

import collect_licenses


ROOT = Path(__file__).resolve().parents[1]


def check_source(root: Path = ROOT) -> str:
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check release inputs and Python contracts without compiling Rust")
    args = parser.parse_args()
    check_source()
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
