#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Export only committed Connect sources, never the surrounding private tree."""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import tomllib


def export_source(root: Path, destination: Path, revision: str = "HEAD") -> dict:
    root = root.resolve()
    destination = destination.resolve()
    if destination.exists():
        raise ValueError("Destination must not exist; existing files are never replaced")
    top = Path(subprocess.check_output(["git", "-C", str(root), "rev-parse", "--show-toplevel"], text=True).strip()).resolve()
    prefix = root.relative_to(top).as_posix()
    commit = subprocess.check_output(["git", "-C", str(top), "rev-parse", "--verify", revision + "^{commit}"], text=True).strip()
    tree = commit if prefix == "." else commit + ":" + prefix
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "-C", str(top), "archive", "--format=tar", tree], stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            members = source.getmembers()
            for member in members:
                path = PurePosixPath(member.name)
                if path.is_absolute() or ".." in path.parts or "\\" in member.name or any(":" in part for part in path.parts) or not (member.isfile() or member.isdir()):
                    raise ValueError("Source archive contains an unsafe path or non-regular file")
                if any(part in {".git", "target", "dist", ".env", "private", "support_training", "private-fixture.json", "identity.key", "config.keystore.enc", "config.encrypted"} for part in path.parts):
                    raise ValueError("Source archive contains a forbidden distribution input")
            destination.mkdir(parents=True)
            source.extractall(destination, members=members, filter="data")
    version = tomllib.loads((destination / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    receipt = {"product": "AutoYou Connect", "version": version, "revision": commit,
               "scope": "Committed Connect tree only; no parent repository or Git history",
               "files": sum(member.isfile() for member in members)}
    (destination / "SOURCE.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    print(json.dumps(export_source(Path(__file__).resolve().parents[1], args.output, args.revision), indent=2))


if __name__ == "__main__":
    main()
