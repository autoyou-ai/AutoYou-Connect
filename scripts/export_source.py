#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Export the committed Connect tree and print its receipt on stdout."""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
import tomllib


def check_cargo_dependencies(manifests: dict[str, dict]) -> None:
    """Require every local Cargo dependency to exist inside the Connect export."""
    def check(manifest: str, dependency: dict) -> None:
        if "path" not in dependency:
            return
        path = dependency["path"]
        if not isinstance(path, str) or not path or "\\" in path or ":" in path or path.startswith("/"):
            raise ValueError(f"Nonportable local Cargo dependency in {manifest}")
        parts = list(PurePosixPath(manifest).parent.parts)
        for part in PurePosixPath(path).parts:
            if part == "..":
                if not parts:
                    raise ValueError(f"Local Cargo dependency escapes Connect: {manifest}")
                parts.pop()
            elif part != ".":
                parts.append(part)
        target = PurePosixPath(*parts, "Cargo.toml").as_posix()
        if target not in manifests:
            raise ValueError(f"Local Cargo dependency is absent from Connect: {manifest}: {path}")

    for manifest, value in manifests.items():
        scopes = [value, value.get("workspace", {}), *value.get("target", {}).values()]
        tables = [scope.get(kind, {}) for scope in scopes
                  for kind in ("dependencies", "dev-dependencies", "build-dependencies")]
        tables += list(value.get("patch", {}).values())
        tables.append(value.get("replace", {}))
        for table in tables:
            for dependency in table.values():
                if isinstance(dependency, dict):
                    check(manifest, dependency)

# Match families of internal URLs and paths without embedding real examples.
PRIVATE_MARKERS = re.compile(
    rb"\b(?:partner[.][a-z0-9-]+[.]com/|staging[-.][a-z0-9.-]+[.][a-z]{2,}\b)"
    rb"|\bautoyou-(?:dev\b|core/|server-iroh\b)|\bmac-mini-\w+"
    rb"|autoyou-server[/](?:shared|routers|server[.]py)|clients[/](?:desktop_runtime|android|ios|chrome)/"
    rb"|autoyou-website[/]files|[.]llm/components/|tests/clients/test[_]connect_|app-store-metadata[.]md"
    rb"|maintainers[/]connect/|github[.]com[/:]autoyou-ai/autoyou(?:[.]git|/|\b(?!-))"
    rb"|/(?:users|volumes)/[a-z0-9_.-]+/",
    re.IGNORECASE,
)

EXCLUDED_NAMES = {
    ".git", ".gitmodules", ".ds_store", ".codex", ".claude", ".agents", ".llm", ".env",
    "target", "dist", "private", "support_training", "private-fixture.json", "source.json",
    "config.keystore.enc", "config.encrypted", "identity.json", "client.json", "host.json",
    "hosts.json", "peers.json", "settings.json", "ui.json", "agent_install_registry.json",
    "agent_frontends_registry.json",
}
EXCLUDED_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db", ".log")


def check_public_path(path: PurePosixPath) -> None:
    for part in path.parts:
        name = part.casefold()
        if name in EXCLUDED_NAMES or name.startswith(".env.") or name.endswith(EXCLUDED_SUFFIXES):
            raise ValueError(f"Source archive contains a forbidden distribution input: {path}")


def check_public_content(name: str, content: bytes) -> None:
    normalized = (name.encode() + b"\n" + content).replace(b"\\", b"/")
    if PRIVATE_MARKERS.search(normalized):
        raise ValueError(f"Private maintainer detail in {name}")


def export_source(root: Path, destination: Path, revision: str = "HEAD") -> dict:
    root = root.resolve()
    destination = destination.resolve()
    if destination.exists():
        raise ValueError("Destination must not exist; existing files are never replaced")
    top = Path(subprocess.check_output(["git", "-C", str(root), "rev-parse", "--show-toplevel"], text=True).strip()).resolve()
    prefix = root.relative_to(top).as_posix()
    # Archive a tree object even in a standalone checkout. Commit archives
    # include a commit ID in the tar header and can expand export-subst fields.
    spec = revision + ("^{tree}" if prefix == "." else "^{commit}:" + prefix)
    tree = subprocess.check_output(["git", "-C", str(top), "rev-parse", "--verify", "--end-of-options", spec], text=True).strip()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "-C", str(top), "archive", "--format=tar", tree], stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            members = source.getmembers()
            for member in members:
                path = PurePosixPath(member.name)
                if path.is_absolute() or ".." in path.parts or "\\" in member.name or any(":" in part for part in path.parts) or not (member.isfile() or member.isdir()):
                    raise ValueError("Source archive contains an unsafe path or non-regular file")
                check_public_path(path)
                if member.isfile():
                    with source.extractfile(member) as data:
                        check_public_content(member.name, data.read())
            manifests = {}
            for member in members:
                if member.isfile() and PurePosixPath(member.name).name == "Cargo.toml":
                    with source.extractfile(member) as stream:
                        manifests[member.name] = tomllib.loads(stream.read().decode("utf-8"))
            check_cargo_dependencies(manifests)
            destination.mkdir(parents=True)
            source.extractall(destination, members=members, filter="data")
    version = tomllib.loads((destination / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    return {"product": "AutoYou Connect", "version": version, "tree": tree,
            "files": sum(member.isfile() for member in members)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    print(json.dumps(export_source(Path(__file__).resolve().parents[1], args.output, args.revision), indent=2))


if __name__ == "__main__":
    main()
