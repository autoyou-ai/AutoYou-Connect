#!/usr/bin/env python3
"""Export Cargo's resolved third-party declarations, without local machine paths.

This is an inventory for license review, not a license-compatibility opinion.
Requires Cargo and the locked workspace dependency graph.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--manifest-path", str(root / "Cargo.toml")],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    graph = json.loads(result.stdout)
    first_party = set(graph["workspace_members"])
    packages = []
    for package in graph["packages"]:
        if package["id"] in first_party:
            continue
        packages.append({
            "name": package["name"], "version": package["version"],
            "declared_license": package.get("license"),
            "has_license_file": bool(package.get("license_file")),
            "source": package.get("source") or "vendored-path-dependency",
        })
    packages.sort(key=lambda package: (package["name"], package["version"]))
    document = {
        "purpose": "Resolved workspace dependency declarations for review. Not a legal clearance or a binary-specific SBOM.",
        "scope": "Cargo.lock graph across all workspace targets; platform-specific dependencies may be included.",
        "package_count": len(packages),
        "packages": packages,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    missing = sum(not package["declared_license"] for package in packages)
    print(f"Dependency inventory: {len(packages)} packages; {missing} missing license expressions. Review original notices before distribution.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
