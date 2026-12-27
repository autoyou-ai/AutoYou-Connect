#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inventory a Connect artifact using only stdlib and the bundled Cargo inventory.

Cargo declarations are a graph-wide superset, not proof each crate is linked.
Archive members are hashed without extraction. This is not a legal clearance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import quote
import uuid
import xml.etree.ElementTree as ET
import zipfile


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(artifact: Path, root: Path) -> dict:
    config = json.loads((root / "apps/autoyou-connect-desktop/tauri.conf.json").read_text(encoding="utf-8"))
    version = config["version"]
    components = []
    if artifact.suffix.lower() in {".msix", ".zip"}:
        with zipfile.ZipFile(artifact) as bundle:
            if artifact.suffix.lower() == ".msix":
                manifest = ET.fromstring(bundle.read("AppxManifest.xml"))
                identity = manifest.find("{*}Identity")
                if identity is None or identity.get("Version") != version + ".0":
                    raise ValueError("MSIX version does not match the Connect source")
                if "autoyou-connect-desktop.exe" not in bundle.namelist():
                    raise ValueError("MSIX does not contain the Connect desktop executable")
            for item in bundle.infolist():
                if item.is_dir():
                    continue
                with bundle.open(item) as stream:
                    sha = hashlib.file_digest(stream, "sha256").hexdigest()
                components.append({"type": "file", "bom-ref": "file:" + item.filename,
                                   "name": item.filename, "hashes": [{"alg": "SHA-256", "content": sha}]})
    declarations = json.loads((root / "docs/launch/dependencies.json").read_text(encoding="utf-8"))
    for package in declarations["packages"]:
        purl = "pkg:cargo/" + quote(package["name"], safe="") + "@" + quote(package["version"], safe="")
        component = {"type": "library", "bom-ref": purl, "purl": purl, "name": package["name"],
                     "version": package["version"], "properties": [{"name": "autoyou:evidence", "value": "Cargo graph declaration; not binary linkage proof"}]}
        if package.get("declared_license"):
            component["licenses"] = [{"expression": package["declared_license"]}]
        components.append(component)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
            "metadata": {"component": {"type": "application", "name": "AutoYou Connect", "version": version,
                          "hashes": [{"alg": "SHA-256", "content": digest(artifact)}]},
                         "properties": [{"name": "autoyou:scope", "value": "Artifact/member hashes plus graph-wide dependency declarations; not a legal clearance or exact linker inventory"}]},
            "components": components}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    document = inventory(args.artifact, Path(__file__).resolve().parents[1])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print("Connect artifact inventory written; archive hashes and Cargo declarations remain separate evidence.")


if __name__ == "__main__":
    main()
