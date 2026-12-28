#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect locked Cargo notices and exact upstream license texts for redistribution.

This retains a graph-wide superset, including build and platform dependencies.
Missing crate notice files are resolved at the crate's recorded upstream commit.
No credentials, local source paths, or unrelated parent repository data are exported.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
from urllib.parse import urlsplit
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "AUTHORS", "COPYRIGHT")
SPDX_REVISION = "8ef412df51e71cd92dafdf837676973375627222"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def lock_digest(root):
    # Git's Windows checkout conversion changes CRLF without changing Cargo's
    # locked dependency graph. Bind notices to the canonical LF source bytes.
    return digest((root / "Cargo.lock").read_text(encoding="utf-8").encode("utf-8"))


def notice_source(package):
    source = package.get("source")
    if not source:
        relative = Path(package["manifest_path"]).resolve().parent.relative_to(ROOT / "vendor")
        return f"vendor/{relative.as_posix()}"
    if source == "registry+https://github.com/rust-lang/crates.io-index":
        return f"https://crates.io/api/v1/crates/{package['name']}/{package['version']}/download"
    git = re.fullmatch(r"git\+(https://github\.com/[\w.-]+/[\w.-]+)\?rev=([a-f0-9]{40})#\2", source)
    if git:
        return f"{git[1].removesuffix('.git')}/archive/{git[2]}.tar.gz"
    raise ValueError(f"Unknown or unpinned dependency source for {package['name']}")


def get(url):
    with urlopen(url, timeout=30) as response:
        data = response.read(2 * 1024 * 1024 + 1)
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("License text exceeds the collection bound")
    return data


def github_tree(repository, revision):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Invalid upstream repository or revision")
    path = f"repos/{repository}/git/trees/{revision}"
    if shutil.which("gh"):
        result = subprocess.run(["gh", "api", path], capture_output=True)
        if result.returncode == 0:
            return json.loads(result.stdout)
    return json.loads(get(f"https://api.github.com/{path}"))


def upstream(package):
    root = Path(package["manifest_path"]).parent
    vcs = root / ".cargo_vcs_info.json"
    parsed = urlsplit(package.get("repository") or "")
    if parsed.hostname != "github.com" or not vcs.is_file():
        return {}
    revision = json.loads(vcs.read_text(encoding="utf-8")).get("git", {}).get("sha1", "")
    parts = parsed.path.strip("/").removesuffix(".git").split("/")
    if len(parts) < 2 or not re.fullmatch(r"[0-9a-f]{40}", revision):
        return {}
    repository = "/".join(parts[:2])
    tree = github_tree(repository, revision)
    output = {}
    for entry in tree["tree"]:
        name = entry["path"]
        if entry["type"] == "tree" and name.upper() in {"LICENSES", "LICENCES"}:
            nested = github_tree(repository, entry["sha"])
            for child in nested["tree"]:
                if child["type"] == "blob" and re.fullmatch(r"[A-Za-z0-9._-]+\.txt", child["path"]):
                    path = name + "/" + child["path"]
                    url = f"https://raw.githubusercontent.com/{repository}/{revision}/{path}"
                    output[path] = (get(url), url)
        if entry["type"] == "blob" and name.upper().startswith(NAMES):
            url = f"https://raw.githubusercontent.com/{repository}/{revision}/{name}"
            output[name] = (get(url), url)
    return output


def collect():
    graph = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT, text=True, encoding="utf-8"))
    first_party = set(graph["workspace_members"])
    packages = sorted((p for p in graph["packages"] if p["id"] not in first_party), key=lambda p: (p["name"], p["version"]))
    entries, records, pending = {}, [], []
    for package in packages:
        root = Path(package["manifest_path"]).parent
        key = package["name"] + "-" + package["version"]
        files = {}
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink() and path.name.upper().startswith(NAMES):
                if path.stat().st_size > 2 * 1024 * 1024:
                    raise ValueError("Oversized crate notice: " + key)
                relative = path.relative_to(root).as_posix()
                files[relative] = (path.read_bytes(), "Cargo crate notice")
        if package.get("license_file"):
            license_path = (root / package["license_file"]).resolve()
            if license_path.is_relative_to(root.resolve()) and license_path.is_file():
                files[license_path.relative_to(root).as_posix()] = (license_path.read_bytes(), "Cargo license-file")
        pending.append((package, key, files))
    # Reuse vetted, version-specific notices for crates that ship no text.
    previous = ROOT / "licenses/cargo-notices.zip"
    if previous.is_file():
        with zipfile.ZipFile(previous) as archive:
            index = {(p["name"], p["version"], p["license"], p["source"]): p
                     for p in json.loads(archive.read("CARGO-LICENSES.json"))["packages"]}
            for package, key, files in pending:
                if files or not package.get("source"):
                    continue
                name, version = package["name"], package["version"]
                source = notice_source(package)
                saved = index.get((name, version, package.get("license"), source), {})
                for notice in saved.get("notices", []):
                    path = notice["path"]
                    if not path.startswith(key + "/") or ".." in path.split("/"):
                        raise ValueError("Invalid cached notice path")
                    data = archive.read(path)
                    if digest(data) != notice["sha256"]:
                        raise ValueError("Invalid cached notice for " + key)
                    relative = path[len(key) + 1:]
                    if relative != "CARGO-DECLARED-AUTHORS.txt":
                        files[relative] = (data, notice["origin"])
    # One lookup per upstream commit; multiple subcrates often share its license.
    groups = {}
    for package, key, files in pending:
        if not files:
            vcs = Path(package["manifest_path"]).parent / ".cargo_vcs_info.json"
            info = json.loads(vcs.read_text(encoding="utf-8")) if vcs.is_file() else {}
            group = (package.get("repository"), info.get("git", {}).get("sha1"))
            groups.setdefault(group, package)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {group: pool.submit(upstream, package) for group, package in groups.items()}
        upstream_files = {group: future.result() for group, future in futures.items()}
    missing = []
    for package, key, files in pending:
        root = Path(package["manifest_path"]).parent
        if not files:
            vcs = root / ".cargo_vcs_info.json"
            info = json.loads(vcs.read_text(encoding="utf-8")) if vcs.is_file() else {}
            files = dict(upstream_files[(package.get("repository"), info.get("git", {}).get("sha1"))])
        if not files:
            # Some small crates carry the complete grant as a leading source comment.
            for path in root.rglob("*.rs"):
                data = path.read_bytes()
                block = re.match(rb"\s*(/\*.*?\*/)", data, re.DOTALL)
                if block and b"Permission is hereby granted" in block[1] and b"Copyright" in block[1]:
                    files[path.relative_to(root).as_posix() + ".notice"] = (block[1], "Leading crate source license comment")
        if not files:
            # Some published crates omit separate texts but explicitly offer
            # Apache-2.0. Select that declared alternative, preserving authors
            # and source access rather than inventing a copyright statement.
            expression = package.get("license", "")
            selected = {"MIT OR Apache-2.0": "Apache-2.0", "Apache-2.0 OR MIT": "Apache-2.0",
                        "MIT/Apache-2.0": "Apache-2.0", "MPL-2.0": "MPL-2.0", "Unlicense": "Unlicense"}.get(expression)
            if selected:
                url = f"https://raw.githubusercontent.com/spdx/license-list-data/{SPDX_REVISION}/text/{selected}.txt"
                files["LICENSE-" + selected + ".txt"] = (get(url), url)
            else:
                missing.append(key)
                continue
        authors = package.get("authors", [])
        if authors:
            files["CARGO-DECLARED-AUTHORS.txt"] = (("\n".join(authors) + "\n").encode("utf-8"), "Cargo package author metadata; not a substituted copyright notice")
        notices = []
        for name, (data, origin) in sorted(files.items()):
            entry = key + "/" + name
            entries[entry] = data
            notices.append({"path": entry, "sha256": digest(data), "origin": origin})
        records.append({"name": package["name"], "version": package["version"], "license": package.get("license"),
                        "source": notice_source(package),
                        "notices": notices})
    if missing:
        raise ValueError("Missing redistribution notices: " + ", ".join(missing))
    document = {"schema_version": 1, "cargo_lock_sha256": lock_digest(ROOT),
                "scope": "Resolved Cargo workspace superset; not proof of binary linkage or a legal opinion",
                "source_notice": "Unmodified registry source, including MPL-2.0 source, is available at each package's versioned download URL. Vendored changes and their grants are in the listed vendor directories.",
                "packages": records}
    entries["CARGO-LICENSES.json"] = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    entries["SOURCE-ACCESS.txt"] = (
        "Third-party source and notices\n\n"
        "CARGO-LICENSES.json identifies each unchanged registry source archive by version.\n"
        "The listed download URLs provide its source, including MPL-2.0 covered source.\n"
        "MPL-2.0 source remains available under the Mozilla Public License 2.0;\n"
        "your rights to that source are not restricted by the application's license.\n"
        "Vendored modifications and their licenses are included in the public\n"
        "application source under the paths listed in CARGO-LICENSES.json.\n"
    ).encode("ascii")
    output = ROOT / "licenses/cargo-notices.zip"
    output.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    print(f"Collected redistribution texts for {len(records)} Cargo packages ({output.stat().st_size} bytes)")


def verify(root=ROOT):
    with zipfile.ZipFile(root / "licenses/cargo-notices.zip") as archive:
        document = json.loads(archive.read("CARGO-LICENSES.json"))
        if document["cargo_lock_sha256"] != lock_digest(root):
            raise ValueError("Cargo.lock changed; regenerate the third-party notices")
        declarations = json.loads((root / "docs/launch/dependencies.json").read_text(encoding="utf-8"))
        expected = {(item["name"], item["version"], item["declared_license"]) for item in declarations["packages"]}
        actual = {(item["name"], item["version"], item["license"]) for item in document["packages"]}
        if expected != actual:
            raise ValueError("The notice bundle and Cargo dependency inventory differ")
        for package in document["packages"]:
            if not package.get("notices"):
                raise ValueError("A Cargo package has no redistribution text")
            for notice in package["notices"]:
                if digest(archive.read(notice["path"])) != notice["sha256"]:
                    raise ValueError("A bundled redistribution text was altered")
    return len(document["packages"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        print("Verified notice hashes for", verify(), "Cargo packages")
    else:
        collect()
