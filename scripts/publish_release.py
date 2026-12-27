#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Publish one fully qualified native artifact set through the GitHub CLI."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

import release


def api(path: str, *args, missing_ok=False):
    response = subprocess.run(["gh", "api", path, *args], check=False, capture_output=True, text=True)
    if response.returncode:
        if missing_ok and "HTTP 404" in response.stderr:
            return None
        raise RuntimeError("GitHub API request failed: " + response.stderr.strip())
    return json.loads(response.stdout) if response.stdout.strip() else None


def check_remote_assets(document: dict, files: dict[str, Path]) -> set[str]:
    found = set()
    for asset in document.get("assets", []):
        name = asset["name"]
        if name not in files or name in found:
            raise ValueError("The release contains an unexpected or duplicate asset")
        path = files[name]
        if asset.get("size") != path.stat().st_size or asset.get("digest") != "sha256:" + release.sha256(path):
            raise ValueError("Remote release asset does not match the qualified bytes")
        found.add(name)
    return found


def publish(directory: Path, revision: str, repository: str):
    if repository != "autoyou-ai/AutoYou-Connect":
        raise ValueError("This publisher is scoped to the AutoYou-Connect repository")
    source_version = release.version()
    qualification = release.verify_set(directory, revision, set(release.TARGETS), source_version)
    for receipt in sorted(directory.glob("*.receipt.json")):
        # The attested receipt identifies every packaged byte, both tested
        # executables and their source revision. Verify its CI origin as well
        # as the local content hashes before creating a tag or release.
        subprocess.run(["gh", "attestation", "verify", str(receipt), "--repo", repository,
                        "--signer-workflow", repository + "/.github/workflows/release.yml",
                        "--source-digest", revision, "--deny-self-hosted-runners"], check=True)
    tag = "v" + source_version
    ref = api(f"repos/{repository}/git/ref/tags/{tag}", missing_ok=True)
    if ref is not None:
        obj = ref["object"]
        while obj["type"] == "tag":
            obj = api(f"repos/{repository}/git/tags/{obj['sha']}")["object"]
        if obj["type"] != "commit" or obj["sha"] != revision:
            raise ValueError("The release tag points to a different source revision")
    current = api(f"repos/{repository}/releases/tags/{tag}", missing_ok=True)
    if current is not None and not current.get("draft"):
        raise ValueError("This release is already published; existing releases are not replaced")
    with tempfile.TemporaryDirectory(prefix="ayc-publish-") as temporary:
        temporary = Path(temporary)
        inventory = temporary / "QUALIFICATION.json"
        inventory.write_text(json.dumps(qualification, indent=2) + "\n", encoding="utf-8")
        files = {path.name: path for path in directory.iterdir()}
        files[inventory.name] = inventory
        sums = temporary / "SHA256SUMS"
        sums.write_text("".join(release.sha256(path) + "  " + name + "\n" for name, path in sorted(files.items())), encoding="utf-8")
        files[sums.name] = sums
        notes = temporary / "notes.md"
        notes.write_text(
            "Native Windows, macOS and Ubuntu builds for x64 and ARM64.\n\n"
            "Each native job passed workspace tests, strict Clippy, the CLI protocol smoke and bundled desktop UI startup. "
            "The receipts identify the source commit, CPU architecture and exact tested binary hashes.\n\n"
            "Windows files marked UNOFFICIAL-UNSIGNED have no Authenticode signature. "
            "macOS files marked UNOFFICIAL-ADHOC are ad-hoc signed and are not notarized. "
            "Linux runtime dependencies accompany the portable archives and are declared by the DEB packages. "
            "These signature labels are retained on the downloadable files.\n\n"
            "Verify SHA256SUMS and the GitHub build provenance before installation. "
            "See the support matrix for OS permissions and hardware/service acceptance limits.\n",
            encoding="utf-8")
        if current is not None:
            present = check_remote_assets(current, files)
        else:
            present = set()
        if ref is None:
            api(f"repos/{repository}/git/refs", "-X", "POST", "-f", "ref=refs/tags/" + tag, "-f", "sha=" + revision)
        if current is None:
            subprocess.run(["gh", "release", "create", tag, "--repo", repository, "--verify-tag", "--draft",
                            "--title", "AutoYou Connect " + source_version, "--notes-file", str(notes)], check=True)
        missing = [str(path) for name, path in sorted(files.items()) if name not in present]
        if missing:
            subprocess.run(["gh", "release", "upload", tag, "--repo", repository, *missing], check=True)
        staged = api(f"repos/{repository}/releases/tags/{tag}")
        if check_remote_assets(staged, files) != set(files):
            raise ValueError("Not every qualified asset reached the draft release")
        subprocess.run(["gh", "release", "edit", tag, "--repo", repository, "--draft=false", "--latest"], check=True)
        published = api(f"repos/{repository}/releases/tags/{tag}")
        if published.get("draft") or not published.get("published_at") or check_remote_assets(published, files) != set(files):
            raise ValueError("GitHub did not confirm the complete published release")
        return published["html_url"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--repository", required=True)
    args = parser.parse_args()
    print(publish(args.directory.resolve(strict=True), args.revision, args.repository))


if __name__ == "__main__":
    main()
