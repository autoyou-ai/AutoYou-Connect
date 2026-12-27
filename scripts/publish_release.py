#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Publish one fully qualified native artifact set through the GitHub CLI."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import quote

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
            raise ValueError("Remote release asset does not match the qualified bytes: " + name)
        found.add(name)
    return found


def release_for_tag(repository: str, tag: str):
    current = api(f"repos/{repository}/releases/tags/{tag}", missing_ok=True)
    if current is not None:
        return current
    # The tag endpoint returns published releases. Authenticated listing also
    # includes drafts, which must be resumed by ID without creating a duplicate.
    matches = []
    for page in range(1, 21):
        documents = api(f"repos/{repository}/releases?per_page=100&page={page}")
        matches.extend(document for document in documents if document.get("tag_name") == tag)
        if len(documents) < 100:
            if len(matches) > 1:
                raise ValueError("Multiple releases use the expected tag")
            return matches[0] if matches else None
    raise ValueError("Release listing exceeds the bounded draft lookup")


def release_notes(directory: Path, repository: str, tag: str) -> str:
    rows = []
    receipts = [json.loads(path.read_text(encoding="utf-8")) for path in directory.glob("*.receipt.json")]
    receipts.sort(key=lambda receipt: list(release.TARGETS).index(receipt["target"]))
    for receipt in receipts:
        system, architecture = release.TARGETS[receipt["target"]]
        assets = [item["name"] for item in receipt["assets"] if not item["name"].endswith((".sha256", ".sbom.json"))]
        def link(suffix, label):
            name = next(name for name in assets if name.endswith(suffix))
            return f"[{label}](https://github.com/{repository}/releases/download/{tag}/{quote(name, safe='')})"
        if system == "windows":
            installer, portable, cli = link(".exe", "Setup EXE"), link(".zip", "Portable ZIP"), "Included in ZIP"
        elif system == "macos":
            installer, portable, cli = link(".dmg", "DMG"), link(".zip", "App ZIP"), link(".tar.gz", "CLI archive")
        else:
            installer, portable, cli = link(".deb", "Ubuntu DEB"), link(".tar.gz", "Portable archive"), "Included in archive"
        label = {"windows": "Windows", "macos": "macOS", "linux": "Ubuntu / WSL"}[system]
        rows.append(f"| {label} | {architecture} | {installer} | {portable} | {cli} |")
    return (
        "Choose the operating system and CPU used by your computer.\n\n"
        "| Platform | CPU | Installer | Portable | CLI |\n"
        "| --- | --- | --- | --- | --- |\n" + "\n".join(rows) + "\n\n"
        "Windows candidates have no Authenticode signature and retain `UNOFFICIAL-UNSIGNED` labels. "
        "macOS application candidates are ad-hoc signed, not notarized, and retain `UNOFFICIAL-ADHOC` labels. "
        "Store distribution and production signing are separate.\n\n"
        "All six native targets passed workspace tests, strict Clippy, the CLI protocol smoke and bundled desktop UI startup. "
        "Receipts identify one source commit and the exact tested executable hashes. Portable payloads include the tested "
        "binaries and license notices. Ubuntu DEB files declare the required runtime libraries; portable archives list them.\n\n"
        "Verify `SHA256SUMS` and the GitHub build attestations before installation. Dependency inventories, native receipts "
        "and `QUALIFICATION.json` accompany the downloads.\n\n"
        f"See the [support matrix](https://github.com/{repository}/blob/{tag}/docs/SUPPORT.md) and "
        f"[native desktop implementation status](https://github.com/{repository}/blob/{tag}/docs/NATIVE_DESKTOP.md). "
        "Native startup and encoded media/control tests do not qualify unfinished physical capture, system audio or native "
        "input/viewer integration. No store release is announced here.\n"
    )


def publish(directory: Path, revision: str, repository: str):
    if repository != "autoyou-ai/AutoYou-Connect":
        raise ValueError("This publisher is scoped to the AutoYou-Connect repository")
    source_version = release.version()
    qualification = release.verify_set(directory, revision, set(release.TARGETS), source_version)
    provenance = []
    for receipt in sorted(directory.glob("*.receipt.json")):
        # The attested receipt identifies every packaged byte, both tested
        # executables and their source revision. Verify its CI origin as well
        # as the local content hashes before creating a tag or release.
        verified = json.loads(subprocess.check_output([
            "gh", "attestation", "verify", str(receipt), "--repo", repository,
            "--signer-workflow", repository + "/.github/workflows/release.yml",
            "--source-digest", revision, "--deny-self-hosted-runners", "--format", "json"], text=True, encoding="utf-8"))
        if not isinstance(verified, list) or not verified:
            raise ValueError("GitHub did not return a verified native build attestation")
        provenance.append({"receipt": receipt.name, "sha256": release.sha256(receipt), "verified_attestations": len(verified)})
    qualification["provenance"] = provenance
    tag = "v" + source_version
    ref = api(f"repos/{repository}/git/ref/tags/{tag}", missing_ok=True)
    if ref is not None:
        obj = ref["object"]
        while obj["type"] == "tag":
            obj = api(f"repos/{repository}/git/tags/{obj['sha']}")["object"]
        if obj["type"] != "commit" or obj["sha"] != revision:
            raise ValueError("The release tag points to a different source revision")
    current = release_for_tag(repository, tag)
    if current is not None and not current.get("draft"):
        raise ValueError("This release is already published; existing releases are not replaced")
    with tempfile.TemporaryDirectory(prefix="ayc-publish-") as temporary:
        temporary = Path(temporary)
        inventory = temporary / "QUALIFICATION.json"
        inventory.write_text(json.dumps(qualification, indent=2) + "\n", encoding="utf-8", newline="\n")
        files = {path.name: path for path in directory.iterdir()}
        files[inventory.name] = inventory
        sums = temporary / "SHA256SUMS"
        sums.write_text("".join(release.sha256(path) + "  " + name + "\n" for name, path in sorted(files.items())), encoding="utf-8", newline="\n")
        files[sums.name] = sums
        notes = temporary / "notes.md"
        notes.write_text(release_notes(directory, repository, tag), encoding="utf-8", newline="\n")
        if current is not None:
            present = check_remote_assets(current, files)
        else:
            present = set()
        if ref is None:
            api(f"repos/{repository}/git/refs", "-X", "POST", "-f", "ref=refs/tags/" + tag, "-f", "sha=" + revision)
        if current is None:
            subprocess.run(["gh", "release", "create", tag, "--repo", repository, "--verify-tag", "--draft",
                            "--title", "AutoYou Connect " + source_version, "--notes-file", str(notes)], check=True)
            current = release_for_tag(repository, tag)
        if current is None or current.get("tag_name") != tag or not current.get("draft"):
            raise ValueError("GitHub did not return the expected draft release")
        release_id = current["id"]
        missing = [str(path) for name, path in sorted(files.items()) if name not in present]
        if missing:
            subprocess.run(["gh", "release", "upload", tag, "--repo", repository, *missing], check=True)
        staged = api(f"repos/{repository}/releases/{release_id}")
        if check_remote_assets(staged, files) != set(files):
            raise ValueError("Not every qualified asset reached the draft release")
        api(f"repos/{repository}/releases/{release_id}", "-X", "PATCH", "-F", "draft=false", "-f", "make_latest=true")
        published = api(f"repos/{repository}/releases/{release_id}")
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
