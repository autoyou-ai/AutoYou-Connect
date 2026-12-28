# SPDX-License-Identifier: Apache-2.0
"""Build the public download list from verified native receipts."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from urllib.parse import quote
import zipfile

import release

NOTES = Path(__file__).resolve().parents[1] / "docs/releases"
RECORDS = "Build-verification.zip"
CHECKSUMS = "SHA256SUMS"
RECORD_TYPES = (".receipt.json", ".sha256", ".sbom.json")


@dataclass(frozen=True)
class Package:
    name: str
    system: str
    chip: str
    kind: str
    primary: bool

    @property
    def label(self):
        return f"{self.system} - {self.chip} - {self.kind}"

    def url(self, repository, tag):
        return f"https://github.com/{repository}/releases/download/{tag}/{quote(self.name, safe='')}"


def packages(directory: Path) -> list[Package]:
    """Reject unexpected package layouts instead of silently omitting a download."""
    receipts = {}
    for path in directory.glob("*.receipt.json"):
        record = json.loads(path.read_text(encoding="utf-8"))
        if record["target"] in receipts:
            raise ValueError("Duplicate download target")
        receipts[record["target"]] = record
    if receipts.keys() != release.TARGETS.keys():
        raise ValueError("Missing or unexpected download target")
    result = []
    for target, (system, arch) in release.TARGETS.items():
        assets = {a["name"] for a in receipts[target]["assets"] if not a["name"].endswith(RECORD_TYPES)}
        chip = "Intel or AMD" if arch == "x64" else "Arm64"
        signed = receipts[target].get("qualification", {}).get("signed") is True
        if system == "windows":
            os = "Windows"
            kinds = [(".exe", "Setup EXE (unsigned)"), (".zip", "Portable ZIP with CLI (unsigned)")]
        elif system == "macos":
            os = "Mac"
            chip = "Apple silicon" if arch == "arm64" else "Intel"
            kinds = [(".dmg", "DMG (ad-hoc)"), (".zip", "App ZIP (ad-hoc)"), (".tar.gz", "CLI")]
        else:
            os = "Ubuntu or WSL2"
            kinds = [(".deb", "DEB"), (".tar.gz", "Portable archive with CLI")]
        for index, (suffix, kind) in enumerate(kinds):
            matches = [name for name in assets if name.endswith(suffix)]
            if len(matches) != 1:
                raise ValueError(f"Expected one {suffix} for {target}")
            name = matches[0]
            if system == "windows" or system == "macos" and index < 2:
                marker = "UNOFFICIAL-UNSIGNED" if system == "windows" else "UNOFFICIAL-ADHOC"
                if signed == (marker in name):
                    raise ValueError("Review download signing labels before publication")
                if signed:
                    kind = kind.split(" (")[0] + (" (signed)" if system == "windows" else " (notarized)")
            result.append(Package(name, os, chip, kind, index == 0))
            assets.remove(name)
        if assets:
            raise ValueError("Unlisted native download")
    return result


def labels(directory: Path) -> dict[str, str]:
    return {**{item.name: item.label for item in packages(directory) if item.primary},
            CHECKSUMS: "SHA-256 checksums"}


def public_files(directory: Path, output: Path) -> dict[str, Path]:
    """Publish just one installer per OS and CPU, plus one checksum list."""
    expected = packages(directory)
    names = {item.name for item in expected}
    for path in directory.iterdir():
        if not path.is_file() or (path.name not in names and not path.name.endswith(RECORD_TYPES)):
            raise ValueError("Unexpected public download type")
    files = {item.name: directory / item.name for item in expected if item.primary}
    if len(files) != len(release.TARGETS):
        raise ValueError("Expected a distinct installer for each target")
    sums = output / CHECKSUMS
    sums.write_text("".join(f"{release.sha256(path)}  {name}\n" for name, path in sorted(files.items())),
                    encoding="utf-8", newline="\n")
    files[CHECKSUMS] = sums
    return files


def verification_archive(directory: Path, inventory: Path, output: Path) -> Path:
    """Save records for maintainers separately from the public install list."""
    # Keep the exact original bytes. Stored entries with fixed metadata allow
    # a draft to resume on a host with a different zlib version or locale.
    records = {inventory.name: inventory}
    for path in directory.iterdir():
        if path.name.endswith(RECORD_TYPES):
            records[path.name] = path
    bundle = output / RECORDS
    with zipfile.ZipFile(bundle, "x") as archive:
        for name, path in sorted(records.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, path.read_bytes())
    with zipfile.ZipFile(bundle) as archive:
        if archive.namelist() != sorted(records) or any(archive.read(name) != path.read_bytes()
                                                       for name, path in records.items()):
            raise ValueError("Verification archive differs from native records")
    return bundle


def whats_new(tag: str) -> str:
    """Each version brings its own news, so an old list can't ship again."""
    path = NOTES / f"{tag.removeprefix('v')}.md"
    if not path.is_file():
        raise ValueError(f"Write what changed in docs/releases/{path.name} before publishing {tag}")
    news = path.read_text(encoding="utf-8").partition("## What's new\n")[2].partition("\n## ")[0].strip()
    if not news:
        raise ValueError(f"docs/releases/{path.name} needs a What's new section")
    return news


def release_notes(directory: Path, repository: str, tag: str) -> str:
    rows = []
    base = f"https://github.com/{repository}/releases/download/{tag}/"
    items = packages(directory)
    windows = "Check the publisher before installing." if all("unsigned" not in item.kind for item in items if item.system == "Windows") else "The installer is unsigned."
    mac = "The app is notarized." if all("ad-hoc" not in item.kind for item in items if item.system == "Mac") else "The app is ad-hoc signed without Apple notarization."
    for item in items:
        if item.primary:
            label = item.kind.split(" (")[0]
            size = (directory / item.name).stat().st_size / 1_000_000
            rows.append(f"| {item.system} | [{item.chip}]({item.url(repository, tag)}) | {label} {size:.0f} MB |")
    table = "\n".join(rows)
    return f"""Install Connect on both computers. Choose the row that matches your computer. No AutoYou account is required for a private invite.

| Computer | Download | File |
| --- | --- | --- |
{table}

**Windows** - Check System > About. Most PCs use Intel or AMD. The app uses WebView2. {windows}

**Mac** - Check About This Mac. M-series chips use Apple silicon. Drag Connect into Applications. {mac}

**Ubuntu and WSL2** - Run `dpkg --print-architecture`. Choose Intel or AMD for `amd64` and Arm64 for `arm64`. Install with `sudo apt install ./filename.deb` using the downloaded filename. Built on Ubuntu 24.04. WSL2 needs WSLg to show the window.

Windows and macOS may warn you or block installation. Keep system protections enabled.

## What's new

{whats_new(tag)}

[Walk through your first connection](https://autoyou-ai.github.io/AutoYou-Connect/#how) or [try the desktop preview](https://autoyou-ai.github.io/AutoYou-Connect/#desktop).

<details>
<summary>Check a download</summary>

Compare the SHA-256 of your file with [SHA256SUMS]({base}{CHECKSUMS}). On Windows use `Get-FileHash .\\filename.exe`, on macOS use `shasum -a 256 filename.dmg`, and on Ubuntu use `sha256sum filename.deb`. Substitute the actual filename. Stop if the hashes differ.

GitHub adds two source archives for developers. You only need the installer for your computer.

</details>
"""
