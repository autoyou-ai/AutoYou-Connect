# SPDX-License-Identifier: Apache-2.0
"""Build the public download list from verified native receipts."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from urllib.parse import quote
import zipfile

import release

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
            if (system == "windows" and "UNOFFICIAL-UNSIGNED" not in name
                    or system == "macos" and index < 2 and "UNOFFICIAL-ADHOC" not in name):
                raise ValueError("Review download signing labels before publication")
            result.append(Package(name, os, chip, kind, index == 0))
            assets.remove(name)
        if assets:
            raise ValueError("Unlisted native download")
    return result


def labels(directory: Path) -> dict[str, str]:
    return {**{item.name: item.label for item in packages(directory)},
            RECORDS: "Build records and dependency lists (ZIP)",
            CHECKSUMS: "SHA-256 checksums"}


def public_files(directory: Path, inventory: Path, output: Path) -> dict[str, Path]:
    # Keep the exact original bytes. Stored entries with fixed metadata allow
    # a draft to resume on a host with a different zlib version or locale.
    packages_by_name = {}
    records = {inventory.name: inventory}
    for path in directory.iterdir():
        if path.name.endswith(RECORD_TYPES):
            records[path.name] = path
        elif path.name.endswith((".zip", ".exe", ".dmg", ".tar.gz", ".deb")):
            packages_by_name[path.name] = path
        else:
            raise ValueError("Unexpected public download type")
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
            raise ValueError("Public verification archive differs from native records")
    packages_by_name[RECORDS] = bundle
    sums = output / CHECKSUMS
    sums.write_text("".join(f"{release.sha256(path)}  {name}\n" for name, path in sorted(packages_by_name.items())),
                    encoding="utf-8", newline="\n")
    packages_by_name[CHECKSUMS] = sums
    return packages_by_name


def release_notes(directory: Path, repository: str, tag: str) -> str:
    rows, alternatives = [], []
    base = f"https://github.com/{repository}/releases/download/{tag}/"
    for item in packages(directory):
        if item.primary:
            label = item.kind.split(" (")[0]
            size = (directory / item.name).stat().st_size / 1_000_000
            rows.append(f"| {item.system} | [{item.chip}]({item.url(repository, tag)}) | {label} {size:.0f} MB |")
        else:
            label = item.kind.split(" (")[0]
            alternatives.append(f"- {item.system} ({item.chip}) - [{label}]({item.url(repository, tag)})")
    table = "\n".join(rows)
    extras = "\n".join(alternatives)
    return f"""Share a local web app or invite a friend to see one display. Install Connect on both computers. No AutoYou account is required.

## Download one installer

| Computer | Choose your chip | File |
| --- | --- | --- |
{table}

**Windows** - Check System > About in Settings. Choose Intel or AMD for x64. Setup is unsigned and uses WebView2.

**Mac** - Check About This Mac. M-series chips use Apple silicon. Open the disk image and drag Connect into Applications. The app is ad-hoc signed and has no Apple notarization.

**Ubuntu** - Run `dpkg --print-architecture`. Choose Intel or AMD for `amd64` or Arm64 for `arm64`. Install with `sudo apt install ./filename.deb` using the downloaded filename. These builds target Ubuntu 24.04. The Linux desktop in WSL2 needs WSLg.

Windows and macOS may warn you or block installation. Keep your system protections enabled.

## What changed

The window now adapts to the space you give it. **Settings > Appearance** follows your computer or lets you pick one of six themes. Try the [interactive preview](https://autoyou-ai.github.io/AutoYou-Connect/#appearance).

**Personal Agents** starts empty. Connect to a server that offers agents or choose **Set up Local AI** to use a local chat model in Ollama. Test it privately before sharing. You decide which devices can ask questions and approve each local AI request.

## Share a desktop

Pair the computers first. Open the other device and choose **Share desktop**. Pick one display and choose **Invite to view**. Your guest selects **View desktop**. Sharing starts windowed. **Full screen** or **F11** hides the viewer controls. **Esc** brings them back and releases input. **Stop sharing** on the host ends the session.

The host decides whether to offer computer sound or control. Control also requires **Devices > Permissions > Remote control**. Only grant it to someone you trust. They can use the keyboard across your computer. Hosting on Linux requires X11. WSLg and Wayland can view. [Permissions and platform limits](https://github.com/{repository}/blob/{tag}/docs/NATIVE_DESKTOP.md)

## Share a web app

1. On the host, open **Share an app**, enter a name and the local address of a running web app, then click **Share**.
2. Select **Invite someone** and send the link privately. The default invite works once within ten minutes.
3. On the other computer, choose **Join**, paste the link and select **Connect**. Open the host's **Apps** tab and click **Open**.

Keep the app and both copies of Connect running. Choose **Stop sharing** to take the app offline for your guest. To end their pairing, use **Devices > Permissions > Remove device**. Reset any reusable link they know too. Sharing a web app does not grant desktop control.

<details>
<summary>Portable versions and command-line tools</summary>

{extras}

The two source archives GitHub adds are for building the project yourself.

</details>

<details>
<summary>Check a download</summary>

Compare the SHA-256 of your file with [SHA256SUMS]({base}{CHECKSUMS}). On Windows use `Get-FileHash .\\filename.exe`, on macOS use `shasum -a 256 filename.dmg`, and on Ubuntu use `sha256sum filename.deb`. Substitute the actual filename. Stop if the hashes differ.

The [build records]({base}{RECORDS}) contain all six native receipts, dependency inventories, individual checksums and the qualification report. Each target passed CLI protocol checks and desktop startup. These checks do not cover every microphone, camera or network.

</details>
"""
