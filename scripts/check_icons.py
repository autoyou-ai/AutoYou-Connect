# SPDX-License-Identifier: Apache-2.0
"""Check the shipped launcher artwork against the source files before publishing."""
import configparser
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
import zipfile


ICONS = Path(__file__).resolve().parents[1] / "apps/autoyou-connect-desktop/icons"


def verify(system: str, desktop: Path, output: Path) -> list[str]:
    if system == "windows":
        # Windows embeds individual ICO frames in both PE resource sections.
        icon = (ICONS / "icon.ico").read_bytes()
        frames = {}
        for i in range(struct.unpack_from("<H", icon, 4)[0]):
            size, offset = struct.unpack_from("<II", icon, 14 + 16 * i)
            frames[icon[6 + 16 * i] or 256] = icon[offset:offset + size]
        installer, = output.glob("*.exe")
        for file in (desktop, installer):
            data = file.read_bytes()
            for size in (16, 32, 48, 64, 128, 256):
                if not frames.get(size) or frames[size] not in data:
                    raise ValueError(f"Missing {size}px icon in {file.name}")
        return ["executable_ico_frames", "installer_ico_frames"]
    if system == "macos":
        path, = output.glob("*.zip")
        with zipfile.ZipFile(path) as archive:
            contents = "AutoYou Connect.app/Contents/"
            info = plistlib.loads(archive.read(contents + "Info.plist"))
            if info.get("CFBundleIconFile") != "icon.icns":
                raise ValueError("The app has no Dock icon reference")
            if archive.read(contents + "Resources/icon.icns") != (ICONS / "icon.icns").read_bytes():
                raise ValueError("Unexpected Finder icon")
        return ["bundle_icon_reference", "bundle_icns"]
    if system != "linux":
        raise ValueError("Unknown desktop platform")
    package, = output.glob("*.deb")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["dpkg-deb", "-x", package, tmp], check=True)
        share = Path(tmp) / "usr/share"
        entry = configparser.ConfigParser(interpolation=None)
        entry.read(share / "applications/autoyou-connect.desktop", encoding="utf-8")
        launcher = entry["Desktop Entry"]
        if (launcher["Icon"] != "autoyou-connect" or launcher["StartupWMClass"] != "Autoyou-connect-desktop"
                or launcher["Exec"] != "/usr/bin/autoyou-connect-desktop %u"):
            raise ValueError("The desktop entry does not match the running window")
        for size in (32, 64, 128, 256, 512):
            name = {256: "128x128@2x.png", 512: "icon.png"}.get(size, f"{size}x{size}.png")
            file = share / "icons/hicolor" / f"{size}x{size}" / "apps/autoyou-connect.png"
            data = file.read_bytes()
            if data != (ICONS / name).read_bytes() or struct.unpack_from(">II", data, 16) != (size, size):
                raise ValueError(f"Incorrect Linux {size}px launcher icon")
    return ["desktop_entry", "startup_wm_class", "hicolor_pngs"]
