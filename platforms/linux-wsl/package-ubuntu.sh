#!/usr/bin/env bash
# Copyright (c) 2026 OpenStorey LLC. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Ubuntu x86_64 and arm64 release packager for AutoYou Connect.
# Produces:
#   - AutoYou-Connect-<version>-Ubuntu-<arch>.deb (+ .sha256)
#   - AutoYou-Connect-<version>-Ubuntu-<arch>.tar.gz (+ .sha256)
#
# Usage:
#   bash platforms/linux-wsl/package-ubuntu.sh [--check] [--cli-only] [--output DIR] [--stage-website]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out="$here/dist"
check=false
cli_only=false
stage_website=false

fail() { echo "Error: $*" >&2; exit 1; }
usage() {
    echo "Usage: $0 [--check] [--cli-only] [--output DIR] [--stage-website]"
}
while (($#)); do
    case "$1" in
        --check) check=true; shift ;;
        --cli-only) cli_only=true; shift ;;
        --stage-website) stage_website=true; shift ;;
        --output)
            (($# >= 2)) || fail "--output requires a value"
            out=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "Unknown argument: $1" ;;
    esac
done
if $stage_website; then
    web_files=${AUTOYOU_CONNECT_WEBSITE_FILES:-}
    [[ $web_files == /* ]] || fail "Set AUTOYOU_CONNECT_WEBSITE_FILES to an absolute path for --stage-website"
fi

[[ $(uname -s) == Linux ]] || fail "Run on Ubuntu/Linux (or inside WSL2 Ubuntu)"
export PATH="$HOME/.cargo/bin:$PATH"
for tool in cargo rustc dpkg-deb dpkg-shlibdeps tar sha256sum python3; do
    command -v "$tool" >/dev/null || fail "Missing tool: $tool"
done

version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$root/apps/autoyou-connect-desktop/tauri.conf.json")
arch=$(dpkg --print-architecture 2>/dev/null || echo amd64)
file_arch=$(uname -m)
[[ $file_arch == x86_64 ]] || file_arch=$arch

has_desktop_deps=false
if ! $cli_only && command -v pkg-config >/dev/null 2>&1; then
    if pkg-config --exists webkit2gtk-4.1 gtk+-3.0 dbus-1 alsa xkbcommon 2>/dev/null; then
        has_desktop_deps=true
    fi
fi

if ! $cli_only && ! $has_desktop_deps; then
    fail "Desktop build needs WebKitGTK 4.1, GTK 3, D-Bus, ALSA and xkbcommon development packages. For a headless package use --cli-only."
fi
if $check; then
    echo "Ubuntu preflight passed (version=$version, arch=$arch, desktop_gui=$has_desktop_deps)."
    exit 0
fi

mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "[ubuntu-pkg] Building autoyou-connect CLI v$version..."
cargo build --manifest-path "$root/Cargo.toml" --release --locked -p autoyou-connect-cli

if $has_desktop_deps; then
    echo "[ubuntu-pkg] Building autoyou-connect-desktop GUI v$version..."
    cargo build --manifest-path "$root/Cargo.toml" --release --locked -p autoyou-connect-desktop --features tauri/custom-protocol
else
    echo "[ubuntu-pkg] Packaging CLI + built-in web dashboard."
fi

target_dir=$(cargo metadata --manifest-path "$root/Cargo.toml" --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
rel_dir="$target_dir/release"
cli_bin="$rel_dir/autoyou-connect"
desktop_bin="$rel_dir/autoyou-connect-desktop"
[[ -x "$cli_bin" ]] || fail "Missing built CLI binary: $cli_bin"

# ---------- Portable .tar.gz ----------
tar_name="AutoYou-Connect-$version-Ubuntu-$file_arch.tar.gz"
tar_stage="$work/AutoYou-Connect-$version"
mkdir -p "$tar_stage"
cp "$cli_bin" "$tar_stage/autoyou-connect"
chmod 0755 "$tar_stage/autoyou-connect"
if $has_desktop_deps && [[ -x "$desktop_bin" ]]; then
    cp "$desktop_bin" "$tar_stage/autoyou-connect-desktop"
    chmod 0755 "$tar_stage/autoyou-connect-desktop"
fi
for legal_file in LICENSE NOTICE THIRD-PARTY-NOTICES.md; do
    cp "$root/$legal_file" "$tar_stage/$legal_file"
done
mkdir -p "$tar_stage/licenses/dimpl"
cp "$root/vendor/dimpl/LICENSE-MIT.txt" "$root/vendor/dimpl/LICENSE-APACHE.txt" "$tar_stage/licenses/dimpl/"
cp "$root/docs/launch/dependencies.json" "$tar_stage/licenses/dependencies.json"
cp "$root/licenses/cargo-notices.zip" "$tar_stage/licenses/cargo-notices.zip"
# ---------- Installable Ubuntu .deb ----------
deb_name="AutoYou-Connect-$version-Ubuntu-$file_arch.deb"
deb_root="$work/debian/autoyou-connect"
mkdir -p "$deb_root/DEBIAN" \
         "$deb_root/usr/bin" \
         "$deb_root/usr/share/applications" \
         "$deb_root/usr/share/icons/hicolor/128x128/apps" \
         "$deb_root/usr/share/doc/autoyou-connect"

cp "$cli_bin" "$deb_root/usr/bin/autoyou-connect"
chmod 0755 "$deb_root/usr/bin/autoyou-connect"

exec_bin="/usr/bin/autoyou-connect host"
terminal=true
mime=""
if $has_desktop_deps && [[ -x "$desktop_bin" ]]; then
    cp "$desktop_bin" "$deb_root/usr/bin/autoyou-connect-desktop"
    chmod 0755 "$deb_root/usr/bin/autoyou-connect-desktop"
    exec_bin="/usr/bin/autoyou-connect-desktop %u"
    terminal=false
    mime="MimeType=x-scheme-handler/autoyou-connect;x-scheme-handler/ay;"
fi

# Match the desktop entry on low and high DPI panels, including Cinnamon.
for size in 32 64 128 256 512; do
    icon="${size}x${size}.png"
    case "$size" in
        256) icon=128x128@2x.png ;;
        512) icon=icon.png ;;
    esac
    install -Dm644 "$root/apps/autoyou-connect-desktop/icons/$icon" \
        "$deb_root/usr/share/icons/hicolor/${size}x${size}/apps/autoyou-connect.png"
done
for legal_file in LICENSE NOTICE THIRD-PARTY-NOTICES.md; do
    cp "$root/$legal_file" "$deb_root/usr/share/doc/autoyou-connect/$legal_file"
done
cp "$root/LICENSE" "$deb_root/usr/share/doc/autoyou-connect/copyright"
mkdir -p "$deb_root/usr/share/doc/autoyou-connect/licenses/dimpl"
cp "$root/vendor/dimpl/LICENSE-MIT.txt" "$root/vendor/dimpl/LICENSE-APACHE.txt" "$deb_root/usr/share/doc/autoyou-connect/licenses/dimpl/"
cp "$root/docs/launch/dependencies.json" "$deb_root/usr/share/doc/autoyou-connect/licenses/dependencies.json"
cp "$root/licenses/cargo-notices.zip" "$deb_root/usr/share/doc/autoyou-connect/licenses/cargo-notices.zip"

# Derive ABI requirements from the actual staged ELF files. Unversioned libc
# dependencies can let an incompatible binary install on an older Ubuntu.
cat >"$work/debian/control" <<EOF
Source: autoyou-connect
Maintainer: AutoYou Connect contributors <support@autoyou.me>

Package: autoyou-connect
Architecture: $arch
Description: Private connections between your devices
EOF
shlib_args=("-e$deb_root/usr/bin/autoyou-connect")
if $has_desktop_deps; then
    shlib_args+=("-e$deb_root/usr/bin/autoyou-connect-desktop")
fi
shlib_output=$(cd "$work" && dpkg-shlibdeps -O "${shlib_args[@]}")
deb_depends=${shlib_output#shlibs:Depends=}
[[ -n $deb_depends && $deb_depends != "$shlib_output" ]] || fail "Could not determine ELF runtime dependencies"
if $has_desktop_deps; then
    # AppIndicator is loaded dynamically, so ELF analysis cannot discover it.
    deb_depends="$deb_depends, libayatana-appindicator3-1"
fi

cat >"$deb_root/usr/share/applications/autoyou-connect.desktop" <<EOF
[Desktop Entry]
Name=AutoYou Connect
Comment=Private connections between your devices
Exec=$exec_bin
Icon=autoyou-connect
StartupWMClass=Autoyou-connect-desktop
Terminal=$terminal
Type=Application
Categories=Network;Utility;
$mime
EOF
if [[ -z $mime ]]; then
    # Without the desktop app, an invite link joins in a terminal. It must
    # never start hosting, which is what the menu entry above does.
    cat >"$deb_root/usr/share/applications/autoyou-connect-link.desktop" <<EOF
[Desktop Entry]
Name=AutoYou Connect invite
Exec=/usr/bin/autoyou-connect open %u
Icon=autoyou-connect
Terminal=true
Type=Application
NoDisplay=true
MimeType=x-scheme-handler/autoyou-connect;x-scheme-handler/ay;
EOF
fi

cat >"$deb_root/DEBIAN/control" <<EOF
Package: autoyou-connect
Version: $version
Section: net
Priority: optional
Architecture: $arch
Maintainer: AutoYou Connect contributors <support@autoyou.me>
Depends: $deb_depends
Recommends: xdg-utils
Description: Private connections between your devices
 Invite someone to try a web app on your computer, exchange files, chat
 or ask your personal agent a question. Both devices use Connect.
 A private invite creates an encrypted connection without an account.
EOF

printf '%s\n' "$deb_depends" >"$tar_stage/RUNTIME-DEPENDENCIES.txt"
tar -C "$work" -czf "$out/$tar_name" "AutoYou-Connect-$version"
# XZ keeps offline payload verification portable to Python 3.12 and older
# supported Debian tooling; dpkg's host-dependent default can be Zstandard.
dpkg-deb --build --root-owner-group -Zxz "$deb_root" "$out/$deb_name"

cd "$out"
sha256sum "$deb_name" >"$deb_name.sha256"
sha256sum "$tar_name" >"$tar_name.sha256"

if $stage_website; then
    mkdir -p "$web_files"
    cp "$out/$deb_name" "$out/$deb_name.sha256" "$out/$tar_name" "$out/$tar_name.sha256" "$web_files/"
    echo "[ok] Staged Ubuntu artifacts into $web_files"
fi

echo "[ok] Ubuntu packaging complete:"
cat "$deb_name.sha256" "$tar_name.sha256"
