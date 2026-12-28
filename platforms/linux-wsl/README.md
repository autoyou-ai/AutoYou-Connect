# Linux (Ubuntu) and WSL

Run these commands from the Connect root (the directory with `Cargo.toml`).

## Release packaging (Ubuntu x64 / ARM64 DEB and tar.gz)

Use [`package-ubuntu.sh`](./package-ubuntu.sh) on native Ubuntu x64 or ARM64,
or WSL2 Ubuntu of the matching architecture.
Packages use the build machine's system libraries. For an Ubuntu 24.04 baseline,
build inside the included [`Dockerfile.ubuntu-build`](./Dockerfile.ubuntu-build).
An Ubuntu 26.04 build does not establish Ubuntu 24.04 compatibility.

```bash
# Native Ubuntu / WSL2 Ubuntu (install libwebkit2gtk-4.1-dev libasound2-dev libxkbcommon-dev libgtk-3-dev libdbus-1-dev libayatana-appindicator3-dev librsvg2-dev dpkg-dev build-essential)
bash platforms/linux-wsl/package-ubuntu.sh --check
bash platforms/linux-wsl/package-ubuntu.sh

# Reproducible Ubuntu 24.04 build via Docker (zero host package changes)
docker build -f platforms/linux-wsl/Dockerfile.ubuntu-build -t autoyou-connect-ubuntu-builder platforms/linux-wsl
docker run --rm -e CARGO_TARGET_DIR=/tmp/ayc-ubuntu-target -v "$(pwd):/workspace" autoyou-connect-ubuntu-builder \
    bash /workspace/platforms/linux-wsl/package-ubuntu.sh --output /workspace/platforms/linux-wsl/dist
```

Artifacts emitted to `platforms/linux-wsl/dist/`:
- `AutoYou-Connect-<version>-Ubuntu-x86_64.deb` (+ `.sha256`) - installs `/usr/bin/autoyou-connect-desktop`, `/usr/bin/autoyou-connect`, desktop entry, icon, and `x-scheme-handler/autoyou-connect`.
- `AutoYou-Connect-<version>-Ubuntu-x86_64.tar.gz` (+ `.sha256`) - portable archive.

The `.deb` records versioned runtime library requirements from its ELF binaries
using `dpkg-shlibdeps`; the archive includes them in `RUNTIME-DEPENDENCIES.txt`.
ARM64 builds use `Ubuntu-arm64` filenames. The
[GitHub release workflow](../../docs/NATIVE_RELEASES.md) builds each architecture
on a native Ubuntu 24.04 runner and verifies the packaged executable hashes.

For a headless package use `--cli-only`. The default package requires all desktop headers.

The [desktop sharing guide](../../docs/NATIVE_DESKTOP.md) can host from a native X11 session. WSLg cannot capture the Windows desktop.

## Notes

* **Transport & Pairing:** Pure-Rust WebRTC **DTLS 1.3** (`str0m` + `dimpl`), RFC 9000 Noq QUIC, Iroh QUIC, and full Client + Server support for **Telegram Link** (Bot API 10.0), **Local Pair**, **Auto Pair** (`cpace1`/`pake1`), **Cloud Pair**, and **Bluetooth Pair** (BlueZ BLE GATT).
* **Tray:** uses an AppIndicator when a StatusNotifierWatcher is present. Without a tray host, including a normal WSLg session, startup still shows the window even with `--hidden`; closing it exits. With an available tray, closing hides the window and connections stay running. A tray creation error does not abort startup.
* **Calls open in your browser.** WebKitGTK lacks dependable WebRTC media, so Call and Answer open Firefox or Chrome on the app's local dashboard (`127.0.0.1`, per-run token in the URL fragment).
* **CLI and servers:** `autoyou-connect host --space --share web=3000 --no-browser --local-pair 0.0.0.0:8001`.
* **WSL desktop handlers:** Linux `xdg-open` is tried first. In WSL, failure falls back to `wslview`, then the Windows default browser. File reveal can translate native paths with `wslpath -w` and select the file in Explorer. Windows interoperability must be enabled for the Windows fallback.
* **WSLg rendering:** the desktop defaults to `GDK_BACKEND=x11` and `WEBKIT_DISABLE_DMABUF_RENDERER=1` inside WSL. These are applied before GTK starts, without changing the system environment. Explicit values are preserved, so a working Wayland/GPU setup can opt in with its own environment. Native Ubuntu keeps its normal display settings.
* **WSL 2:** NAT, mirrored and VirtioProxy have different loopback, LAN and VPN behavior. Verify both HTTPS/DNS and local UDP, which QUIC and WebRTC need. A working `curl` alone does not establish transport readiness. On the tested Windows host, VirtioProxy failed IPv4 UDP loopback; NAT with the VPN disconnected passed. Do not assume the same mode works with every host firewall or VPN.

To stage Ubuntu packages and checksums for distribution, set `AUTOYOU_CONNECT_WEBSITE_FILES` to an absolute destination and pass `--stage-website` to `package-ubuntu.sh`.

## Native WSL development and acceptance

Keep the standalone Connect source and Cargo build output on WSL's native Linux
filesystem, for example `~/projects/AutoYou-Connect`, instead of `/mnt/c`.
Run `python3 scripts/export_source.py --output <new-directory>` to export
committed Connect sources without Git history. Preserve `Cargo.lock` and
`vendor/dimpl`.

From the Connect root in Ubuntu:

```sh
python3 scripts/validate.py
bash platforms/linux-wsl/package-ubuntu.sh --check
bash platforms/linux-wsl/package-ubuntu.sh
# Exercise the built CLI with two disposable MCP profiles and a local app.
python3 scripts/smoke_binary.py --binary target/release/autoyou-connect
# Use a disposable profile for manual checks, too.
export AUTOYOU_TEST_ROOT="$(mktemp -d)"
./target/release/autoyou-connect --help
./target/release/autoyou-connect-desktop
```

Validation includes workspace tests and Clippy with `-D warnings`. Tests use
test state and include MCP subprocesses, pairing, HTTP/WebSocket forwarding,
Peer Link, chat, spaces and file/media transfer contracts. Check the actual WSLg
window, browser handoff and file-manager handoff after building. If rendering
fails, retain its log and diagnose the graphics stack before setting WebKit
workarounds globally.

Inspect a package with `dpkg-deb --info <package.deb>`, verify its SHA-256 sidecar,
and install it in the intended Ubuntu release. The archive also needs that
release's runtime libraries; it is not a static, dependency-free executable.
Loopback and test pairing tests do not validate a physical Bluetooth
adapter, microphone/camera, real cloud login, Telegram account or a remote
network. Those require separate acceptance on the intended devices and services.
