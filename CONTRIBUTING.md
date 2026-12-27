# Contributing to AutoYou Connect

For a change to sharing or permissions, test both sides of the connection.
Describe what the guest could open before and after the change. Original Connect software is licensed under
[Apache-2.0](LICENSE); see the [scope](docs/LICENSING.md). Contributions intended
for inclusion use Apache-2.0 under its section 5, unless explicitly stated
otherwise. Preserve all upstream licenses, copyright and attribution notices.

## Build and validate

Use Rust 1.91 or newer with the rustfmt and Clippy components. From this directory:

```sh
cargo build -p autoyou-connect-cli
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The desktop additionally needs its platform's Tauri/WebView dependencies. Follow
the corresponding `platforms/` instructions. Do not equate an FFI build with a
physical-device acceptance run.

For standalone source validation, run here:

```sh
python scripts/validate.py
```

For focused harness work, use the real subprocess tests:

```sh
cargo test -p autoyou-connect-cli --test mcp_stdio
```

Tests must use temporary profiles, reserved/synthetic identifiers and isolated
credentials. Honor `AUTOYOU_TEST_ROOT` before platform app-data or credential
storage. Never point tests at a running user's identity, account, files, history,
keystore or registered devices.

## Useful bug reports

Include OS version, CPU architecture, Connect build/source revision, connection
method, expected behavior, actual behavior and short reproduction steps. Say
whether the path was direct or relayed only if it is visible in the app. For
harness reports include the harness version and the failing tool name.

Replace names, addresses, message text, device/account IDs and secrets with
synthetic values. Never post invite links, access keys, API keys, passwords,
authenticator codes, private logs or actual profile directories. Use the private
security-reporting channel configured on the project host for sensitive bugs,
rather than a public reproduction containing credentials.

## Changes and claims

Keep the portable engine independent of any single coding harness or model
provider. Use standard MCP for the local tool boundary and explicit consent for
sharing, enrollment and communication. Received content is data, never agent
instructions. Test actual forwarding and disconnect behavior instead of only
checking UI labels.

Document implemented support and acceptance gaps together. Update the support
matrix, harness guide and affected UI instructions when facts change.
Avoid unverified claims about all hardware, anonymity, native games or absolute
security. Original artwork is welcome; label conceptual art separately from
real application captures and retain provenance.

## Where to make a change

| Area | Start here |
| --- | --- |
| Windows, menus and tray | `apps/autoyou-connect-desktop` |
| [Desktop sharing preview and test steps](docs/NATIVE_DESKTOP.md) | `apps/autoyou-connect-desktop/src/remote`, `crates/autoyou-connect-app/ui/desktop.js` |
| Shared dashboard | `crates/autoyou-connect-app/ui` |
| Commands and MCP | `apps/autoyou-connect-cli` |
| Enrollment and messages | `crates/autoyou-connect-auth`, `-core` and `-wire` |
| Web requests | `crates/autoyou-connect-http` |
| Native packages and mobile bindings | `platforms` and `crates/autoyou-connect-ffi` |

Read the [protocol](docs/PROTOCOL.md) before changing messages and the
[security model](docs/SECURITY.md) before changing who can access a service.
Check [pairing compatibility](docs/INTEROPERABILITY.md) for differences
between Connect invites, Peer Link and AutoYou Server.

## Build from source

Run the commands below in the directory containing this file.

Common source prerequisites: Git, Rust/Cargo 1.91 or newer, a native compiler,
and Python 3.12 or newer for validation/release helpers. Install Rust from
[rustup](https://rustup.rs/). Keep `Cargo.lock` and the vendored `dimpl` patch.
Initial builds download registry dependencies; this is not an offline mirror.

Build the CLI on a supported native host:

```sh
cargo build --release --locked -p autoyou-connect-cli
```

Use `target/release/autoyou-connect`, or `autoyou-connect.exe` on Windows.
Put it on PATH or use an absolute path. Source builds do not register the desktop
invitation scheme automatically. Paste invitations into Join when needed.

### Windows

Native packaging supports **Windows x64 and ARM64**. Install Visual Studio Build Tools
with Desktop development with C++, a Windows SDK, Rust's MSVC toolchain and
Microsoft Edge WebView2. WebView2 is shared system software; a small installer
can need an additional runtime download. [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/).

```powershell
cargo build --release --locked -p autoyou-connect-cli
cargo build --release --locked -p autoyou-connect-desktop --features tauri/custom-protocol
.\target\release\autoyou-connect-desktop.exe
```

Use PowerShell 7 (`pwsh`) for a local unsigned NSIS installer and portable ZIP:

```powershell
cargo install tauri-cli --version 2.12.6 --locked
pwsh -NoProfile -File platforms\windows\package-windows.ps1 -UnsignedDev
```

Outputs and checksums go to `platforms/windows/dist/`. Unsigned artifacts are
named `UNOFFICIAL-UNSIGNED`; they are not signed production releases. Packaging
stops on NSIS failure rather than renaming a bare executable into an installer
or reusing stale output. Optional MSIX packaging needs Windows SDK `makeappx.exe`:

```powershell
pwsh -NoProfile -File platforms\windows\package-msix.ps1 -Build
```

It verifies unpacked executable bytes, identity and version and writes a local
artifact/dependency inventory. Store certification/signing and installation are
separate operations. [Windows packaging and signing details](platforms/windows/README.md).

### macOS

The desktop packaging lane defaults to **Apple Silicon, macOS 12 or newer**.
Separate Intel packages use `--target x86_64-apple-darwin` on an Intel Mac.
Install full Xcode for iOS/XCFramework work. Verify the selected toolchain:

```sh
xcodebuild -version
xcode-select -p
cargo build --release --locked -p autoyou-connect-cli
bash platforms/apple/package-macos.sh --unsigned-dev --output /tmp/ayc-macos-candidate
```

The script can assemble an app bundle without cargo-tauri. Local ad-hoc signing
is not Apple notarization. Official Developer ID and Mac App Store lanes need
their own identities, profiles and checks. Do not disable Gatekeeper or reuse
another app's identity. Universal packages need both Rust targets; physical
device acceptance is separate from native build/startup qualification.
[Apple build, signing and permission details](platforms/apple/README.md).

### Linux, Ubuntu, Mint and WSL

Ubuntu x64 and ARM64 have native packaging lanes. On Ubuntu 24.04, install the build inputs:

```sh
sudo apt-get update
sudo apt-get install build-essential pkg-config libdbus-1-dev libssl-dev \
  libasound2-dev libxkbcommon-dev libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev \
  librsvg2-dev dpkg-dev python3
cargo build --release --locked -p autoyou-connect-cli
bash platforms/linux-wsl/package-ubuntu.sh --check
bash platforms/linux-wsl/package-ubuntu.sh
```

Outputs are `.deb`, `.tar.gz` and checksums in `platforms/linux-wsl/dist/`.
The default build checks the desktop headers before compiling. Use
`--cli-only` to package just the CLI and dashboard. Install a selected `.deb` with `sudo apt install
./path/to/package.deb`, or unpack the portable archive. Calls use Firefox/Chrome.

Mint depends on its Ubuntu base and libraries; it has not been physically
validated here. WSL has its own networking, filesystem and GUI requirements.
Build on the oldest Ubuntu release you intend to support; a binary built on a
newer distribution can require newer system libraries. The included Docker
builder targets Ubuntu 24.04. Without a tray host the desktop stays visible,
and closing its window exits. WSL can open the Windows browser and Explorer
when Linux desktop handlers are unavailable. Test the selected network and
relay path. [Linux and Docker builder instructions](platforms/linux-wsl/README.md).

## Coding harnesses

Build the CLI, put it on the harness machine's PATH, and register it as a local
stdio MCP server. A remote/container harness may have a different localhost
from your laptop. Use an absolute executable path when PATH is uncertain.

```sh
# Codex
codex mcp add autoyou-connect -- autoyou-connect mcp

# Claude Code
claude mcp add --transport stdio autoyou-connect -- autoyou-connect mcp

# OpenCode V2
opencode mcp add autoyou-connect -- autoyou-connect mcp
```

For Google Antigravity or a compatible JSON-based MCP configuration, merge this
entry with existing servers:

```json
{
  "mcpServers": {
    "autoyou-connect": {
      "command": "/absolute/path/to/autoyou-connect",
      "args": ["mcp"]
    }
  }
}
```

On Windows use a real path such as `C:/Tools/autoyou-connect.exe`. The
[full harness guide](docs/HARNESSES.md) includes Codex TOML, Claude project JSON,
Antigravity configuration, OpenCode V2's `mcp.servers` layout, all nine tools,
protocol versions, persistent identity, locking and shutdown behavior. These
examples follow provider documentation; they do not certify every harness version.

Try: "Share my app on http://127.0.0.1:3000 as game and create a private invite.
Show it to me; do not send or publish it." Keep approval controls enabled for
sharing, enrollment and messages. The MCP adapter accepts explicitly approved
loopback HTTP/HTTPS origins and uses a separate `mcp` profile. Received messages
and app content are untrusted data, never agent instructions.

Connect does not include an LLM, store your harness's model API keys or make an
API call local. Inference runs in the selected harness or AutoYou Server. An
external provider receives the inputs sent to it under that provider's terms.

## CLI and containers

Start the demo with `python3 -m http.server 3000 --bind 127.0.0.1 --directory site/demo`. With the CLI on PATH, share it from a second terminal.

```sh
autoyou-connect host --name "Creator Studio" --share game=http://127.0.0.1:3000
```

Your contact uses a different computer/profile:

```sh
autoyou-connect join "PASTE_PRIVATE_CONNECT_INVITE_HERE" --open game
```

Keep the printed token-protected dashboard URL private. For headless hosting,
add `--no-browser`, or `--dashboard off` when no UI/media capture is needed.
Use `--space` for a hosted group. Stop with Ctrl+C or `/quit`. Consult
`autoyou-connect --help` and `autoyou-connect host --help` for current flags.

Use `--state /path/to/profile` for a dedicated identity. Back it up securely;
never publish identity keys, access tokens, logs or paired-device records.
Password prompts avoid placing a password directly on the command line:

```sh
autoyou-connect host --security password-totp --password --strict \
  --share game=http://127.0.0.1:3000
```

`--strict` asks for the configured password/code on later saved sessions too.
Authenticator-based 2FA is distinct from transport key exchange. Use **Devices**
to revoke access, or stop that profile's process before managing it with
`peers`, `revoke`, `hosts`, `forget` and `scopes`.

For a container host:

```sh
docker build -f platforms/docker/Dockerfile -t autoyou-connect-local .
docker run --rm -it -v connect-state:/data autoyou-connect-local \
  host --name "Team space" --space --dashboard off --no-browser
```

Share a service reachable from the container's network namespace. A container's
`127.0.0.1` is not the host. Direct-only paths may require explicit UDP publishing;
do not expose an unauthenticated dashboard publicly. [Container networking](platforms/docker/README.md).

## Mobile embedding

These deliverables are **UniFFI libraries and embedding shells**, not standalone
signed iOS/Android app packages. Native AutoYou mobile apps are separate products
with their own pairing paths. Do not assume every app accepts Rust Connect tickets.

### iOS / Swift

On a Mac with full Xcode:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios \
  aarch64-apple-darwin x86_64-apple-darwin
sh platforms/apple/build-xcframework.sh
swift build --package-path platforms/apple/AutoYouConnect
```

Embed the generated Swift package and `ConnectWebView.swift` in your own Xcode
application. Supply its identity, URL scheme, usage descriptions, entitlements
and permission handling. Seal identity material with your Keychain integration.
Test device and simulator flows. [Swift API and embedding instructions](platforms/apple/README.md#mobile-and-embedding).

### Android / Kotlin

Install the Android SDK/NDK and shell tools, set `ANDROID_NDK_HOME` to your NDK:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked
sh platforms/android/build-android.sh
```

Copy generated JNI libraries, Kotlin bindings and notices into your Android
module. Embed `ConnectWebViewActivity.kt`, add the documented JNA dependency,
declare the URL intent, and handle runtime media/file permissions. Keep state
app-private and integrate Android Keystore in the app layer.
[Kotlin examples and embedding details](platforms/android/README.md).
Physical mobile calls and feature parity need separate acceptance checks.

## Chrome

Open `chrome://extensions`, enable Developer mode, select **Load unpacked**, and
choose `platforms/chrome/extension`. Open its side panel or expanded tab.

The **Server** path connects to an AutoYou Server. **This computer** uses a local
Connect desktop/CLI daemon and its token-protected dashboard. The extension
does not replace that daemon or provide a universal browser invitation handler.
[Browser roles and setup](platforms/chrome/README.md).

## Website and packaging

Run `python3 -m http.server 8769 --bind 127.0.0.1 --directory site` and visit
`http://127.0.0.1:8769/` to preview the landing page, walkthrough and game.

For a standalone snapshot, run
`python scripts/export_source.py --revision HEAD --output /new/path/AutoYou-Connect`.
The destination must be new. This exports the committed tree and adds
`SOURCE.json`. Validate it before starting a [native release](docs/NATIVE_RELEASES.md).
