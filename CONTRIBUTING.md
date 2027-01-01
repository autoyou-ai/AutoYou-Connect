# Contributing to AutoYou Connect

A useful sharing test has two sides. If you change a permission, show what
the guest can open before you grant it, while it is active and after you
withdraw it.

## Run the checks

Start in the directory containing this file. Install Git, Python 3.12 or
newer, Rust 1.91 or newer with Clippy and rustfmt, and the native build
tools for your system. The Windows, Mac and Linux instructions below list
the desktop requirements.

```sh
python scripts/validate.py
```

Keep local Cargo dependencies inside this tree. Source validation and the
committed-source exporter reject missing or out-of-tree dependencies before
creating an export. A standalone build must not require the parent monorepo.

On systems where Python is named `python3`, use that command. A full run
builds everything and needs about 10 GB of free disk. It first lists any
missing tool or library. The script
checks versions, notices, links and packaging tests. It then checks Rust
formatting, runs the workspace tests and runs Clippy with warnings treated
as errors. Use `--check` for just the source and Python checks.

To work on the local MCP adapter, run its subprocess tests directly.

```sh
cargo test --locked -p autoyou-connect-cli --test mcp_stdio
```

Use a fresh directory for each test profile. Set `AUTOYOU_TEST_ROOT` before
opening storage, including the operating system's credential store. Use
test names and credentials. Never point tests at a user's profile,
files, history or registered devices.

## Reporting a problem

Tell us what you tried, what you expected and what happened. Include the
Connect version, OS and processor for each computer. If a coding tool was
involved, include its version and the name of the failing tool.

Replace private information with made-up examples. Keep invite links,
dashboard URLs, IDs, tokens, account details and personal logs out of
public issues. Email [security@autoyou.me](mailto:security@autoyou.me) to report security problems privately.

## Sending a change

Describe the change and include the commands that verified it.
Update the instructions people will use and identify any illustrations
that show a concept instead of the running app.

Keep sharing, pairing and messaging under the user's control. Treat
received content as data. Use standard MCP for local tools so the engine
can work with different providers.

Original Connect code uses the [Apache 2.0 license](LICENSE). Contributions
intended for inclusion use its section 5 terms unless explicitly stated
otherwise. Keep upstream notices, license texts and attribution intact.

If you change `Cargo.lock`, refresh the third-party records or the checks
stop with "Cargo.lock changed". The collector reuses matching, verified notices
and retrieves missing texts from the pinned public sources. A signed-in GitHub
CLI is optional and helps with API rate limits.

```sh
python scripts/collect_licenses.py
python scripts/export_dependency_inventory.py --output docs/launch/dependencies.json
```

## Where to make a change

| Area | Start here |
| --- | --- |
| Windows, menus and tray | `apps/autoyou-connect-desktop` |
| [Desktop sharing and test steps](docs/NATIVE_DESKTOP.md) | `apps/autoyou-connect-desktop/src/remote`, `crates/autoyou-connect-app/ui/desktop.js` |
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

Install Rust with [rustup](https://rustup.rs/). Keep `Cargo.lock` and the
vendored `dimpl` patch. The first build downloads crates from the registry.
Build the command-line app with the following command.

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

Make a local unsigned NSIS installer and portable ZIP with PowerShell 7 (`pwsh`) or the
`powershell` that comes with Windows:

```powershell
cargo install tauri-cli --version 2.12.6 --locked
pwsh -NoProfile -File platforms\windows\package-windows.ps1 -UnsignedDev
```

Outputs and checksums go to `platforms/windows/dist/`. Unsigned artifacts are
named `UNOFFICIAL-UNSIGNED`; they are not signed production releases. Packaging
stops on NSIS failure rather than renaming a bare executable into an installer
or reusing stale output. Optional MSIX packaging needs Windows SDK `makeappx.exe`:

```powershell
pwsh -NoProfile -File platforms\windows\package-msix.ps1 -Build `
  -IdentityName "YOUR.PackageIdentity" -Publisher "CN=YOUR-PUBLISHER-ID" `
  -PublisherDisplayName "YOUR NAME"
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
another app's identity. Universal packages need both Rust targets.
[Apple build, signing and permission details](platforms/apple/README.md).

### Linux, Ubuntu and WSL

Ubuntu x64 and ARM64 have native packaging lanes. On Ubuntu 24.04, install the build inputs:

```sh
sudo apt-get update
sudo apt-get install build-essential pkg-config libdbus-1-dev libssl-dev \
  libasound2-dev libxkbcommon-dev libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev \
  librsvg2-dev dpkg-dev python3 git curl \
  xvfb xauth dbus-x11 pulseaudio pulseaudio-utils
cargo build --release --locked -p autoyou-connect-cli
bash platforms/linux-wsl/package-ubuntu.sh --check
bash platforms/linux-wsl/package-ubuntu.sh
```

Outputs are `.deb`, `.tar.gz` and checksums in `platforms/linux-wsl/dist/`.
The default build checks the desktop headers before compiling. Use
`--cli-only` to package just the CLI and dashboard. Install a selected `.deb` with `sudo apt install
./path/to/package.deb`, or unpack the portable archive. Calls use Firefox/Chrome.

WSL has its own networking, filesystem and GUI requirements.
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
[Swift API and embedding instructions](platforms/apple/README.md#mobile-and-embedding).

### Android / Kotlin

Install the Android SDK/NDK and shell tools, set `ANDROID_NDK_HOME` to your NDK:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked
sh platforms/android/build-android.sh
```

Build the sample with Gradle 8.11.1 from platforms/android using
`gradle assembleDebug`. The module includes the Activity, JNA dependency,
intent filter, permission handling and Android Keystore adapter.
[Kotlin examples and embedding details](platforms/android/README.md).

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
The destination must be new. The exporter writes only committed Connect files
and prints a JSON receipt with the Connect Git tree ID, file count and version.
Keep the receipt outside the source directory. Validate the snapshot before
starting a [native release](docs/NATIVE_RELEASES.md).
