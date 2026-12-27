# AutoYou Connect

**Build local. Share the working app.**

Run a web app or browser game on your own computer, invite someone you trust,
and let them open the working app in their browser. They need compatible AutoYou
software, but they do not need your source checkout, development environment or
an app build of their own. Your computer stays the host.

Invite-based Connect peer connections need no AutoYou account or Connect
subscription. Chat, exchange files and use voice/video calls on supported
runtimes. Use the CLI or local MCP adapter from a compatible coding harness;
local AI or API inference stays in that harness or your connected AutoYou Server.

Original Connect software is **Apache-2.0**, including commercial use under its
terms. [Public source](https://github.com/autoyou-ai/AutoYou-Connect) and
[GitHub releases](https://github.com/autoyou-ai/AutoYou-Connect/releases) are the
open-source distribution channels. Native candidates must pass qualification
before publication; signature labels describe their signing status. The source
version is in [Cargo.toml](Cargo.toml); [validation](scripts/validate.py) checks
the desktop, browser companion and lockfile against it.

![Actual Connect UI in the product explainer](site/story/assets/explainer-poster.jpg)

[Real-screen story](site/story/index.html) |
[60-second MP4](site/story/autoyou-connect-explainer.mp4) |
[Campaign](site/index.html) | [Claim audit](docs/launch/CLAIMS_AUDIT.md) |
[Native release qualification](docs/NATIVE_RELEASES.md) |
[License](LICENSE)

## Download

Use the [GitHub release downloads](https://github.com/autoyou-ai/AutoYou-Connect/releases)
and choose the operating system and CPU of your computer. The release page
groups the installers and portable packages by platform:

| Platform | CPU | Package |
| --- | --- | --- |
| Windows | x64, ARM64 | Setup EXE or portable ZIP with the CLI |
| macOS | Apple Silicon, Intel | DMG, app ZIP or CLI archive |
| Ubuntu / WSL2 Ubuntu | x64, ARM64 | DEB or portable archive with the CLI |

GitHub release downloads do not require an AutoYou account. Check the release's
qualification receipts, checksums and signing labels. Windows candidates are
unsigned; macOS candidates are ad-hoc signed and not notarized. Ubuntu packages
declare the required GTK/WebKit runtime libraries. Physical device and native
remote desktop coverage is described in the [support matrix](docs/SUPPORT.md).

## What works, and what it needs

- Share explicitly selected HTTP/HTTPS apps, WebSockets and browser games.
  The receiving Connect client opens a local forward for its normal browser.
- Host and join at the same time, or choose Host or Join in the UI.
- Chat, send files, preview supported media, and make voice/video calls with
  compatible runtimes and permissions. macOS and Linux calls use a local browser
  dashboard. Screen sharing depends on platform/browser support.
- Create private invites, optional reusable links, passwords or password plus
  authenticator codes. Choose device permissions and revoke paired devices.
- Link two AutoYou apps directly with Peer Link using an invitation and reply
  that people send themselves. Peer Link uses its own key, so the sharing
  password and per-device permissions do not apply to it: the other device may
  open everything this one shares, and a device set to Join only can still
  accept a Peer Link invitation.
- Host a space for group chat and files. Its host receives member content;
  this is not participant-only group encryption against that host.
- Connect to an AutoYou Server through a matching pairing path. Connect
  includes the client protocol, not the full Python server or a model runtime.
- Use nine local stdio MCP tools for approved app-sharing and chat workflows.

Normal relay-capable peer sharing needs no cloud deployment of the app, public
app domain or manual exposure of its HTTP port through your router. Both
computers need compatible software and network access. The host and app must
remain running. Encrypted relays may carry connections and see metadata.

Browser origin policies, fixed URLs, redirects, HTTPS trust, media permissions
and application authentication still apply. This is not arbitrary native-game
streaming, a universal UDP tunnel or a promise to solve every compatibility issue.
Hardware, electricity, internet, relay operation and optional API providers can
still cost money. [Support matrix](docs/SUPPORT.md) and [security model](docs/SECURITY.md).

## First connection

1. Start compatible Connect software on both devices. For downloaded packages,
   check the signature, checksum and identity. A filename alone is not proof
   that a download is official. Source build instructions follow below.
2. On the creator's computer, run a trusted web app. To try the included game,
   run this from the directory containing this README:

   ```sh
   python -m http.server 3000 --bind 127.0.0.1 --directory site/demo
   ```

   On macOS/Linux, use `python3` if needed. Serve only the demo directory,
   not your home directory or the repository root.
3. In **Sharing**, add `http://127.0.0.1:3000` as `game`. Select **Invite**, and
   send the invitation privately to your trusted contact.
4. They select **Join**, review and redeem the invite, choose your `game`
   under **Apps**, then select **Open in browser**.
5. To end access, remove the paired device in **Devices** and stop sharing the
   app. Disconnecting alone does not revoke enrollment. Default invites are
   single-use and expire after ten minutes; enrolled devices persist until revoked.

The original sample game is silent and single-player. Each browser runs its
own game instance. No account is needed for this Connect invite flow. Optional
Cloud Pair is a separate account-based service with its own eligibility.

## OS instructions

All commands below start in the directory containing this README. In the private
monorepo, first `cd AutoYou-Connect`. A standalone source export uses the same
commands with no parent checkout or submodule.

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
  libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev \
  librsvg2-dev dpkg-dev python3
cargo build --release --locked -p autoyou-connect-cli
bash platforms/linux-wsl/package-ubuntu.sh --check
bash platforms/linux-wsl/package-ubuntu.sh
```

Outputs are `.deb`, `.tar.gz` and checksums in `platforms/linux-wsl/dist/`.
Without GUI headers, or with `--cli-only`, the package contains the CLI/dashboard
instead of a desktop GUI. Install a selected `.deb` with `sudo apt install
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

After putting the CLI on PATH, run the game server above in one terminal:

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
  host --name "Team space" --space --security link --dashboard off --no-browser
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

## Security and interoperability

Connect supports Iroh/QUIC, raw QUIC and WebRTC paths. Rust WebRTC's DTLS 1.3
preference and hybrid key-exchange capabilities do not prove every browser,
client or media session negotiates those features. Optional TOTP authentication
is separate. Explicit enrollment, device permissions and revocation follow
zero-trust principles; this is not a security certification.

Cloud Pair discovers Google, Apple and GitHub availability from the account
service. Microsoft login is unsupported. Cloud computer IDs, Connect device
IDs and sharing grants have different roles. Some account grant/host
combinations are unsupported. Use a matching pairing path and the
[interoperability matrix](docs/INTEROPERABILITY.md).

Do not share an unsafe app, admin panel, developer console or secret directory.
Recipients receive usable content. Relays can see metadata; optional services
and configured APIs have their own data flows. Read [SECURITY](docs/SECURITY.md)
before enabling broader access.

## Validation and release preparation

Run the portable validator here. Tests use synthetic profiles and temporary
roots, not an installed user's state:

```sh
python scripts/validate.py
```

It checks release inputs, local documentation links and Python packaging/export
contracts, then runs the full Rust workspace tests and Clippy. `--check` runs
only release-input/Python checks. The private monorepo additionally requires
`python scripts/e2e_validate.py changed` from its root.

Export an exact committed revision into a new standalone directory:

```sh
python scripts/export_source.py --revision HEAD --output /new/path/AutoYou-Connect
```

The destination must not exist. Only the committed Connect tree, public
site/demo, vendored code and notices are included. Parent sources, Git history,
private products and uncommitted changes are excluded. `SOURCE.json` records
the revision. Build and validate from that export before publication. Native
toolchains, dependency downloads and signing credentials remain prerequisites.

[Candidate release notes](docs/releases/81.9.2.md),
[local validation evidence](docs/launch/VALIDATION.md) and
[support limits](docs/SUPPORT.md) separate source tests from signed packages,
physical devices, cross-machine WAN, restrictive networks and live calls.
Windows testing does not validate macOS/Linux/mobile binaries.

## Campaign and real-screen materials

Preview the included public materials locally:

```sh
python -m http.server 8769 --bind 127.0.0.1 --directory site
```

Open `http://127.0.0.1:8769/` for the campaign or `/story/` for the interactive
explainer. The site has no analytics or third-party scripts.

- [Campaign](site/index.html), [playable game](site/demo/index.html),
  [interactive story](site/story/index.html), [MP4](site/story/autoyou-connect-explainer.mp4)
  and [captions](site/story/captions.vtt).
- [Launch kit](docs/launch/LAUNCH_KIT.md), [prepared copy](docs/launch/EXPLAINER_COPY.md),
  [claim audit](docs/launch/CLAIMS_AUDIT.md) and [artwork provenance](docs/launch/ARTWORK.md).
- Actual shared Connect dashboard captures from two isolated Windows profiles.
  The game was fetched through a real peer forward and synthetic chat crossed
  the connection. Edited timing and looped footage are labeled. No WAN/mobile
  benchmark or live voice/video/AI session is depicted.
- [Capture provenance](site/story/assets/provenance.json),
  [opt-in fixture](docs/launch/tools/capture_demo.py) and
  [FFmpeg renderer](docs/launch/tools/render_explainer.py).

## License and project map

[LICENSE](LICENSE) is the complete Apache License 2.0.
[NOTICE](NOTICE), [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) and
[LICENSING](docs/LICENSING.md) explain attribution and distribution scope.
Vendored `dimpl`, dependencies and provider artwork retain their own terms.
Generated conceptual illustration PNGs are outside the code license grant;
AutoYou/OpenStorey marks have separate trademark rights. Other AutoYou products
are not relicensed here. Previously distributed packages retain their terms.

| Directory | Contents |
| --- | --- |
| `apps/` | Desktop tray app, headless CLI and local MCP adapter |
| `crates/` | Wire/auth/session, transports, app forwarding, UI engine and UniFFI |
| `platforms/` | Native packaging, mobile embedding, Chrome and container sources |
| `vendor/dimpl/` | Upstream source, licenses and documented transport patch |
| `scripts/` | Standalone validation, committed-source export and artifact inventory |
| `site/` | Campaign, original demo, artwork and real-screen explainer |
| `docs/` | Protocol, design, security, harnesses, support and release evidence |

[Contributing](CONTRIBUTING.md) | [Protocol](docs/PROTOCOL.md) |
[Design](docs/DESIGN.md) | [Security](docs/SECURITY.md)
