# iOS and macOS

## Product names and links

The native app in `v2/macos` is **AutoYou.app**. The standalone Rust app in
`apps/autoyou-connect-desktop` is **AutoYou Connect.app**, bundle ID
`me.autoyou.connect`. State lives under `~/Library/Application Support/me.autoyou.connect`,
separate from native AutoYou and the old Python app. Existing AutoYou Store
identifiers and legacy history locations stay unchanged for upgrade continuity.

AutoYou handles `autoyou://`. Rust Connect handles **`autoyou-connect://connect`**
and generates invitations with that scheme. Old `autoyou://connect` invitations
can still be pasted into Connect's Join box; installing Connect does not take
AutoYou's scheme. Test clicked links with an installed app, not `cargo tauri dev`.

If `/Applications/AutoYou Connect.app` is already installed with an old native
bundle ID (`com.autoyou.desktop` or `com.autoyou.connect`), install the renamed
native **AutoYou.app** and verify its history/connections before replacing that
old app bundle with Rust Connect. Keep the old Application Support and Keychain
items: AutoYou's import/upgrade paths still use them. The Rust app does not
import or delete them. An initial Rust prototype can reuse an explicitly chosen
state directory through `AUTOYOU_CONNECT_HOME`; no legacy state is moved automatically.

## Build and package on the Mac mini

Two lanes: a direct-download Developer ID DMG (below) and a Mac App Store
edition (see "Mac App Store edition"). Neither has an automatic updater.
Default packages are Apple Silicon, macOS 12+.
Use `--target x86_64-apple-darwin` for an Intel package on an Intel Mac. The
standalone [GitHub release workflow](../../docs/NATIVE_RELEASES.md) qualifies
separate native Apple Silicon and Intel candidates, including Mach-O CPU
identity, CLI protocol tests and desktop UI startup. Its ad-hoc signed downloads
retain `UNOFFICIAL-ADHOC` labels and are not notarized.
Use `--target universal-apple-darwin` for an Intel + Apple Silicon package after
installing both Rust targets and testing both architectures.

```sh
xcode-select --install  # full Xcode is required for the XCFramework below
# Optional: cargo install tauri-cli --version 2.12.6 --locked
# (package-macos.sh also includes a built-in native .app bundle assembler when cargo-tauri is absent)
cd AutoYou-Connect
python3 scripts/validate.py
cargo build --release --locked -p autoyou-connect-cli
python3 scripts/smoke_binary.py --binary target/release/autoyou-connect
# Local ad-hoc signed .app + .dmg smoke test without Apple credentials:
platforms/apple/package-macos.sh --unsigned-dev --output /tmp/ayc-macos-smoke
# Production Developer ID signing + Apple notarization + stapled DMG:
security find-identity -v -p codesigning
export APPLE_SIGNING_IDENTITY="Developer ID Application: Your Company (TEAMID)"
platforms/apple/package-macos.sh --check
platforms/apple/package-macos.sh
# Optional universal build:
# rustup target add aarch64-apple-darwin x86_64-apple-darwin
# platforms/apple/package-macos.sh --target universal-apple-darwin
```

Mach-O binaries, the app bundle and the DMG must be built and run on macOS.
Linux shell syntax checks do not establish a successful Apple build. For a
local acceptance run, set `AUTOYOU_TEST_ROOT="$(mktemp -d)"` before launching
the generated app so its state stays separate from an installed copy.

The script checks the certificate, toolchain and `AutoYouNotary` keychain profile
before building. Override the profile with `--notary-profile NAME`. Credentials
stay in the Keychain; no App Store Connect API key is needed. It sets `CI=true`
for SSH builds, signs the app, notarizes and staples it, then copies that stapled
app into a signed DMG and notarizes/staples the DMG. It checks both artifacts with
`codesign`, `spctl` and `stapler` and writes SHA-256 sidecars for the DMG and ZIP.
The output is under ignored `platforms/apple/dist/`. A failed check stops the
script before a release artifact is copied to that directory.

Release workload: `rust-connect-macos`, owned by `mac-mini-m4` / `macos-native`.
Artifact: `rust-connect-macos`, direct download only. Stage the exact tested DMG
through `autoyou-dev`; publication is a separate approved operation. The website
route is `/download.php?id=rust-connect-macos`, separate from native AutoYou.

## Mac App Store edition

`package-macos.sh --app-store --build-number N` builds the same app for the
Mac App Store, as bundle ID `me.autoyou.connect` (App ID "AutoYou Connect
Rust" in the developer account). It uses
`apps/autoyou-connect-desktop/entitlements.appstore.plist` (App Sandbox,
network client and server, camera, microphone, Bluetooth, user-selected files
and Downloads), adds `PrivacyInfo.xcprivacy`, sets `CFBundleVersion` to the
build number, and writes `ITSAppUsesNonExemptEncryption` +
`ITSEncryptionExportComplianceCode` when `AUTOYOU_EXPORT_COMPLIANCE_CODE` is
set (otherwise omits both keys so App Store Connect accepts the upload and
collects export compliance answers in the portal).

At run time the app detects the sandbox (`APP_SANDBOX_CONTAINER_ID`) and leaves
out what a sandboxed Store app may not do: the "Start when I sign in" login
item (LaunchAgent), the single-instance socket in `/tmp` (macOS already keeps
one instance), and the Cloud Pair account sign-in. State lives in the app's
container, `~/Library/Containers/me.autoyou.connect`.

```sh
# Sandboxed, ad-hoc signed test build plus an .xcarchive for Xcode:
platforms/apple/package-macos.sh --app-store --unsigned-dev --build-number 1 --output /tmp/ayc-store
# Signed installer package for upload (Apple Distribution and Mac Installer
# Distribution certificates in the keychain, plus a Mac App Store profile):
platforms/apple/package-macos.sh --app-store --build-number 2 \
    --provisioning-profile ~/Downloads/AutoYou_Connect_Mac_App_Store.provisionprofile
```

Without the certificates on this Mac, open the `.xcarchive` in Xcode
Organizer (or run `xcodebuild -exportArchive -allowProvisioningUpdates`) with
the team's Apple ID signed in to Xcode. Xcode can sign with cloud-managed
certificates and upload. Upload a signed `.pkg` with Transporter. Every upload
needs a new build number.

Store screenshots (2880×1800, demo devices on loopback only) are in
`platforms/apple/store-screenshots/`.

## Hands-on acceptance tests

Record the revision, package hash, Mac model/architecture and macOS version.
The following require a real installed, signed app and physical devices.

- **Calls first:** Call and Answer open the token-protected local browser
  dashboard. Confirm camera/microphone permission handling, two-way sound/video,
  screen sharing and permission-denied recovery in the chosen browser. Test
  Safari and Chromium separately; a startup receipt does not qualify devices.
- **Links and coexistence:** install AutoYou.app and AutoYou Connect.app together.
  Open a new Connect invitation in Safari or Messages; only Connect should show
  the join preview. Open an AutoYou link and verify AutoYou handles it. Paste an
  old `autoyou://connect` invitation into Connect. Confirm no silent join.
- **Network permission:** allow Local Network and test direct connections. Repeat
  after denying it and verify relay fallback still connects.
- **Menu bar:** check the icon on Retina and non-Retina displays, Invite, Join,
  status and Quit. Close the window and confirm connections stay alive. Click
  the Dock icon to reopen it. Verify Start when I sign in after reboot, including
  disabling it again. Check message/call notifications with the window hidden.
- **Mac and Windows:** invite in both directions using Invite, Link, Password and
  Password + authenticator code. Test chat, voice and video in both directions.
  Share a web app both ways (`python3 -m http.server 8099` is enough on the Mac).
  Test a three-device space and reconnection after the Mac sleeps and wakes.
- **Fresh install:** download the staged DMG through Safari, drag it to
  Applications and launch. Check Gatekeeper accepts the notarized app with only
  the normal internet-download confirmation. Repeat on Intel for universal
  releases. Verify `codesign --verify --deep --strict`, `spctl --assess --type
  execute --verbose=2` (Notarized Developer ID), and `xcrun stapler validate`.
- **Swift embedding:** run `platforms/apple/build-xcframework.sh`, then
  `swift build --package-path platforms/apple/AutoYouConnect`. Exercise it from
  an iOS device and simulator before claiming mobile support.

## Mobile and embedding

`build-xcframework.sh` (run on a Mac) builds the static library for iOS
devices, the iOS simulator and macOS, wraps it in
`AutoYouConnectFFI.xcframework`, and generates the Swift API as a Swift
package (`AutoYouConnect`).

```swift
import AutoYouConnect

let node = try await startNode(config: NodeConfig(stateDir: support.path, name: "iPhone",
                                                  network: "public", port: 0, accept: true))
let session = try await node.join(link: link, password: nil, totp: nil)
try await session.sendChat(text: "hi")
let url = try await session.forward(service: "web", listen: "127.0.0.1:0")   // WKWebView
while let event = await session.nextEvent() { /* chat, call, media, closed */ }
```

* Register `autoyou-connect` in the embedding app's URL types and pass
  `autoyou-connect://connect` invitations to `node.join` (or `app.call(command: "join", ...)`).
* To embed the shared UI in your own iOS app,
  embed [`ConnectWebView.swift`](ConnectWebView.swift) — it boots
  `AppEngine.startLocalUi()` on `127.0.0.1:0` and renders the full UI inside a
  camera/microphone/file-upload-capable `WKWebView`.
  Supply the host app, URL registration, usage descriptions, entitlements,
  lifecycle integration and signing. This shell is not a standalone signed IPA.
* Voice/video: WebRTC (or AVFoundation + VideoToolbox) captures and plays;
  `sendCallEvent` carries the offer/answer, `sendMedia` carries encoded frames.
* macOS desktop hosting can also use the `autoyou-connect` CLI and dashboard.
* Store `identity.key` under Application Support and seal it with the Keychain
  in the app layer.

Status: workspace tests pass on Apple Silicon. Signed installation, physical-device
calls, sleep/reconnect and the generated Swift package still need the checks above.
