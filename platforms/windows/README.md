# Windows

Windows 10/11 x64 and Windows 11 ARM64 packaging lanes. Run commands from the
Connect root in PowerShell 7 on the matching native Windows architecture.
Signed installation and physical camera/microphone acceptance are separate checks.

## Release Packaging & Authenticode Signing

Use [`package-windows.ps1`](./package-windows.ps1) to build both the native tray desktop app (`autoyou-connect-desktop.exe`) and CLI (`autoyou-connect.exe`), Authenticode-sign every `.exe` (including the NSIS installer), verify signatures via `signtool verify /pa`, package the portable `.zip`, and generate `.sha256` sidecars:

```powershell
# Preflight signing credentials & Windows SDK signtool.exe
powershell -NoProfile -ExecutionPolicy Bypass -File platforms\windows\package-windows.ps1 -PreflightOnly -CertThumbprint $env:AUTOYOU_WIN_CERT_THUMBPRINT

# Signed production build (Windows Cert Store thumbprint)
powershell -NoProfile -ExecutionPolicy Bypass -File platforms\windows\package-windows.ps1 -CertThumbprint $env:AUTOYOU_WIN_CERT_THUMBPRINT -StageWebsiteFiles

# Signed production build (PFX or Azure Artifact Signing)
powershell -NoProfile -ExecutionPolicy Bypass -File platforms\windows\package-windows.ps1 -PfxPath C:\certs\autoyou.pfx -PfxPassword $env:AUTOYOU_WIN_PFX_PASSWORD
powershell -NoProfile -ExecutionPolicy Bypass -File platforms\windows\package-windows.ps1 -ArtifactSigningDlibPath $env:AUTOYOU_WIN_ARTIFACT_SIGNING_DLIB -ArtifactSigningMetadataPath $env:AUTOYOU_WIN_ARTIFACT_SIGNING_METADATA

# Unsigned candidate; public distribution retains the unofficial signing labels
powershell -NoProfile -ExecutionPolicy Bypass -File platforms\windows\package-windows.ps1 -UnsignedDev
```

Artifacts emitted to `platforms/windows/dist/` (and optionally staged into ignored `autoyou-website/files/`):
- `AutoYou-Connect-<version>-Windows-x64-UNOFFICIAL-UNSIGNED-setup.exe` (+ `.sha256`)
- `AutoYou-Connect-<version>-Windows-x64-UNOFFICIAL-UNSIGNED.zip` (+ `.sha256`)

Local `-UnsignedDev` binaries are unofficial and not Authenticode signed. Microsoft signs
Store packages only after Partner Center certification.

The packager selects the native target by default. Use
`-Target aarch64-pc-windows-msvc` for ARM64 or `-Target x86_64-pc-windows-msvc`
for x64 explicitly. ARM64 filenames use `Windows-arm64`. The standalone
[GitHub release workflow](../../docs/NATIVE_RELEASES.md) qualifies both targets,
publishes receipts and attestations, and preserves `UNOFFICIAL-UNSIGNED` labels.
Release builds link the CLI's Visual C++ runtime statically, matching Tauri's
desktop build. Qualification rejects normal or delay-loaded imports of a
separately installed compiler runtime. The GUI still needs WebView2.

## Microsoft Store MSIX

Use the identity, publisher and display name from your own Partner Center registration.
Build the Rust desktop executable first, then package and verify the unsigned
Store upload candidate:

```powershell
cargo build --manifest-path Cargo.toml --release -p autoyou-connect-desktop --features tauri/custom-protocol
powershell -NoProfile -ExecutionPolicy Bypass -File platforms\windows\package-msix.ps1 -IdentityName $IdentityName -Publisher $Publisher -PublisherDisplayName $PublisherDisplayName
```

The packager reads the version from `tauri.conf.json`, checks the Store
identity, unpacks the result to verify the exact desktop executable hash, and
writes a package SBOM and SHA-256 sidecars. Microsoft signs Store packages
after certification. The package declares the WebView2 external dependency;
devices with WebView2 already installed can run the app without a separate
runtime download.

The [AutoYou Connect Store listing](https://partner.microsoft.com/en-us/dashboard/products/9PFX2JVXSH0X/overview)
is separate from AutoYou. Each update must use a higher package version and
pass Partner Center certification. Local packaging verification does not
establish certification or publication.

## Notes

* **Transport & Pairing:** Pure-Rust WebRTC **DTLS 1.3** (`str0m` + `dimpl`, RFC 9147 with DTLS 1.2 auto-sensing), RFC 9000 Noq QUIC, Iroh QUIC, and full Client + Server support for **Telegram Link** (Bot API 10.0), **Local Pair**, **Auto Pair** (`cpace1`/`pake1`), **Cloud Pair** (`app.autoyou.me`), and **Bluetooth Pair** (WinRT BLE GATT).
* **Links:** the app registers `autoyou-connect://` independently from `autoyou://`.
* **Calls:** voice and video run in the app window (WebView2). Windows asks for camera and microphone permission on first use.
* **State:** `%LOCALAPPDATA%\me.autoyou.connect` (or `AUTOYOU_CONNECT_HOME`, overridden by `AUTOYOU_TEST_ROOT` in tests).
  An `AUTOYOU_TEST_ROOT` launch also isolates WebView2 storage and skips the
  production single-instance handoff, so qualification can run beside the installed app.
* **CLI and servers:** `autoyou-connect host --space --share web=3000 --local-pair 0.0.0.0:8001` or `autoyou-connect telegram --target @MyHost_Bot`.
