# Copyright (c) 2026 OpenStorey LLC. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

<#
.SYNOPSIS
    Build, Authenticode-sign, verify, and package AutoYou Connect for Windows x64 or ARM64.

.DESCRIPTION
    Compiles the pure-Rust AutoYou Connect desktop app (`autoyou-connect-desktop.exe`)
    and CLI (`autoyou-connect.exe`), builds the NSIS Windows installer via `cargo tauri build`,
    Authenticode-signs both binaries and the installer using Windows SDK `signtool.exe`
    (Windows certificate store thumbprint, PFX file, or Azure Artifact Signing dlib),
    verifies every signature with `signtool verify /pa`, builds a portable `.zip`,
    and emits `.sha256` sidecar files for distribution.

    Without a signing identity, `-UnsignedDev` retains the unofficial unsigned
    labels used by qualified public source candidates.

.EXAMPLE
    pwsh platforms/windows/package-windows.ps1 -CertThumbprint $env:AUTOYOU_WIN_CERT_THUMBPRINT
.EXAMPLE
    pwsh platforms/windows/package-windows.ps1 -PfxPath C:\certs\autoyou.pfx -PfxPassword $env:PFX_PW
.EXAMPLE
    pwsh platforms/windows/package-windows.ps1 -PreflightOnly
.EXAMPLE
    pwsh platforms/windows/package-windows.ps1 -UnsignedDev
#>

[CmdletBinding()]
param(
    [ValidateSet("", "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc")]
    [string]$Target = "",
    [string]$OutputDir = "",
    [string]$CertThumbprint = $env:AUTOYOU_WIN_CERT_THUMBPRINT,
    [string]$PfxPath = $env:AUTOYOU_WIN_PFX_PATH,
    [string]$PfxPassword = $env:AUTOYOU_WIN_PFX_PASSWORD,
    [string]$ArtifactSigningDlibPath = $env:AUTOYOU_WIN_ARTIFACT_SIGNING_DLIB,
    [string]$ArtifactSigningMetadataPath = $env:AUTOYOU_WIN_ARTIFACT_SIGNING_METADATA,
    [string]$TimestampUrl = $(if ($env:AUTOYOU_WIN_TIMESTAMP_URL) { $env:AUTOYOU_WIN_TIMESTAMP_URL } else { "https://timestamp.digicert.com" }),
    [string]$Description = "AutoYou Connect",
    [string]$DescriptionUrl = "https://www.autoyou.me/downloads/",
    [switch]$PreflightOnly,
    [switch]$UnsignedDev,
    [switch]$StageWebsiteFiles
)

$ErrorActionPreference = "Stop"

function Write-Step($msg) { Write-Host "[win-pkg] $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "[ok]      $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "[warn]    $msg" -ForegroundColor Yellow }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConnectRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
if ($StageWebsiteFiles) {
    $WebFilesDir = $env:AUTOYOU_CONNECT_WEBSITE_FILES
    if ([string]::IsNullOrWhiteSpace($WebFilesDir) -or -not [IO.Path]::IsPathRooted($WebFilesDir)) {
        throw "Set AUTOYOU_CONNECT_WEBSITE_FILES to an absolute path when using -StageWebsiteFiles."
    }
}
$DesktopDir = Join-Path $ConnectRoot "apps\autoyou-connect-desktop"
$TauriConfPath = Join-Path $DesktopDir "tauri.conf.json"

if (-not (Test-Path -LiteralPath $TauriConfPath)) {
    throw "Missing tauri.conf.json at $TauriConfPath"
}
$TauriConf = Get-Content -LiteralPath $TauriConfPath -Raw | ConvertFrom-Json
$Version = [string]$TauriConf.version
$NativeArchitecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
if (-not $Target) {
    if ($NativeArchitecture -eq "arm64") { $Target = "aarch64-pc-windows-msvc" }
    elseif ($NativeArchitecture -eq "x64") { $Target = "x86_64-pc-windows-msvc" }
    else { throw "Windows packages support x64 and ARM64 only." }
}
$Architecture = if ($Target -eq "aarch64-pc-windows-msvc") { "arm64" } elseif ($Target -eq "x86_64-pc-windows-msvc") { "x64" } else { $NativeArchitecture }
if ($Architecture -notin @("x64", "arm64")) { throw "Windows packages support x64 and ARM64 only." }
$TargetArgs = if ($Target) { @("--target", $Target) } else { @() }
if ([string]::IsNullOrWhiteSpace($Version)) {
    throw "tauri.conf.json is missing version"
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $ScriptDir "dist"
}

function Resolve-SignTool {
    $roots = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "${env:ProgramFiles}\Windows Kits\10\bin"
    ) | Where-Object { $_ -and (Test-Path $_) }
    foreach ($root in $roots) {
        $found = Get-ChildItem -Path $root -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                 Where-Object { $_.FullName -match "x64" } |
                 Sort-Object FullName -Descending | Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "signtool.exe not found. Install the Windows 10/11 SDK."
}

function Resolve-SigningMode {
    if ($UnsignedDev) { return "unsigned-dev" }
    if ($CertThumbprint) {
        $norm = ($CertThumbprint -replace "\s", "").ToUpperInvariant()
        $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue |
            Where-Object { ($_.Thumbprint -replace "\s", "").ToUpperInvariant() -eq $norm -and $_.HasPrivateKey } |
            Select-Object -First 1
        if (-not $cert) {
            throw "Code-signing certificate with private key not found in CurrentUser/My or LocalMachine/My: $CertThumbprint"
        }
        return "thumbprint"
    }
    if ($PfxPath) {
        if (-not (Test-Path -LiteralPath $PfxPath)) { throw "PFX file not found: $PfxPath" }
        return "pfx"
    }
    if ($ArtifactSigningDlibPath -and $ArtifactSigningMetadataPath) {
        if (-not (Test-Path -LiteralPath $ArtifactSigningDlibPath)) { throw "Artifact Signing dlib not found: $ArtifactSigningDlibPath" }
        if (-not (Test-Path -LiteralPath $ArtifactSigningMetadataPath)) { throw "Artifact Signing metadata not found: $ArtifactSigningMetadataPath" }
        return "azure-artifact-signing"
    }
    throw "No Authenticode signing credential configured. Pass -CertThumbprint, -PfxPath, -ArtifactSigningDlibPath, or -UnsignedDev for local dev builds."
}

function Invoke-AuthenticodeSign {
    param(
        [string]$SignTool,
        [string]$Mode,
        [string]$TargetPath
    )
    if ($Mode -eq "unsigned-dev") { return }
    Write-Step "Signing $(Split-Path -Leaf $TargetPath) ($Mode)..."
    $args = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256", "/d", $Description, "/du", $DescriptionUrl)
    $importedThumbprint = $null
    try {
        switch ($Mode) {
            "thumbprint" {
                $args += @("/sha1", ($CertThumbprint -replace "\s", "").ToUpperInvariant())
            }
            "pfx" {
                # Import transiently into CurrentUser\My so the PFX password never appears on signtool's command line.
                $securePw = if ($PfxPassword) { ConvertTo-SecureString $PfxPassword -AsPlainText -Force } else { $null }
                $importParams = @{ FilePath = $PfxPath; CertStoreLocation = "Cert:\CurrentUser\My" }
                if ($securePw) { $importParams.Password = $securePw }
                $cert = Import-PfxCertificate @importParams
                if (-not $cert -or -not $cert.Thumbprint) { throw "Failed to import PFX certificate from $PfxPath" }
                $importedThumbprint = $cert.Thumbprint.ToUpperInvariant()
                $args += @("/sha1", $importedThumbprint)
            }
            "azure-artifact-signing" {
                $args += @("/v", "/dlib", $ArtifactSigningDlibPath, "/dmdf", $ArtifactSigningMetadataPath)
            }
        }
        $args += $TargetPath
        & $SignTool @args
        if ($LASTEXITCODE -ne 0) {
            throw "signtool sign failed for $TargetPath (exit $LASTEXITCODE)"
        }
    } finally {
        if ($importedThumbprint) {
            Remove-Item -LiteralPath "Cert:\CurrentUser\My\$importedThumbprint" -Force -ErrorAction SilentlyContinue
        }
    }
    & $SignTool verify /pa /v $TargetPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "signtool verify /pa failed for $TargetPath (exit $LASTEXITCODE)"
    }
    Write-Ok "Authenticode signature verified: $(Split-Path -Leaf $TargetPath)"
}

function Write-Sha256Sidecar {
    param([string]$FilePath)
    $hash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $leaf = Split-Path -Leaf $FilePath
    $sidecar = "$FilePath.sha256"
    [System.IO.File]::WriteAllText($sidecar, "$hash  $leaf`n", [System.Text.UTF8Encoding]::new($false))
    Write-Ok "SHA-256: $hash  $leaf"
}

# ---------- Preflight ----------
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo not found on PATH."
}
$SigningMode = Resolve-SigningMode
$SignTool = if ($SigningMode -ne "unsigned-dev") { Resolve-SignTool } else { "" }
$HasTauriCli = $false
try {
    & cargo tauri --version 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $HasTauriCli = $true }
} catch { $HasTauriCli = $false }

Write-Step "AutoYou Connect v$Version Windows $Architecture preflight: signing=$SigningMode tauri-cli=$HasTauriCli"
if (-not $HasTauriCli) { throw "Install the Tauri 2 CLI before packaging. A standalone executable is not an installer." }
if ($PreflightOnly) {
    Write-Ok "Windows preflight passed."
    exit 0
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path

# ---------- Build Release Binaries ----------
$ManifestPath = Join-Path $ConnectRoot "Cargo.toml"
Write-Step "Building autoyou-connect CLI (release)..."
$PreviousRustflags = $env:RUSTFLAGS
$PreviousEncodedRustflags = $env:CARGO_ENCODED_RUSTFLAGS
try {
    # An explicit target keeps static CRT flags off host proc-macro builds.
    # Tauri applies the same static CRT policy to the desktop binary.
    if ($PreviousEncodedRustflags) {
        $env:CARGO_ENCODED_RUSTFLAGS = $PreviousEncodedRustflags + [char]31 + "-C" + [char]31 + "target-feature=+crt-static"
    } else {
        $env:RUSTFLAGS = "$PreviousRustflags -C target-feature=+crt-static".Trim()
    }
    & cargo build --manifest-path $ManifestPath --release --locked -p autoyou-connect-cli @TargetArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build -p autoyou-connect-cli failed" }
} finally {
    $env:RUSTFLAGS = $PreviousRustflags
    $env:CARGO_ENCODED_RUSTFLAGS = $PreviousEncodedRustflags
}

Write-Step "Building autoyou-connect-desktop (release)..."
Push-Location $DesktopDir
try {
    & cargo tauri build --no-bundle @TargetArgs -- --locked
    if ($LASTEXITCODE -ne 0) { throw "Tauri desktop build failed." }
} finally {
    Pop-Location
}

$TargetDir = (cargo metadata --manifest-path $ManifestPath --no-deps --format-version 1 | ConvertFrom-Json).target_directory
$ReleaseDir = Join-Path $TargetDir "release"
if ($Target) { $ReleaseDir = Join-Path $TargetDir "$Target\release" }
$DesktopExe = Join-Path $ReleaseDir "autoyou-connect-desktop.exe"
$CliExe = Join-Path $ReleaseDir "autoyou-connect.exe"
if (-not (Test-Path -LiteralPath $DesktopExe)) { throw "Missing desktop binary: $DesktopExe" }
if (-not (Test-Path -LiteralPath $CliExe)) { throw "Missing CLI binary: $CliExe" }

# Sign inner executables before bundling into portable ZIP and NSIS installer!
Invoke-AuthenticodeSign -SignTool $SignTool -Mode $SigningMode -TargetPath $DesktopExe
Invoke-AuthenticodeSign -SignTool $SignTool -Mode $SigningMode -TargetPath $CliExe

# ---------- Portable ZIP ----------
$ArtifactQualifier = if ($SigningMode -eq "unsigned-dev") { "-UNOFFICIAL-UNSIGNED" } else { "" }
$ZipName = "AutoYou-Connect-$Version-Windows-$Architecture$ArtifactQualifier.zip"
$ZipPath = Join-Path $OutputDir $ZipName
$StageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ayc-win-stage-" + [System.Guid]::NewGuid().ToString("N"))
$StageDir = [System.IO.Path]::GetFullPath($StageDir)
$SafeStageParent = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd([char]92, [char]47) + [System.IO.Path]::DirectorySeparatorChar
if (-not $StageDir.StartsWith($SafeStageParent, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Portable staging directory must stay inside the system temporary directory."
}
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
try {
    Copy-Item -LiteralPath $DesktopExe -Destination (Join-Path $StageDir "AutoYou Connect.exe")
    Copy-Item -LiteralPath $CliExe -Destination (Join-Path $StageDir "autoyou-connect.exe")
    $Resources = (Get-Content -LiteralPath (Join-Path $DesktopDir "tauri.conf.json") -Raw | ConvertFrom-Json).bundle.resources
    foreach ($Resource in $Resources.PSObject.Properties) {
        $Source = [System.IO.Path]::GetFullPath((Join-Path $DesktopDir $Resource.Name))
        $Destination = Join-Path $StageDir $Resource.Value
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Destination) | Out-Null
        Copy-Item -LiteralPath $Source -Destination $Destination
    }
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal
    Write-Sha256Sidecar -FilePath $ZipPath
} finally {
    Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Bundle the already built and signed binary without rebuilding it.
$SetupName = "AutoYou-Connect-$Version-Windows-$Architecture$ArtifactQualifier-setup.exe"
$SetupDest = Join-Path $OutputDir $SetupName
    Write-Step "Bundling Windows NSIS installer..."
    $BundleStarted = [DateTime]::UtcNow
    Push-Location $DesktopDir
    try {
        & cargo tauri bundle --bundles nsis --no-binary-patching @TargetArgs
        if ($LASTEXITCODE -ne 0) {
            throw "NSIS bundling failed; refusing stale or renamed-executable fallback."
        }
    } finally {
        Pop-Location
    }
    $NsisDir = Join-Path $ReleaseDir "bundle\nsis"
    $ExpectedSetup = Join-Path $NsisDir "$($TauriConf.productName)_${Version}_${Architecture}-setup.exe"
    $BuiltSetup = Get-Item -LiteralPath $ExpectedSetup -ErrorAction SilentlyContinue
    if ($BuiltSetup -and $BuiltSetup.LastWriteTimeUtc -ge $BundleStarted.AddSeconds(-2)) {
        Copy-Item -LiteralPath $BuiltSetup.FullName -Destination $SetupDest -Force
        Invoke-AuthenticodeSign -SignTool $SignTool -Mode $SigningMode -TargetPath $SetupDest
        Write-Sha256Sidecar -FilePath $SetupDest
    } else {
        throw "NSIS did not generate the expected current-version installer."
    }

if ($StageWebsiteFiles) {
    New-Item -ItemType Directory -Force -Path $WebFilesDir | Out-Null
    foreach ($artifact in @($SetupDest, "$SetupDest.sha256", $ZipPath, "$ZipPath.sha256")) {
        if (Test-Path -LiteralPath $artifact) {
            Copy-Item -LiteralPath $artifact -Destination $WebFilesDir -Force
        }
    }
    Write-Ok "Staged artifacts into $WebFilesDir"
}

Write-Ok "Windows packaging complete: $OutputDir"
if ($SigningMode -eq "unsigned-dev") {
    Write-Warn "Built with -UnsignedDev. Preserve the UNOFFICIAL-UNSIGNED labels; production Authenticode signing is separate."
}
