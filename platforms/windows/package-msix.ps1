# Copyright (c) 2026 OpenStorey LLC. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

[CmdletBinding()]
param(
    [string]$DesktopExe,
    [string]$OutputDir,
    [string]$MakeAppxPath,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.-]{3,50}$')][string]$IdentityName,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Publisher,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PublisherDisplayName,
    [ValidateSet("x64", "arm64")][string]$Architecture = $(if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }),
    [switch]$Build
)

$ErrorActionPreference = "Stop"
$windowsRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$connectRoot = [System.IO.Path]::GetFullPath((Join-Path $windowsRoot "..\.."))
$desktopRoot = Join-Path $connectRoot "apps\autoyou-connect-desktop"
$tauriConfigPath = Join-Path $desktopRoot "tauri.conf.json"
$iconPath = Join-Path $desktopRoot "icons\icon.png"

$targetRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $connectRoot "target" }
if (-not $DesktopExe) { $DesktopExe = Join-Path $targetRoot "release\autoyou-connect-desktop.exe" }
if (-not $OutputDir) { $OutputDir = Join-Path $windowsRoot "dist\msix" }
$DesktopExe = [System.IO.Path]::GetFullPath($DesktopExe)
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)

foreach ($requiredPath in @($tauriConfigPath, $iconPath, (Join-Path $connectRoot "LICENSE"), (Join-Path $connectRoot "NOTICE"), (Join-Path $connectRoot "THIRD-PARTY-NOTICES.md"))) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required Connect Store packaging input is missing: $requiredPath"
    }
}

$tauriConfig = Get-Content -LiteralPath $tauriConfigPath -Raw | ConvertFrom-Json
$versionParts = @(([string]$tauriConfig.version).Split("."))
if ($versionParts.Count -ne 3 -or @($versionParts | Where-Object { $_ -notmatch '^\d+$' }).Count -gt 0) {
    throw "AutoYou Connect version must have three numeric parts: $($tauriConfig.version)"
}
$packageVersion = ($versionParts + "0") -join "."
$packageName = "$IdentityName-v2-$packageVersion-$Architecture.msix"
$packagePath = Join-Path $OutputDir $packageName
if (Test-Path -LiteralPath $packagePath) {
    throw "Refusing to replace an existing Store package: $packagePath"
}

if ($Build) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw "cargo is required for -Build." }
    & cargo build --manifest-path (Join-Path $connectRoot "Cargo.toml") --release --locked -p autoyou-connect-desktop --features tauri/custom-protocol
    if ($LASTEXITCODE -ne 0) { throw "AutoYou Connect desktop build failed with exit code $LASTEXITCODE." }
}
if (-not (Test-Path -LiteralPath $DesktopExe -PathType Leaf)) {
    throw "Build the AutoYou Connect desktop executable first: $DesktopExe"
}

function Resolve-MakeAppx([string]$RequestedPath) {
    if ($RequestedPath) {
        if (-not (Test-Path -LiteralPath $RequestedPath -PathType Leaf)) { throw "makeappx.exe not found: $RequestedPath" }
        return [System.IO.Path]::GetFullPath($RequestedPath)
    }
    $command = Get-Command makeappx.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    foreach ($root in @("${env:ProgramFiles(x86)}\Windows Kits\10\bin", "${env:ProgramFiles}\Windows Kits\10\bin")) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $candidate = Get-ChildItem -LiteralPath $root -Recurse -Filter makeappx.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "\\x64\\" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($candidate) { return $candidate.FullName }
    }
    throw "makeappx.exe not found. Install the Windows SDK."
}

function Write-StoreIcon([string]$Source, [string]$Destination, [int]$Width, [int]$Height) {
    $sourceImage = [System.Drawing.Image]::FromFile($Source)
    $bitmap = [System.Drawing.Bitmap]::new($Width, $Height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.Clear([System.Drawing.Color]::FromArgb(255, 25, 30, 42))
        $graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $padding = [Math]::Max(2, [int]([Math]::Min($Width, $Height) * 0.08))
        $scale = [Math]::Min(($Width - 2 * $padding) / $sourceImage.Width, ($Height - 2 * $padding) / $sourceImage.Height)
        $drawWidth = [int][Math]::Round($sourceImage.Width * $scale)
        $drawHeight = [int][Math]::Round($sourceImage.Height * $scale)
        $x = [int](($Width - $drawWidth) / 2)
        $y = [int](($Height - $drawHeight) / 2)
        $graphics.DrawImage($sourceImage, $x, $y, $drawWidth, $drawHeight)
        $bitmap.Save($Destination, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $graphics.Dispose()
        $bitmap.Dispose()
        $sourceImage.Dispose()
    }
}

$makeAppx = Resolve-MakeAppx $MakeAppxPath
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$stageRoot = Join-Path $env:TEMP ("autoyou-connect-msix-" + [guid]::NewGuid().ToString("N"))
$assetsRoot = Join-Path $stageRoot "Assets"
New-Item -ItemType Directory -Force -Path $assetsRoot | Out-Null
Copy-Item -LiteralPath $DesktopExe -Destination (Join-Path $stageRoot "autoyou-connect-desktop.exe")
foreach ($resource in $tauriConfig.bundle.resources.PSObject.Properties) {
    $source = [System.IO.Path]::GetFullPath((Join-Path $desktopRoot $resource.Name))
    $destination = Join-Path $stageRoot $resource.Value
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
    Copy-Item -LiteralPath $source -Destination $destination
}

Add-Type -AssemblyName System.Drawing
Write-StoreIcon $iconPath (Join-Path $assetsRoot "StoreLogo.png") 50 50
Write-StoreIcon $iconPath (Join-Path $assetsRoot "Square44x44Logo.png") 44 44
Write-StoreIcon $iconPath (Join-Path $assetsRoot "Square150x150Logo.png") 150 150
Write-StoreIcon $iconPath (Join-Path $assetsRoot "Wide310x150Logo.png") 310 150
Write-StoreIcon $iconPath (Join-Path $assetsRoot "SplashScreen.png") 620 300

$manifestPath = Join-Path $stageRoot "AppxManifest.xml"
$manifest = @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
         xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
         xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
         xmlns:win32dependencies="http://schemas.microsoft.com/appx/manifest/externaldependencies"
         IgnorableNamespaces="uap uap10 rescap win32dependencies">
  <Identity Name="$IdentityName" Publisher="$([System.Security.SecurityElement]::Escape($Publisher))" Version="$packageVersion" ProcessorArchitecture="$Architecture" />
  <Properties>
    <DisplayName>AutoYou Connect</DisplayName>
    <PublisherDisplayName>$([System.Security.SecurityElement]::Escape($PublisherDisplayName))</PublisherDisplayName>
    <Logo>Assets\StoreLogo.png</Logo>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.26100.0" />
    <win32dependencies:ExternalDependency Name="Microsoft.WebView2" Publisher="CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" MinVersion="1.1.1.1" Optional="true" />
  </Dependencies>
  <Resources><Resource Language="en-US" /></Resources>
  <Applications>
    <Application Id="AutoYouConnect" Executable="autoyou-connect-desktop.exe" uap10:RuntimeBehavior="packagedClassicApp" uap10:TrustLevel="mediumIL">
      <uap:VisualElements DisplayName="AutoYou Connect" Description="Private connections between your devices" BackgroundColor="#191E2A" Square150x150Logo="Assets\Square150x150Logo.png" Square44x44Logo="Assets\Square44x44Logo.png">
        <uap:DefaultTile Wide310x150Logo="Assets\Wide310x150Logo.png" />
        <uap:SplashScreen Image="Assets\SplashScreen.png" />
      </uap:VisualElements>
      <Extensions>
        <uap:Extension Category="windows.protocol">
          <uap:Protocol Name="autoyou-connect"><uap:DisplayName>AutoYou Connect link</uap:DisplayName></uap:Protocol>
        </uap:Extension>
      </Extensions>
    </Application>
  </Applications>
  <Capabilities>
    <rescap:Capability Name="runFullTrust" />
    <Capability Name="internetClient" />
    <Capability Name="privateNetworkClientServer" />
    <DeviceCapability Name="bluetooth" />
    <DeviceCapability Name="microphone" />
    <DeviceCapability Name="webcam" />
  </Capabilities>
</Package>
"@
[System.IO.File]::WriteAllText($manifestPath, $manifest, [System.Text.UTF8Encoding]::new($false))

$packOutput = & $makeAppx pack /d $stageRoot /p $packagePath /o 2>&1
if ($LASTEXITCODE -ne 0) {
    $packOutput | Select-Object -Last 60 | Out-Host
    throw "makeappx failed to package AutoYou Connect."
}

$unpackRoot = Join-Path $env:TEMP ("autoyou-connect-msix-verify-" + [guid]::NewGuid().ToString("N"))
$unpackOutput = & $makeAppx unpack /p $packagePath /d $unpackRoot 2>&1
if ($LASTEXITCODE -ne 0) {
    $unpackOutput | Select-Object -Last 40 | Out-Host
    throw "makeappx could not unpack the generated AutoYou Connect MSIX."
}
$unpackedManifest = [xml](Get-Content -LiteralPath (Join-Path $unpackRoot "AppxManifest.xml") -Raw)
$identityNode = $unpackedManifest.SelectSingleNode("/*[local-name()='Package']/*[local-name()='Identity']")
$packagedExe = Join-Path $unpackRoot "autoyou-connect-desktop.exe"
if (-not $identityNode -or $identityNode.GetAttribute("Name") -ne $IdentityName -or $identityNode.GetAttribute("Publisher") -ne $Publisher -or $identityNode.GetAttribute("Version") -ne $packageVersion) {
    throw "Packaged Connect identity or version does not match the Store listing."
}
if (-not (Test-Path -LiteralPath $packagedExe -PathType Leaf)) { throw "Packaged Connect desktop executable is missing." }
$sourceHash = (Get-FileHash -LiteralPath $DesktopExe -Algorithm SHA256).Hash
$packageExeHash = (Get-FileHash -LiteralPath $packagedExe -Algorithm SHA256).Hash
if ($sourceHash -ne $packageExeHash) { throw "MSIX desktop executable hash differs from the verified build input." }

$sbomPath = "$packagePath.cdx.json"
$pythonCommand = Get-Command python -ErrorAction SilentlyContinue
$pythonLauncher = Get-Command py -ErrorAction SilentlyContinue
$inventoryScript = Join-Path $connectRoot "scripts\generate_sbom.py"
if ($pythonCommand) {
    & $pythonCommand.Source $inventoryScript --artifact $packagePath --output $sbomPath
} elseif ($pythonLauncher) {
    & $pythonLauncher.Source -3 $inventoryScript --artifact $packagePath --output $sbomPath
} else {
    throw "Python 3.11 or newer is required to generate the Connect artifact inventory."
}
if ($LASTEXITCODE -ne 0) { throw "Connect Store package SBOM generation failed." }
$packageHash = (Get-FileHash -LiteralPath $packagePath -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText("$packagePath.sha256", "$packageHash  $packageName`n", [System.Text.UTF8Encoding]::new($false))
[System.IO.File]::WriteAllText((Join-Path $OutputDir "SHA256SUMS-connect-msix.txt"), "$packageHash *$packageName`n", [System.Text.UTF8Encoding]::new($false))

[PSCustomObject]@{
    Artifact = $packagePath
    Version = $packageVersion
    IdentityName = $IdentityName
    SHA256 = $packageHash
    DesktopExecutableSHA256 = $sourceHash.ToLowerInvariant()
    StoreSigning = "Microsoft Store re-signs MSIX after certification"
    SBOM = $sbomPath
    Validation = "makeappx pack/unpack, package identity/version, and exact executable hash passed"
}
