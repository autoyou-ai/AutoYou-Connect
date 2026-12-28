#!/usr/bin/env bash
# Developer ID distribution & macOS DMG builder for AutoYou Connect.
# Uses the notarytool keychain profile by default (`AutoYouNotary`), with a
# zero-dependency native `.app` bundle assembler when `cargo-tauri` is absent
# and an optional `--unsigned-dev` mode for local smoke-testing without Apple credentials.
#
# `--app-store` builds the Mac App Store edition instead: App Sandbox
# entitlements, a privacy manifest, the Store Info.plist keys and a build
# number. It writes an `.xcarchive` (for Xcode Organizer or
# `xcodebuild -exportArchive`, which can sign in the cloud) and, when the
# Store certificates and a Mac App Store provisioning profile are available,
# a signed installer `.pkg` ready for upload. With `--unsigned-dev` it signs
# ad hoc, so the sandboxed app can be tested locally.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
target=aarch64-apple-darwin
profile=${AUTOYOU_NOTARY_PROFILE:-AutoYouNotary}
out="$here/dist"
check=false
unsigned_dev=false
force_assemble=false
app_store=false
build_number=${AUTOYOU_BUILD_NUMBER:-}
provisioning_profile=${APPLE_PROVISIONING_PROFILE:-}

fail() { echo "Error: $*" >&2; exit 1; }
usage() {
    echo "Usage: $0 [--check] [--unsigned-dev] [--assemble-app] [--target aarch64-apple-darwin|x86_64-apple-darwin|universal-apple-darwin] [--output DIR] [--notary-profile NAME]"
    echo "       $0 --app-store --build-number N [--provisioning-profile FILE] [--unsigned-dev] [--target ...] [--output DIR]"
}
while (($#)); do
    case "$1" in
        --check) check=true; shift ;;
        --unsigned-dev) unsigned_dev=true; shift ;;
        --assemble-app) force_assemble=true; shift ;;
        --app-store) app_store=true; force_assemble=true; shift ;;
        --target|--output|--notary-profile|--build-number|--provisioning-profile)
            (($# >= 2)) || fail "$1 requires a value"
            case "$1" in
                --target) target=$2 ;;
                --output) out=$2 ;;
                --notary-profile) profile=$2 ;;
                --build-number) build_number=$2 ;;
                --provisioning-profile) provisioning_profile=$2 ;;
            esac
            shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "Unknown argument: $1" ;;
    esac
done
case "$target" in
    aarch64-apple-darwin) arch=arm64; targets=(aarch64-apple-darwin) ;;
    x86_64-apple-darwin) arch=x86_64; targets=(x86_64-apple-darwin) ;;
    universal-apple-darwin) arch=universal; targets=(aarch64-apple-darwin x86_64-apple-darwin) ;;
    *) fail "Unsupported macOS target: $target" ;;
esac
[[ $(uname -s) == Darwin ]] || fail "Run on macOS with Xcode installed"
for tool in cargo rustup codesign ditto hdiutil shasum python3; do
    command -v "$tool" >/dev/null || fail "Missing tool: $tool"
done
if ! $unsigned_dev; then
    for tool in security xcrun spctl; do
        command -v "$tool" >/dev/null || fail "Missing tool: $tool"
    done
fi
if $app_store; then
    [[ $build_number =~ ^[0-9]+(\.[0-9]+){0,2}$ ]] || fail "--app-store needs --build-number N (a new number for every upload)"
fi

has_tauri_cli=false
if ! $force_assemble && cargo tauri --version >/dev/null 2>&1; then
    has_tauri_cli=true
fi

installed=$(rustup target list --installed)
for required in "${targets[@]}"; do
    [[ $'\n'"$installed"$'\n' == *$'\n'"$required"$'\n'* ]] || fail "Install the target: rustup target add $required"
done
if [[ $target == universal-apple-darwin ]] && ! $has_tauri_cli; then
    command -v lipo >/dev/null || fail "Missing tool: lipo"
fi

identity=${APPLE_SIGNING_IDENTITY:-}
store_identity=${APPLE_APPSTORE_IDENTITY:-}
installer_identity=${APPLE_INSTALLER_IDENTITY:-}
team_id=""
if $app_store && ! $unsigned_dev; then
    # Mac App Store signing: an Apple Distribution (or 3rd Party Mac Developer
    # Application) certificate for the app, a Mac Installer Distribution (or
    # 3rd Party Mac Developer Installer) certificate for the package, and a
    # Mac App Store provisioning profile for me.autoyou.connect.
    identities=$(security find-identity -v)
    if [[ -z $store_identity ]]; then
        store_identity=$(sed -n -e 's/.*"\(Apple Distribution: [^"]*\)".*/\1/p' -e 's/.*"\(3rd Party Mac Developer Application: [^"]*\)".*/\1/p' <<<"$identities" | head -n 1)
    fi
    if [[ -z $installer_identity ]]; then
        installer_identity=$(sed -n -e 's/.*"\(Mac Installer Distribution: [^"]*\)".*/\1/p' -e 's/.*"\(3rd Party Mac Developer Installer: [^"]*\)".*/\1/p' <<<"$identities" | head -n 1)
    fi
    missing=()
    [[ -n $store_identity ]] || missing+=("an Apple Distribution certificate")
    [[ -n $installer_identity ]] || missing+=("a Mac Installer Distribution certificate")
    [[ -n $provisioning_profile && -f $provisioning_profile ]] || missing+=("a Mac App Store provisioning profile (--provisioning-profile)")
    if ((${#missing[@]})); then
        joined=$(printf '%s, ' "${missing[@]}")
        fail "Mac App Store signing needs ${joined%, }. Or build with --app-store --unsigned-dev and distribute the .xcarchive from Xcode (cloud signing)."
    fi
    profile_plist=$(security cms -D -i "$provisioning_profile")
    team_id=$(plutil -extract TeamIdentifier.0 raw -o - - <<<"$profile_plist")
    profile_app_id=$(plutil -extract 'Entitlements.com\.apple\.application-identifier' raw -o - - <<<"$profile_plist")
    [[ $profile_app_id == "$team_id.me.autoyou.connect" ]] || fail "The provisioning profile is for $profile_app_id, not $team_id.me.autoyou.connect"
fi
if ! $unsigned_dev && ! $app_store; then
    [[ $identity == 'Developer ID Application: '* ]] || fail "Set APPLE_SIGNING_IDENTITY to your Developer ID Application certificate name"
    security find-identity -v -p codesigning | python3 -c '
import sys
identity = sys.argv[1]
if not any(("\"" + identity + "\"") in line for line in sys.stdin):
    raise SystemExit("The selected Developer ID Application certificate is not valid in the keychain")
' "$identity"
    # Check authentication before spending time on a build. Never print credentials.
    xcrun notarytool history --keychain-profile "$profile" --output-format json >/dev/null
fi

if $check; then
    if $app_store; then
        echo "macOS App Store build preflight passed ($arch, build $build_number)."
    elif $unsigned_dev; then
        echo "macOS unsigned-dev build preflight passed ($arch)."
    else
        echo "macOS signing and notarization preflight passed ($arch)."
    fi
    exit 0
fi

mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$root/apps/autoyou-connect-desktop"

assemble_macos_app() {
    local target_dir=$1
    local bundle_dir="$target_dir/$target/release/bundle/macos"
    local app_bundle="$bundle_dir/AutoYou Connect.app"
    local bin_name="autoyou-connect-desktop"

    for rust_target in "${targets[@]}"; do
        cargo build --manifest-path "$root/Cargo.toml" --release --locked --target "$rust_target" -p "$bin_name" --features tauri/custom-protocol
    done

    rm -rf "$app_bundle"
    mkdir -p "$app_bundle/Contents/MacOS" "$app_bundle/Contents/Resources"
    for legal_file in LICENSE NOTICE THIRD-PARTY-NOTICES.md; do
        cp "$root/$legal_file" "$app_bundle/Contents/Resources/$legal_file"
    done
    mkdir -p "$app_bundle/Contents/Resources/licenses/dimpl"
    cp "$root/vendor/dimpl/LICENSE-MIT.txt" "$root/vendor/dimpl/LICENSE-APACHE.txt" "$app_bundle/Contents/Resources/licenses/dimpl/"
    cp "$root/docs/launch/dependencies.json" "$app_bundle/Contents/Resources/licenses/dependencies.json"
    cp "$root/licenses/cargo-notices.zip" "$app_bundle/Contents/Resources/licenses/cargo-notices.zip"
    printf 'APPL????' > "$app_bundle/Contents/PkgInfo"

    if [[ $target == universal-apple-darwin ]]; then
        lipo -create \
            "$target_dir/aarch64-apple-darwin/release/$bin_name" \
            "$target_dir/x86_64-apple-darwin/release/$bin_name" \
            -output "$app_bundle/Contents/MacOS/$bin_name"
    else
        cp "$target_dir/$target/release/$bin_name" "$app_bundle/Contents/MacOS/$bin_name"
    fi
    chmod 0755 "$app_bundle/Contents/MacOS/$bin_name"

    if [[ -f "$root/apps/autoyou-connect-desktop/icons/icon.icns" ]]; then
        cp "$root/apps/autoyou-connect-desktop/icons/icon.icns" "$app_bundle/Contents/Resources/icon.icns"
    fi

    python3 - "$root/apps/autoyou-connect-desktop/tauri.conf.json" \
              "$root/apps/autoyou-connect-desktop/Info.plist" \
              "$app_bundle/Contents/Info.plist" "$bin_name" "$app_store" "$build_number" <<'PY'
import json, os, pathlib, plistlib, sys

conf_path, extra_plist_path, out_plist_path, bin_name, app_store, build_number = sys.argv[1:7]
conf = json.loads(pathlib.Path(conf_path).read_text())
product_name = conf.get("productName", "AutoYou Connect")
version = conf["version"]
identifier = conf.get("identifier", "me.autoyou.connect")
min_ver = conf.get("bundle", {}).get("macOS", {}).get("minimumSystemVersion", "12.0")
schemes = (
    conf.get("plugins", {})
    .get("deep-link", {})
    .get("desktop", {})
    .get("schemes", ["autoyou-connect"])
)

plist = {
    "CFBundleDevelopmentRegion": "en",
    "CFBundleDisplayName": product_name,
    "CFBundleExecutable": bin_name,
    "CFBundleIconFile": "icon.icns",
    "CFBundleIdentifier": identifier,
    "CFBundleInfoDictionaryVersion": "6.0",
    "CFBundleName": product_name,
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": version,
    "CFBundleVersion": version,
    "LSApplicationCategoryType": "public.app-category.utilities",
    "LSMinimumSystemVersion": min_ver,
    "NSHighResolutionCapable": True,
    "NSSupportsAutomaticGraphicsSwitching": True,
    "CFBundleURLTypes": [
        {
            "CFBundleTypeRole": "Editor",
            "CFBundleURLName": identifier,
            "CFBundleURLSchemes": schemes,
        }
    ],
}

extra_file = pathlib.Path(extra_plist_path)
if extra_file.is_file():
    extra = plistlib.loads(extra_file.read_bytes())
    if isinstance(extra, dict):
        plist.update(extra)

if app_store == "true":
    plist["CFBundleVersion"] = build_number
    # When App Store Connect has an approved encryption declaration for this
    # app, set AUTOYOU_EXPORT_COMPLIANCE_CODE so both Info.plist keys are
    # included and uploads skip the Missing Compliance step. Without a code,
    # omit both keys so Apple accepts the upload and collects export
    # compliance answers in App Store Connect.
    export_code = os.environ.get("AUTOYOU_EXPORT_COMPLIANCE_CODE", "").strip()
    if export_code:
        plist["ITSAppUsesNonExemptEncryption"] = True
        plist["ITSEncryptionExportComplianceCode"] = export_code

pathlib.Path(out_plist_path).write_bytes(plistlib.dumps(plist, sort_keys=True))
PY

    if $app_store; then
        cp "$root/apps/autoyou-connect-desktop/PrivacyInfo.xcprivacy" "$app_bundle/Contents/Resources/PrivacyInfo.xcprivacy"
        if [[ -n $provisioning_profile ]]; then
            cp "$provisioning_profile" "$app_bundle/Contents/embedded.provisionprofile"
        fi
    fi
    if command -v xattr >/dev/null 2>&1; then
        xattr -cr "$app_bundle"
    fi
    if $app_store; then
        local store_entitlements="$work/appstore.entitlements"
        cp "$root/apps/autoyou-connect-desktop/entitlements.appstore.plist" "$store_entitlements"
        if [[ -n $team_id ]]; then
            plutil -insert 'com\.apple\.application-identifier' -string "$team_id.me.autoyou.connect" "$store_entitlements"
            plutil -insert 'com\.apple\.developer\.team-identifier' -string "$team_id" "$store_entitlements"
        fi
        if $unsigned_dev; then
            codesign --force --entitlements "$store_entitlements" --sign - "$app_bundle"
        else
            codesign --force --entitlements "$store_entitlements" --sign "$store_identity" "$app_bundle"
        fi
        return
    fi
    local ent_args=()
    if [[ -f "$root/apps/autoyou-connect-desktop/entitlements.plist" ]]; then
        ent_args=(--entitlements "$root/apps/autoyou-connect-desktop/entitlements.plist")
    fi
    if $unsigned_dev; then
        codesign --force --deep "${ent_args[@]}" --sign - "$app_bundle"
    else
        codesign --force --deep --options runtime --timestamp "${ent_args[@]}" --sign "$identity" "$app_bundle"
    fi
}

# Build & sign `.app` bundle via `cargo tauri build` when installed, or native assembler otherwise.
if $has_tauri_cli; then
    (
        unset APPLE_ID APPLE_PASSWORD APPLE_API_KEY APPLE_API_ISSUER APPLE_API_KEY_PATH
        if $unsigned_dev; then
            export CI=true APPLE_SIGNING_IDENTITY="-"
        else
            export CI=true APPLE_SIGNING_IDENTITY="$identity"
        fi
        cargo tauri build --target "$target" --bundles app -- --locked
    )
    target_dir=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
else
    target_dir=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
    assemble_macos_app "$target_dir"
fi

app="$target_dir/$target/release/bundle/macos/AutoYou Connect.app"
[[ -d $app ]] || fail "Build did not produce $app"
if [[ -f "$app/Contents/Info.plist" ]] && command -v plutil >/dev/null 2>&1; then
    plutil -lint "$app/Contents/Info.plist" >/dev/null
fi
codesign --verify --deep --strict "$app"

if $app_store; then
    version=$(python3 -c 'import json; print(json.load(open("tauri.conf.json"))["version"])')
    name="AutoYou-Connect-$version-$build_number-macOS-appstore"
    sandboxed=$(codesign -d --entitlements - --xml "$app" 2>/dev/null | plutil -extract 'com\.apple\.security\.app-sandbox' raw -o - - || true)
    [[ $sandboxed == true ]] || fail "The App Store build is not sandboxed"
    archive="$out/$name.xcarchive"
    rm -rf "$archive"
    mkdir -p "$archive/Products/Applications" "$archive/dSYMs"
    ditto "$app" "$archive/Products/Applications/AutoYou Connect.app"
    python3 - "$archive/Info.plist" "$version" "$build_number" "${store_identity:--}" "$team_id" "$arch" <<'PY'
import datetime, plistlib, sys
path, version, build, identity, team, arch = sys.argv[1:7]
archs = ["arm64", "x86_64"] if arch == "universal" else [arch]
props = {"ApplicationPath": "Applications/AutoYou Connect.app", "CFBundleIdentifier": "me.autoyou.connect",
         "CFBundleShortVersionString": version, "CFBundleVersion": build, "SigningIdentity": identity,
         "Architectures": archs}
if team:
    props["Team"] = team
info = {"ApplicationProperties": props, "ArchiveVersion": 2,
        "CreationDate": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None),
        "Name": "AutoYou Connect", "SchemeName": "AutoYou Connect"}
open(path, "wb").write(plistlib.dumps(info))
PY
    if ! $unsigned_dev; then
        productbuild --component "$app" /Applications --sign "$installer_identity" "$out/$name.pkg"
        pkgutil --check-signature "$out/$name.pkg"
        (cd "$out" && shasum -a 256 "$name.pkg" >"$name.pkg.sha256")
        echo "Signed Mac App Store package: $out/$name.pkg (upload it with Transporter or xcrun altool)"
    else
        ditto -c -k --keepParent "$app" "$out/$name-adhoc.zip"
        echo "Ad-hoc signed, sandboxed test app: $out/$name-adhoc.zip"
    fi
    echo "Archive for Xcode Organizer or xcodebuild -exportArchive: $archive"
    exit 0
fi

notarize() {
    local artifact=$1
    xcrun notarytool submit "$artifact" --keychain-profile "$profile" --wait --output-format json >"$work/notary.json"
    python3 -c '
import json, sys
result = json.load(open(sys.argv[1]))
if result.get("status") != "Accepted":
    sub_id = result.get("id", "")
    hint = f" (submission id: {sub_id})" if sub_id else ""
    raise SystemExit(f"Apple did not accept notarization{hint}; inspect the submission with notarytool log")
' "$work/notary.json"
}

if ! $unsigned_dev; then
    ditto -c -k --keepParent "$app" "$work/app.zip"
    notarize "$work/app.zip"
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    codesign --verify --deep --strict "$app"
    spctl --assess --type execute --verbose=2 "$app"
fi

version=$(python3 -c 'import json; print(json.load(open("tauri.conf.json"))["version"])')
name="AutoYou-Connect-$version-macOS-$arch"
if $unsigned_dev; then
    name="$name-UNOFFICIAL-ADHOC"
fi
mkdir "$work/image"
ditto "$app" "$work/image/AutoYou Connect.app"
ln -s /Applications "$work/image/Applications"
# Create the image after stapling, so its embedded app also works offline.
hdiutil create -volname "AutoYou Connect" -srcfolder "$work/image" -format UDZO "$work/$name.dmg"

if ! $unsigned_dev; then
    codesign --force --sign "$identity" --timestamp "$work/$name.dmg"
    codesign --verify --strict "$work/$name.dmg"
    notarize "$work/$name.dmg"
    xcrun stapler staple "$work/$name.dmg"
    xcrun stapler validate "$work/$name.dmg"
    spctl --assess --type open --context context:primary-signature --verbose=2 "$work/$name.dmg"
fi

ditto -c -k --keepParent "$app" "$out/$name.zip"
cp "$work/$name.dmg" "$out/$name.dmg"
cd "$out"
shasum -a 256 "$name.dmg" >"$name.dmg.sha256"
shasum -a 256 "$name.zip" >"$name.zip.sha256"
if $unsigned_dev; then
    echo "Built and ad-hoc signed local macOS app and DMG: $out/$name.dmg"
else
    echo "Signed, notarized and stapled app and DMG: $out/$name.dmg"
fi
