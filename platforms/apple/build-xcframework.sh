#!/usr/bin/env sh
# Build AutoYouConnectFFI.xcframework (iOS device, iOS simulator, macOS) and
# the Swift API. Run on macOS with Xcode and these rustup targets:
# aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
# aarch64-apple-darwin x86_64-apple-darwin
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:-"$here/AutoYouConnect"}
cd "$root"
fail() { echo "Error: $*" >&2; exit 1; }
for tool in cargo rustup python3; do command -v "$tool" >/dev/null || fail "Missing tool: $tool"; done
[ "$(uname -s)" = Darwin ] || fail "Run on macOS with Xcode installed"
for tool in xcodebuild lipo; do command -v "$tool" >/dev/null || fail "Missing tool: $tool"; done
installed=$(rustup target list --installed)
for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin; do
    echo "$installed" | grep -qx "$target" || fail "Run: rustup target add $target"
done
# Match Package.swift for Rust and the C objects compiled by its dependencies.
# Otherwise rustc and the installed Xcode SDK can choose different minimum OS versions.
export IPHONEOS_DEPLOYMENT_TARGET=15.0
export MACOSX_DEPLOYMENT_TARGET=12.0
# Follow CARGO_TARGET_DIR and .cargo/config.toml instead of assuming ./target.
target_dir=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --release --locked -p autoyou-connect-ffi --target "$target"
done
# UniFFI reads the host library's symbol table. Keep the packaged slices stripped.
CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --locked -p autoyou-connect-ffi --features bindgen
generated=$(mktemp -d)
trap 'rm -rf "$generated"' EXIT
"$target_dir/release/autoyou-connect-bindgen" "$target_dir/release/libautoyou_connect_ffi.dylib" "$generated"
headers="$generated/headers"
mkdir "$headers"
cp "$generated/autoyou_connect_ffiFFI.h" "$headers/"
cp "$generated/autoyou_connect_ffiFFI.modulemap" "$headers/module.modulemap"
# Xcode merges static iOS libraries into one include directory. Give the
# Connect module its own subdirectory so other C modules can coexist.
ios_headers="$generated/ios-headers"
mkdir -p "$ios_headers/autoyou_connect_ffiFFI"
cp "$headers/autoyou_connect_ffiFFI.h" "$headers/module.modulemap" "$ios_headers/autoyou_connect_ffiFFI/"
lib=libautoyou_connect_ffi.a
mkdir -p "$target_dir/ios-sim" "$target_dir/macos"
lipo -create "$target_dir/aarch64-apple-ios-sim/release/$lib" "$target_dir/x86_64-apple-ios/release/$lib" -output "$target_dir/ios-sim/$lib"
lipo -create "$target_dir/aarch64-apple-darwin/release/$lib" "$target_dir/x86_64-apple-darwin/release/$lib" -output "$target_dir/macos/$lib"
rm -rf "$out/AutoYouConnectFFI.xcframework"
mkdir -p "$out/Sources/AutoYouConnect"
xcodebuild -create-xcframework \
    -library "$target_dir/aarch64-apple-ios/release/$lib" -headers "$ios_headers" \
    -library "$target_dir/ios-sim/$lib" -headers "$ios_headers" \
    -library "$target_dir/macos/$lib" -headers "$headers" \
    -output "$out/AutoYouConnectFFI.xcframework"
cp "$generated/autoyou_connect_ffi.swift" "$out/Sources/AutoYouConnect/"
cp "$here/Package.swift" "$out/"
for legal_file in LICENSE NOTICE THIRD-PARTY-NOTICES.md; do
    cp "$root/$legal_file" "$out/$legal_file"
done
mkdir -p "$out/licenses/dimpl"
cp "$root/vendor/dimpl/LICENSE-MIT.txt" "$root/vendor/dimpl/LICENSE-APACHE.txt" "$out/licenses/dimpl/"
cp "$root/docs/launch/dependencies.json" "$out/licenses/dependencies.json"
cp "$root/licenses/cargo-notices.zip" "$out/licenses/cargo-notices.zip"
echo "Swift package written to $out"
