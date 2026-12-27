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
for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --release --locked -p autoyou-connect-ffi --target "$target"
done
cargo build --release --locked -p autoyou-connect-ffi --features bindgen
generated=$(mktemp -d)
target/release/autoyou-connect-bindgen target/release/libautoyou_connect_ffi.dylib "$generated"
headers=$(mktemp -d)
cp "$generated/autoyou_connect_ffiFFI.h" "$headers/"
cp "$generated/autoyou_connect_ffiFFI.modulemap" "$headers/module.modulemap"
lib=libautoyou_connect_ffi.a
mkdir -p target/ios-sim target/macos
lipo -create target/aarch64-apple-ios-sim/release/$lib target/x86_64-apple-ios/release/$lib -output target/ios-sim/$lib
lipo -create target/aarch64-apple-darwin/release/$lib target/x86_64-apple-darwin/release/$lib -output target/macos/$lib
rm -rf "$out/AutoYouConnectFFI.xcframework"
mkdir -p "$out/Sources/AutoYouConnect"
xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/$lib -headers "$headers" \
    -library target/ios-sim/$lib -headers "$headers" \
    -library target/macos/$lib -headers "$headers" \
    -output "$out/AutoYouConnectFFI.xcframework"
cp "$generated/autoyou_connect_ffi.swift" "$out/Sources/AutoYouConnect/"
cp "$here/Package.swift" "$out/"
for legal_file in LICENSE NOTICE THIRD-PARTY-NOTICES.md; do
    cp "$root/$legal_file" "$out/$legal_file"
done
mkdir -p "$out/licenses/dimpl"
cp "$root/vendor/dimpl/LICENSE-MIT.txt" "$root/vendor/dimpl/LICENSE-APACHE.txt" "$out/licenses/dimpl/"
cp "$root/docs/launch/dependencies.json" "$out/licenses/dependencies.json"
echo "Swift package written to $out"
