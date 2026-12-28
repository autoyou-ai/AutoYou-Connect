#!/usr/bin/env sh
# Build libautoyou_connect_ffi.so for Android ABIs and generate the Kotlin API.
# Needs: rustup targets aarch64-linux-android armv7-linux-androideabi
# x86_64-linux-android, cargo-ndk, and ANDROID_NDK_HOME.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:-"$here/autoyou-connect/src/main"}
cd "$root"
fail() { echo "Error: $*" >&2; exit 1; }
for tool in cargo rustup python3; do command -v "$tool" >/dev/null || fail "Missing tool: $tool"; done
cargo ndk --version >/dev/null 2>&1 || fail "Run: cargo install cargo-ndk --locked"
[ -d "${ANDROID_NDK_HOME:-}" ] || fail "Set ANDROID_NDK_HOME to your NDK folder"
installed=$(rustup target list --installed)
for target in aarch64-linux-android armv7-linux-androideabi x86_64-linux-android; do
    echo "$installed" | grep -qx "$target" || fail "Run: rustup target add $target"
done
# Follow CARGO_TARGET_DIR and .cargo/config.toml instead of assuming ./target.
target_dir=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$out/jniLibs" \
    build --release --locked -p autoyou-connect-ffi
# UniFFI reads the host library's symbol table. Keep the packaged ABIs stripped.
CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --locked -p autoyou-connect-ffi --features bindgen
case "$(uname -s)" in
    Darwin) lib="$target_dir/release/libautoyou_connect_ffi.dylib" ;;
    MINGW*|MSYS*|CYGWIN*) lib="$target_dir/release/autoyou_connect_ffi.dll" ;;
    *) lib="$target_dir/release/libautoyou_connect_ffi.so" ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$target_dir/release/autoyou-connect-bindgen" "$lib" "$tmp" "$here/uniffi.toml"
mkdir -p "$out/kotlin"
cp -R "$tmp/uniffi" "$out/kotlin/"
mkdir -p "$out/assets/autoyou-connect/licenses/dimpl"
for legal_file in LICENSE NOTICE THIRD-PARTY-NOTICES.md; do
    cp "$root/$legal_file" "$out/assets/autoyou-connect/$legal_file"
done
cp "$root/vendor/dimpl/LICENSE-MIT.txt" "$root/vendor/dimpl/LICENSE-APACHE.txt" "$out/assets/autoyou-connect/licenses/dimpl/"
cp "$root/docs/launch/dependencies.json" "$out/assets/autoyou-connect/licenses/dependencies.json"
cp "$root/licenses/cargo-notices.zip" "$out/assets/autoyou-connect/licenses/cargo-notices.zip"
echo "jniLibs and Kotlin bindings written under $out"
