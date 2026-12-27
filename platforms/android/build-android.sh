#!/usr/bin/env sh
# Build libautoyou_connect_ffi.so for Android ABIs and generate the Kotlin API.
# Needs: rustup targets aarch64-linux-android armv7-linux-androideabi
# x86_64-linux-android, cargo-ndk, and ANDROID_NDK_HOME.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:-"$here/autoyou-connect/src/main"}
cd "$root"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$out/jniLibs" \
    build --release --locked -p autoyou-connect-ffi
# Bindings are generated from a host build of the same crate.
cargo build --release --locked -p autoyou-connect-ffi --features bindgen
case "$(uname -s)" in
    Darwin) lib=target/release/libautoyou_connect_ffi.dylib ;;
    MINGW*|MSYS*|CYGWIN*) lib=target/release/autoyou_connect_ffi.dll ;;
    *) lib=target/release/libautoyou_connect_ffi.so ;;
esac
tmp=$(mktemp -d)
target/release/autoyou-connect-bindgen "$lib" "$tmp"
mkdir -p "$out/kotlin"
cp -R "$tmp/uniffi" "$out/kotlin/"
mkdir -p "$out/assets/autoyou-connect/licenses/dimpl"
for legal_file in LICENSE NOTICE THIRD-PARTY-NOTICES.md; do
    cp "$root/$legal_file" "$out/assets/autoyou-connect/$legal_file"
done
cp "$root/vendor/dimpl/LICENSE-MIT.txt" "$root/vendor/dimpl/LICENSE-APACHE.txt" "$out/assets/autoyou-connect/licenses/dimpl/"
cp "$root/docs/launch/dependencies.json" "$out/assets/autoyou-connect/licenses/dependencies.json"
echo "jniLibs and Kotlin bindings written under $out"
