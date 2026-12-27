#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Opt-in. Never inject input into the caller's display.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v Xvfb >/dev/null
command -v xauth >/dev/null
root=$(mktemp -d "${AUTOYOU_TEST_ROOT:-${TMPDIR:-/tmp}}/connect-xvfb.XXXXXXXX")
export AUTOYOU_TEST_ROOT="$root"
unset WAYLAND_DISPLAY
export XDG_SESSION_TYPE=x11
export XDG_CONFIG_HOME="$root/config" XDG_DATA_HOME="$root/data" XDG_CACHE_HOME="$root/cache"
cargo test --locked -p autoyou-connect-desktop --no-run
xvfb-run --auto-servernum --server-num=99 --error-file="$root/xvfb.log" \
    --server-args="-screen 0 640x480x24 -nolisten tcp" bash -euc '
      export AUTOYOU_TEST_DISPLAY=$DISPLAY
      touch "$AUTOYOU_TEST_ROOT/private-xvfb"
      cargo test --locked -p autoyou-connect-desktop private_display_round_trip -- --ignored
    '
test -s "$root/received.jpg"
echo "Received synthetic desktop frame in $root/received.jpg"
