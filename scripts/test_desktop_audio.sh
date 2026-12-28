#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run a private PulseAudio instance without hardware modules or network listeners.
set -euo pipefail
cd "$(dirname "$0")/.."
need() {
    command -v "$1" >/dev/null || { echo "Missing $1. On Ubuntu run: sudo apt-get install $2" >&2; exit 1; }
}
need pulseaudio pulseaudio
need pactl pulseaudio-utils
need cargo rustup
root=$(mktemp -d "${AUTOYOU_TEST_ROOT:-${TMPDIR:-/tmp}}/connect-audio.XXXXXXXX")
export AUTOYOU_TEST_ROOT=$root XDG_RUNTIME_DIR=$root/run XDG_CONFIG_HOME=$root/config
export PULSE_RUNTIME_PATH=$root/run/pulse PULSE_STATE_PATH=$root/pulse-state
export PULSE_COOKIE=$root/cookie PULSE_SERVER="unix:$root/run/pulse/native"
mkdir -p -m 700 "$PULSE_RUNTIME_PATH" "$PULSE_STATE_PATH" "$XDG_CONFIG_HOME"
pulseaudio -n --daemonize=no --use-pid-file=no --disallow-exit --exit-idle-time=-1 \
    --disable-shm --load="module-native-protocol-unix socket=$PULSE_RUNTIME_PATH/native auth-cookie=$PULSE_COOKIE" \
    --load="module-null-sink sink_name=synthetic rate=48000 channels=2" > "$root/pulse.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for i in {1..100}; do
    kill -0 "$pid" || { cat "$root/pulse.log"; exit 1; }
    if [ -S "$PULSE_RUNTIME_PATH/native" ] && pactl info >/dev/null 2>&1; then break; fi
    sleep 0.05
done
test "$(pactl get-default-sink)" = synthetic
test "$(pactl get-default-source)" = synthetic.monitor
cargo test --locked -p autoyou-connect-desktop private_audio_round_trip -- --ignored | tee "$root/test.log"
grep -q "test result: ok. 1 passed" "$root/test.log" || { echo "The sound test did not run." >&2; exit 1; }
