#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -efu
umask 077
die() { echo "$1" >&2; exit 1; }
config=$(mktemp /tmp/relay-XXXXXXXX)
test -r /tls/chain.pem && test -r /tls/key.pem || die 'Mount a readable certificate chain and key.'
count=0
{
    echo 'enable_relay = true'
    echo 'enable_metrics = false'
    echo 'enable_quic_addr_discovery = false'
    echo 'http_bind_addr = "127.0.0.1:8080"'
    echo 'access.allowlist = ['
    for id in ${RELAY_DEVICE_IDS:-}; do
        case "$id" in *[!a-f0-9A-F]*) die 'Use space-separated Connect device IDs.' ;; esac
        test "${#id}" -eq 64 || die 'Each Connect device ID must have 64 hexadecimal characters.'
        printf '  "%s",\n' "$id"
        count=$((count + 1))
    done
    test "$count" -gt 0 || die 'Set RELAY_DEVICE_IDS to the devices allowed to connect.'
    echo ']'
    echo '[tls]'
    echo 'https_bind_addr = "0.0.0.0:8443"'
    echo 'cert_mode = "Manual"'
    echo 'manual_cert_path = "/tls/chain.pem"'
    echo 'manual_key_path = "/tls/key.pem"'
} >"$config"
exec iroh-relay --config-path "$config"
