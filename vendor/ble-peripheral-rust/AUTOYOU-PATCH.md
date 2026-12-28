# Bluetooth peripheral on iOS

This directory contains the library sources, original manifest and MIT
license from [ble-peripheral-rust 0.2.0](https://crates.io/crates/ble-peripheral-rust/0.2.0).
The registry archive has SHA-256
`8b7c90f0c7063d14ce00099efedc6b71058ae04e2b66bf61cbd222807777f4f6`.

The only functional change is in `src/peripheral/corebluetooth/mac_utils.rs`.
Link AppKit on macOS only. Both Apple targets keep Foundation, CoreBluetooth
and the system dispatch queue. Trailing whitespace is normalized.
Remove the workspace override when the upstream crate includes this fix.
