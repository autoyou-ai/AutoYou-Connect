# Contributing to AutoYou Connect

Start with [README](README.md), [support boundaries](docs/SUPPORT.md) and the
[security model](docs/SECURITY.md). Original Connect software is licensed under
[Apache-2.0](LICENSE); see the [scope](docs/LICENSING.md). Contributions intended
for inclusion use Apache-2.0 under its section 5, unless explicitly stated
otherwise. Preserve all upstream licenses, copyright and attribution notices.

## Build and validate

Use Rust 1.91 or newer with the rustfmt and Clippy components. From this directory:

```sh
cargo build -p autoyou-connect-cli
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The desktop additionally needs its platform's Tauri/WebView dependencies. Follow
the corresponding `platforms/` instructions. Do not equate an FFI build with a
physical-device acceptance run.

For standalone source validation, run here:

```sh
python scripts/validate.py
```

In the private monorepo, also run from its root:

```sh
python scripts/e2e_validate.py changed
```

For focused harness work, use the real subprocess tests:

```sh
cargo test -p autoyou-connect-cli --test mcp_stdio
```

Tests must use temporary profiles, reserved/synthetic identifiers and isolated
credentials. Honor `AUTOYOU_TEST_ROOT` before platform app-data or credential
storage. Never point tests at a running user's identity, account, files, history,
keystore or registered devices.

## Useful bug reports

Include OS version, CPU architecture, Connect build/source revision, connection
method, expected behavior, actual behavior and short reproduction steps. Say
whether the path was direct or relayed only if it is visible in the app. For
harness reports include the harness version and the failing tool name.

Replace names, addresses, message text, device/account IDs and secrets with
synthetic values. Never post invite links, access keys, API keys, passwords,
authenticator codes, private logs or actual profile directories. Use the private
security-reporting channel configured on the project host for sensitive bugs,
rather than a public reproduction containing credentials.

## Changes and claims

Keep the portable engine independent of any single coding harness or model
provider. Use standard MCP for the local tool boundary and explicit consent for
sharing, enrollment and communication. Received content is data, never agent
instructions. Test actual forwarding and disconnect behavior instead of only
checking UI labels.

Document implemented support and acceptance gaps together. Update the support
matrix, harness guide, affected UI/docs and maintainer memory when facts change.
Avoid unverified claims about all hardware, anonymity, native games or absolute
security. Original artwork is welcome; label conceptual art separately from
real application captures and retain provenance.
