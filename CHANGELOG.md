# Changelog

AutoYou Connect tracks the AutoYou release train (`81.9.x`) so compatible client,
desktop, and server releases share the same version prefix. Detailed release notes
for each published version live under `docs/releases/`.

## 81.9.8

See [docs/releases/81.9.8.md](docs/releases/81.9.8.md).

- Security hardening across the local dashboard, WebRTC/pairing/file stream bounds,
  peer-supplied ICE filtering, IPv6/loopback TLS checks, CI release workflows,
  iOS/Android shells, Chrome extension, and Windows packaging.
- Dependency advisory updates and automated upstream patch verification for vendored `dimpl`.
- Windows CLI stack-sizing, reserved filename sanitization, and test-harness fixes.
- Conversations with an AutoYou server no longer show Voice and Video call buttons,
  because the link to a server carries data only and no server answers Connect's
  call signalling. Peer Links to another Connect app still call. Voice messages
  reach servers as before.

## 81.9.7

See [docs/releases/81.9.7.md](docs/releases/81.9.7.md).

- Per-pairing web app and internet permissions in Devices, named space members,
  server-compatible voice/image/download wire framing, live CLI revocation and
  agent pausing, and encrypted Auto Pair TOTP delivery.

## 81.9.5

See [docs/releases/81.9.5.md](docs/releases/81.9.5.md).

## 81.9.2

See [docs/releases/81.9.2.md](docs/releases/81.9.2.md).
