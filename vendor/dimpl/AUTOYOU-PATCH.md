# dimpl 0.9.0, patched for post-quantum DTLS 1.3

This is [dimpl](https://github.com/algesten/dimpl) 0.9.0 from crates.io (MIT OR
Apache-2.0; the licenses are kept beside this file), used by AutoYou Connect
through `[patch.crates-io]` in `AutoYou-Connect/Cargo.toml`. Upstream 0.9.0 is
the newest release and only offers X25519, P-256 and P-384, so Connect's
WebRTC links used classical key exchange even with peers that offer more.

The patch adds the hybrid group **X25519MLKEM768** (draft-ietf-tls-ecdhe-mlkem,
IANA 0x11EC) to DTLS 1.3 in the RustCrypto provider, using RustCrypto
`ml-kem` 0.3.8 (FIPS 203) with `x25519-dalek`. The hybrid is at least as strong
as X25519 alone. `ml-kem` has not been independently audited; X25519 still
protects the session if ML-KEM were broken. `autoyou-dimpl.patch` is the exact
diff against the crates.io source; re-apply it, or drop it, when upgrading.
Upstream files that only matter for developing dimpl itself (CI, editor and
agent settings, `Cargo.lock`) are left out.

## Server integration profile controls (2026-12-15)

The patch also exposes a bounded, duplicate-free SRTP profile list and recognizes
the existing RFC 5764 SHA1-32 profile. The default list remains unchanged: AES-256
GCM, AES-128 GCM and SHA1-80. SHA1-32 requires explicit selection. Both DTLS
versions advertise the configured list, select only an allowed profile, and
reject an unadvertised or multiple-profile server selection. This adds negotiation
controls and key-length metadata; SRTP/SRTCP encryption, authentication and replay
protection stay in the existing community media implementation.

The registry archive SHA-256 is
`b2c7b707106416bb46237cf25b702975015079fc5fa8791232b639bc4619c2de`.
Its runtime source matches upstream commit
`c17b3b8b971b6eb2ecf7284f5dc0ecb86680ac4d`, tree
`013cb7247f2bd66ad284f1abda98ba088ee7012c`. The release archive contains an
`AGENTS.md` difference outside the vendored/runtime input set; no instructions
from that development file are adopted. The commit is unsigned. Recorded hashes
and executable compatibility checks do not constitute an independent cryptographic
audit.

## What changed

- `types.rs`: `NamedGroup::X25519MLKEM768`, listed first in `supported()`;
  `is_post_quantum_hybrid()`.
- `crypto/provider.rs`: `SupportedKxGroup::server_exchange`, the server side of
  a (D)TLS 1.3 exchange. The default keeps Diffie-Hellman behaviour; a KEM
  group overrides it because the server's share is a ciphertext made from the
  client's share.
- `crypto/rust_crypto/kx_group.rs`: the X25519MLKEM768 group, first in
  preference order. Client share = ML-KEM-768 encapsulation key (1184) ||
  X25519 (32); server share = ciphertext (1088) || X25519 (32); secret =
  ML-KEM key (32) || X25519 secret (32). Wrong lengths, invalid encapsulation
  keys and low-order X25519 points are rejected.
- `crypto/validation/mod.rs`: the provider allow-list includes the hybrid, and
  the key exchange self-check runs client start -> server exchange -> client
  complete, which works for KEMs and Diffie-Hellman alike.
- `dtls13/server.rs`: picks the server's most preferred group among the
  client's key shares; when the client supports the hybrid but sent only a
  classical share, sends one HelloRetryRequest for the hybrid; discards a late
  copy of the first ClientHello after a retry instead of failing; uses
  `server_exchange`.
- `auto.rs`: the auto-sensing first flight is a single datagram, so its key
  share stays classical while `supported_groups` lists the hybrid first. A
  DTLS 1.3 server that ranks the hybrid higher (dimpl, OpenSSL) asks for it;
  the second ClientHello is fragmented normally.
- DTLS 1.2 (`dtls12/*`, `config.rs`) never selects the hybrid for ECDHE.
- Group lists sized to `NamedGroup::supported()` instead of a fixed 4.
- `Dtls::negotiated_kx_group()` reports the agreed group (DTLS 1.3 from the
  ServerHello, DTLS 1.2 from the ServerKeyExchange).

## Verified (2026-12-13, macOS arm64)

- dimpl unit tests with `--no-default-features --features rust-crypto`: 311
  passed, including the four hybrid tests (the C interop dev-dependencies
  OpenSSL/wolfSSL were left out of that run).
- AutoYou Connect `cargo test --workspace`: 89 passed; Connect to Connect agrees
  X25519MLKEM768 in auto and strict DTLS 1.3 modes and over every pairing mode.
- Interop, data channel opened and echoed both ways:

  | Peer | DTLS | Group |
  |---|---|---|
  | aiortc 1.17.2 + cryptography 51.0.1 (OpenSSL 4.1.1), either role | 1.3 | X25519MLKEM768 |
  | libwebrtc M150 (webrtc-sdk 150.7871.04) with `WebRTC-EnableDtlsPqc` | 1.3 | X25519MLKEM768 |
  | libwebrtc M150 without the trial | 1.3 | X25519 |
  | Chromium 156 | 1.3 | X25519MLKEM768 |
  | aiortc + cryptography 50 (DTLS 1.2 only) | 1.2 | X25519 |
