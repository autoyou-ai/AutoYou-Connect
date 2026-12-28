# AutoYou Connect protocol

Everything below is implemented in `crates/autoyou-connect-wire` and is
byte-compatible with `the server transport`
(protocol 1) unless marked **Connect**.

## 1. The link — **Connect**

```text
autoyou-connect://connect#t=ayc1.<unpadded base64url(JSON ticket)>
```

```json
{ "v": 1,
  "endpoint": "endpoint…",          // Iroh EndpointTicket or quic://<id>@<addrs>
  "security": "invite|link|password|password_totp",
  "secret": "<32-byte redemption secret, base64url>",
  "name": "Studio Mac", "expires_at_ms": 1795598043761,
  "services": ["web"], "quic": "quic://<id>@192.168.1.10:51234", "webrtc": null }
```

The ticket travels in the URL fragment, which browsers never send to a server,
so even an `https://` fallback page for the link sees nothing. Decoders also
accept `autoyou-connect://connect?t=…` (scheme case-insensitive) and the bare `ayc1.`
payload. A client also accepts an AutoYou-Server pairing answer
(`{"version":1,"endpoint_id","ticket","redemption",…}`) in place of a link.

## 2. Frames and lanes

36-byte big-endian header, then the payload:

| bytes | field |
|---|---|
| 0..4 | `AYIR` |
| 4 | wire version `1` |
| 5 | lane |
| 6..8 | reserved, zero |
| 8..16 | session generation |
| 16..24 | stream id |
| 24..32 | sequence (per lane and stream, per direction) |
| 32..36 | payload length (bounded per lane before allocation) |

Lanes: 1 enrollment (16 KiB), 2 control (1 MiB), 3 application, 4 http,
5 server events, 6 websocket, 7 binary (64 KiB each for 4–7), 8 media (64 B
header + 4 MiB), 9 input (16 KiB). Scopes per lane: application → `chat`;
http/events/websocket → `browser`; binary → `files`; media → `media`;
input → `control`.

On **Noq QUIC** (`autoyou-connect-quic`, direct RFC 9000 over `noq`) and **Iroh**
(`autoyou-connect-iroh`) every frame is one unidirectional QUIC stream (priority
`16 - lane priority`) authenticated with RFC 7250 TLS 1.3 Ed25519 raw public
keys and RFC 5705 exporter `EXPORTER-AutoYou-session-v1` /
`autoyou/admission/1`; the receiver reorders per (lane, stream) with bounded
memory and FIFO retired-stream tombstones. Realtime frames (media, input) are
reset with code `2` when they miss their deadline. On **WebRTC** frames are
fragmented directly into 16 KiB messages on the ordered `autoyou` channel;
media/input use the unordered, no-retransmit `autoyou-media` channel with a
`(frame, index, count)` fragment header.

## 3. Enrollment (lane 1, generation 0, stream 0, sequence 0)

ALPNs: `autoyou/pair/1` (first contact) and `autoyou/session/1` (paired).

```text
pair:     → Redeem{secret}
          [← AuthChallenge  → AuthProof]          (password modes, Connect)
          ← Challenge{gen 1, scopes, expiry, capabilities}
          → Confirm{binding}   ← Ready{binding}   (host persisted the grant)
          → SessionContinue                       (Connect; AutoYou hosts close
                                                   here and the peer reconnects)
session:  [← AuthChallenge  → AuthProof]          (if every-session password)
          ← Challenge{gen = floor + 1}            (host persisted the floor first)
          → Confirm{binding}   ← Ready{binding}   → admitted
```

`binding = SHA-256("AutoYou enrollment transcript v1\0" ‖ len-prefixed(exporter,
initiator key, acceptor key, nonce, ALPN ‖ generation ‖ epoch, capabilities ‖
_grant{scopes, expiry}))`. The exporter is the QUIC TLS exporter
(`EXPORTER-AutoYou-session-v1`, context `autoyou/admission/1`) or, on WebRTC,
the fingerprint binding below. A host that sends `server_proof` in the
challenge capabilities binds its password proof into the same transcript.

### Password and authenticator — **Connect**

```text
AuthChallenge{methods, salt(16), kdf{m_kib,t,p}, nonce(32)}
salted = Argon2id(password, salt, kdf);  client_key = HMAC(salted, "Client Key")
stored_key = SHA-256(client_key);        server_key = HMAC(salted, "Server Key")
T = SHA-256("AutoYou Connect password transcript v1\0" ‖ len-prefixed(exporter,
    initiator, acceptor, server nonce, client nonce, salt, kdf, ALPN))
AuthProof{client_nonce, client_proof = client_key ⊕ HMAC(stored_key, T), totp?}
server_proof = HMAC(server_key, T)        → challenge capability "server_proof"
```

The host stores only `salt, kdf, stored_key, server_key`. Authenticator codes
are RFC 6238 (SHA-1, 6 digits, 30 s, ±1 step) and a used step is never
accepted again. Failures return `AuthResult{ok:false, retry_after_ms?}`.

## 4. Envelopes (control/application lanes, stream 0)

The `shared/datachannel_manager.py` JSON envelope:
`{"header":{"message_id","message_type","timestamp",…},"payload":{…}}`.
Connect uses `chat` (`payload.message`), `ping`/`pong` (`nonce`, sender-measured
`rtt_ms`), `voice_call_control` (`call_state`, `mute_state`, `video_state`,
`media_signal` with WebRTC SDP), `http_request`/`http_response`, `error`, and
passes every other type to the application. Header `user_id`/`session_id`
never confer authority.

## 5. Streams — **Connect**

Any non-zero stream id on lanes 3–7 is a byte stream. Client-opened ids are
odd, host-opened even. Each frame payload is one record: `1 Open(JSON)`,
`2 Data(≤48 KiB)`, `3 End`, `4 Abort(reason)`, `5 Credit(u64)`,
`6 Accept(JSON)`. Senders start with a 2 MiB window and wait for `Credit`;
receivers return credit as the application consumes bytes. Service streams
open with `{"kind":"tcp","service":"<name>"}`; in-band WebRTC signaling with
`{"kind":"webrtc-signal"}` (one JSON line each way: offer, answer).

### Bidirectional file & media streams — **Connect**

File, image, video, audio, and voice-note transfers open a `Lane::Binary`
stream (`files` scope) with:

```json
{ "kind": "file-transfer", "transfer_id": "<id>", "filename": "clip.mp4",
  "mime": "video/mp4", "media_kind": "video", "size": 327680,
  "sha256": "<64-char hex>", "caption": "", "from_id": "…",
  "from_name": "Ana", "space": false, "duration_ms": null }
```

The receiver inspects a partial file keyed by the authenticated peer, transfer ID and digest (or an already-verified final file),
hashes any existing partial prefix on disk, and accepts with
`Accept({"ok": true, "offset": <resume_bytes>})`. The sender seeks to `offset`,
streams 64 KiB disk chunks up to 5 GiB without RAM buffering, closes its write
half (`End`), and reads one newline-delimited JSON receipt
(`{"ok": true, "verified": true}`) sent by the receiver only after constant-time
SHA-256 verification and atomic rename from `.part` to final path. Hosted spaces
fan out verified incoming files to other online members with file access.

## 6. Full `AutoYou-Server` WebRTC SCTP client & HTTP proxy

In addition to `autoyou/pair/1` answers, `autoyou-connect-app` speaks the live
`AutoYou-Server` pairing and `DataChannelManager` protocol (`server_client.rs`):

1. **Invite & `/auth`**: accepts `/otp <JSON>`, PBKDF2-HMAC-SHA256 (600,000
   rounds) Fernet-encrypted `/otp <token>` (`salt[16] ‖ 0x80 ‖ ts[8] ‖ iv[16] ‖
   AES-128-CBC ‖ HMAC-SHA256[32]`), or `http(s)://` server URLs; posts
   `SHA-256("{otp}:{password}")` to `POST /auth` and exchanges WebRTC SDP +
   candidates at `POST/GET /signal/{session_id}` for the ordered `"chat"` SCTP
   DataChannel.
2. **SCTP framing (`shared/datachannel_manager.py`)**: JSON envelopes over 1,024 bytes
   split into `chunk` frames (`chunk_id`, `chunk_index`, `total_chunks`,
   `total_size`, full-payload SHA-256 `checksum`, `chunk_data_b64`) with a
   bounded `chunk_ack` window. Connect accepts at most 128 MiB per reassembled message and 256 MiB across incomplete messages. Use file transfers for larger content.
3. **HTTP-via-SCTP secure remote web proxy**: binds a loopback listener
   (`127.0.0.1:<port>`) gated by a per-session random token (`?autoyou_token=`
   exchanged via `303` into an `HttpOnly; SameSite=Lax` cookie, or
   `x-autoyou-proxy-token` / `Bearer` header). Translates HTTP requests into
   `http_request` envelopes (`binary_http: 1`, optional gzip request bodies) and
   streams `http_response`, `http_stream_open`/`http_stream_data`/`http_stream_end`,
   `AYB1` binary body frames (`"AYB1" ‖ kind ‖ id_len ‖ seq_be32 ‖ req_id ‖ bytes`
   with `http_body_ack`), and `http_sse_*` Server-Sent Events.
4. **Server file transfers (`/_autoyou/chat-files/v1`)**: uploads use `limits`,
   `begin`, 4x pipelined 256 KiB `append` chunks, and SHA-256 `finish` before
   emitting a `chat` attachment `file_ref`; incoming server `file_ref`
   attachments are pulled via `read` only when a push has not already delivered the file. The final offset must equal the advertised size. Connect marks a download verified only after matching the supplied SHA-256 digest. Transfer IDs contain 32 lowercase hexadecimal digits and tokens contain 64. Both are wire identifiers. The receiver generates its own storage names.
5. **Web responses** use the server's `X-AutoYou-Binary-HTTP: 1` header for binary streams. Each session has its own localhost name and cookie namespace. Live responses stream until completion or cancellation.
6. **Auto Pair with a code** carries the code in the encrypted offer alongside `sealed_offer` after the password exchange. Update both peers together. A successful offer consumes the pending exchange. Candidate updates retain a separate binding to the established peer.

## Shared agents (Personal Agent Protocol) — **Connect**

A new installation offers no agents. A paired device asks through
`peer_control`. Connect checks the device grant, the sharing policy and
any required approval. A server agent needs a live server that explicitly
listed its name in `shared_agents`. Disconnecting withdraws its offer.
An offline policy alone cannot route a request.

The reserved name `connect_local_model` routes only to the owner's configured
Ollama port on IPv4 loopback. The host chooses a local GGUF or Safetensors
chat model and may supply system instructions. Connect checks the model
digest and capabilities before each run. Each request starts a separate
text conversation with no tools. The owner must approve each remote
question. Peers cannot set the port, model or system message. Local
requests never fall back to a server.

**Owner controls.** A local model can include optional `stream` (boolean)
and `think` (boolean, `"auto"`, or an advertised Ollama effort level).
Omitting them preserves prior behavior. The owner command `pap-local-options`
validates the selected Ollama model and returns only `{thinking, levels}`.
Connect reads Ollama NDJSON through the terminal `done` record, or
llama.cpp chat-completion SSE through `[DONE]`. A broken stream fails the
request. Only a completed answer can enter a conversation.

**Answer previews.** Supply a unique `stream_id` (1-80 ASCII letters, digits,
hyphens or underscores) to `pap-local-test`, `personal-agent` with `op: "ask"`,
or `pap-peer-invoke`. Listen on the local event channel for
`{type:"model-preview", stream_id, thinking, text}`. Each update replaces the
last one. An empty text with `thinking:true` is a status indicator. Discard
previews when the request ends. The command response remains authoritative.
Only the peer request ID and the optional preview flag go on the wire for
correlation. Either side can omit previews. Existing server requests and
automatic direct-chat messages keep their original delivery format.

| Event | Direction | Meaning |
| --- | --- | --- |
| `pap_offline_bind`, `pap_offline_bind_ack` | both | Names the device and currently available agents granted to this peer. Grants nothing. |
| `pap_ticket_redeem` → `pap_ticket_result` | visitor → host | `{request_id, ticket, pin}` → `{paired, allowed_agents}` or `{paired: false, error, message}`. |
| `pap_agent_invoke` → `pap_agent_result` | both | `{request_id, agent_name, prompt, intent, action, approval_id?, preview?}` → `{status_code, body}`. |
| `pap_agent_progress` | answering device to asker | Optional `{request_id, text}` with a scrubbed prefix or an empty thinking indicator. Requires a matching live session and outstanding request. |
| `pap_approval_result` | host → asker | The owner's answer. Send the same request again with `approval_id` to run it. |

A device may use only the agents its owner chose for it, from a ticket or on the
Agents page. An approval covers one exact request and runs once.

**Tickets.** `aypap1.` + base64url of JSON with sorted keys and no spaces. `sig`
is an Ed25519 signature over `AutoYou-PAP-Offline-Ticket-v1\0` followed by that
JSON without `sig`; unknown fields are covered too. `host_ed25519_jwk` holds the
key and `host_fingerprint` is the first 32 hex characters of its SHA-256.
Every reader checks both. `crates/autoyou-connect-wire/src/pap_ticket_vector.txt`
is a ticket written by AutoYou Server that both sides test against. Five wrong
PINs end a ticket.

**To the server.** After connecting, Connect sends `pap_offline_bind` with its
public key inside `voice_call_control`. A server that can run agents for it
answers `pap_offline_bound` with `agent_invoke: true` and its available `shared_agents`. Connect forwards
permitted requests as `pap_agent_invoke` with `on_behalf_of` and
`on_behalf_of_id`. The server applies its own sharing rules to this device as
well, and its owner chooses the device's agents on the AutoYou dashboard.

## 6. WebRTC identity — **Connect**

`binding = SHA-256("AutoYou Connect WebRTC binding v1\0" ‖ len-prefixed(sorted
offer fingerprints) ‖ len-prefixed(sorted answer fingerprints))`. The first
message each way on `autoyou` is `LinkIdentify{endpoint_id, protocol
"pair"|"session", initiator, signature = Ed25519(key, "AutoYou Connect WebRTC
identity v1\0" ‖ binding ‖ initiator ‖ protocol)}`.

## 7. Media

Lane 8, `stream_id = source_id`: the 64-byte `AYMF` header (kind, codec,
keyframe, generation, epoch, source, sequence, timestamp µs, duration µs,
length, width, height, channels) followed by one encoded unit. Opus, H.264,
VP8, PCM16 at 48 kHz.
