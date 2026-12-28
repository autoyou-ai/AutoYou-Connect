# AutoYou Connect security model

Treat an invite as a temporary key. Send it privately to a person you trust.
Check each device's permissions before sharing. Expiring an invitation leaves
existing pairings in place. Remove a device to revoke its access.

**Other pairing methods** start each authenticated connection with at most the host's default chat, file and media permissions. In Devices, turn on Web apps for the connection to share services. Internet access also requires Internet permission and an enabled proxy. These grants expire on disconnect. A sender label alone cannot recover a previous grant. The Local Pair host requires one-time owner approval for passwordless offers on a LAN. The native client requires a password outside loopback.

## Regular Connect invitations

| Rule | How Connect meets it |
|---|---|
| Strong device identity | One Ed25519 key per device. Both direct `noq` QUIC (`autoyou-connect-quic`) and Iroh (`autoyou-connect-iroh`) authenticate peers with RFC 7250 TLS 1.3 raw public keys and RFC 5705 exporter binding; WebRTC signs both DTLS fingerprints. |
| No relay trusted for payload | The `autoyou-connect://` link names the host key (any `quic://` hint in the ticket is validated to name the identical host key). Relays and routers carry encrypted transport payloads and may observe connection metadata. Invite-delivery channels receive a bearer enrollment credential: deliver it privately and verify its source. Key pinning does not make an attacker-supplied invite trustworthy. |
| Explicit enrollment | A device pairs only by redeeming a link secret (single-use by default, enforced against both wall-clock and monotonic `Instant` deadlines), plus the password and authenticator code when the host requires them, plus optional operator approval (`Approver`). |
| Per-request authorization | Every frame is checked for the admitted generation, grant expiry and the lane's scope before it is parsed; envelopes also need their message-type scope (input control needs `control` in addition to `media`). |
| Least privilege | Paired devices initially have chat, browser, files, media, peer and Personal Agents scopes. Each agent still needs an explicit grant. `control` (remote input) and `proxy` (internet through the host) are never default; the proxy additionally refuses loopback, private, CGNAT, link-local, NAT64 (`64:ff9b::`), 6to4 (`2002::`), Teredo (`2001:0::`), and discard (`100::`) destinations unless the operator enables LAN access. Only operator-registered services are reachable. |
| Continuous verification | Optional password + code on every session (`--strict`); generations and authorization epochs advance monotonically even across re-pairing and are persisted before use, so a replayed or stale session is rejected; ping keeps liveness and RTT visible. |
| Immediate revocation | Revoking a device or changing its scopes disconnects its live sessions at once; rotating the link secret retires every shared link. |
| Bounded resources & key hygiene | End-to-end inbound byte permits (`OwnedSemaphorePermit` held until application dequeue), pre-admission frame/size budgets, per-lane payload limits checked before allocation, bounded reordering with FIFO tombstones, credit flow control, attempt limiting with exponential lockout, `Zeroizing` buffers on seeds/passwords/PBKDF2 keys, trusted-origin-only loopback CORS, and strict Tauri WebView CSP. |

## Mapping to AutoYou security modes and tiers

| Connect mode | AutoYou security mode | Notes |
|---|---|---|
| `invite` (default) | `normal` | Single-use, 10-minute link secret; key pinned afterwards. |
| `link` | `normal` | Reusable link secret; rotate to revoke. |
| `password` | `secure` | Argon2id (19 MiB, t=2) SCRAM-style mutual proof. |
| `password_totp` | `secure_professional` | Plus RFC 6238 code, replay-protected, rate limited. |

AutoYou's Security Tier A uses CPace because its pairing messages cross
untrusted chat channels. Connect reaches the same guarantee differently: the
password proof is sent only after the host's key (from the link) has been
authenticated on the channel, and it is bound to that channel's exporter, so
a network attacker never sees anything to guess against. The host stores a
verifier. The separate Auto Pair host needs a password for its password exchange. Desktop and iOS builds use the operating system credential service. The Android sample seals the password with an Android Keystore key. New pairing settings files contain no password. An unavailable credential service can prevent saving a password. The authenticator code travels inside the encrypted Auto Pair offer.

## The desktop app and spaces

* **One process, two roles.** The app hosts and joins with the same device
  key. Hosts it joined are reconnected automatically; a host that removed the
  device is never retried (the UI asks for a new invite), and a deliberate
  Disconnect is remembered.
* **Spaces are relayed by their host.** Members' messages go to the host,
  which names the sender itself and forwards to the others; a member cannot
  claim another member's name. Members see each other's names only, never
  each other's keys or addresses, and connect to nobody but the host.
* **Links never act silently.** A clicked `autoyou-connect://connect` link opens the
  Join dialog with a preview; joining needs a click. The app registers the
  `autoyou` scheme only when no other app handles it, so it never takes the
  AutoYou app's links.
* **UI surfaces.** In the desktop app the UI talks to the engine over Tauri
  IPC. A separate loopback control port accepts authenticated commands
  from the CLI that owns the same profile. The loopback dashboard binds
  127.0.0.1 only, requires a per-run token kept in the URL fragment, rejects
  non-loopback `Host` headers (DNS rebinding), and sends `no-store`,
  `nosniff`, `no-referrer` and `DENY` framing headers. All user-supplied text
  is inserted as text, never as HTML.
* **Opening URLs.** The desktop app opens only loopback URLs (forwarded apps,
  the Linux call page) in the system browser.

## Shared agents

- Nothing is shared by default, and pairing alone allows no agent. The owner
  picks agents per device. Six security and administration agents can never be
  picked. Removing a device revokes its grants. To accept a previously removed
  agent device, explicitly approve it again, then select the new grants.
- With **Ask me before changes**, every server agent request needs approval,
  including requests that appear to be read-only. Only the local tool-free
  model can answer without that confirmation.
- The owner sees the whole text of a request before approving it. Control and
  text-direction characters are removed first. One approval runs one request once.
- A device can have five requests waiting. Requests are limited to 4000 characters.
- Tickets are signed with a key in `pap-signing.key` (owner-only file mode). A
  changed or unsigned ticket is refused, and five wrong PINs end a ticket.
- Server agents also require a live offer from a connected server. The server
  enforces its own grants. Connect does not ship an inventory of installed agents.
- Local AI is optional. Choose a trusted local Ollama service. Connect talks to
  127.0.0.1 on the owner's chosen port. It accepts local GGUF and Safetensors
  chat models and rejects remote model markers. Before sending text, Connect
  rechecks the installed digest and verifies text completion support.
  The owner controls the runtime and its network access. For offline use,
  disable Ollama cloud features and verify the runtime.
- The model owner controls thinking and streaming. Connect discards separate
  reasoning fields and suppresses leading `<think>` blocks. Only use trusted
  runners that separate reasoning from answer text. Any ordinary answer
  text can be seen by the requester. Streaming makes partial answers visible
  before the request completes. Revoking access prevents further previews
  but cannot retract text already delivered. Each peer preview requires
  a live grant and is scrubbed and size-limited like the final reply.
- Local instructions are stored in `pap.json` in the profile. Models may repeat
  them. Never include passwords, keys or confidential information. An approved
  question goes to the selected model. The owner can read requests. Activity
  may retain short previews. A model's answer may be inaccurate.
- Changing or removing the local model clears its agent grants, pending local
  approvals and outstanding agent tickets that include it. An embedded Connect
  invite has its own lifetime. Remove a paired device separately to end its
  other permissions.

## Finish an Auto Pair exchange

With a password, enter it on the joining device. If the host also
requires a code, use a fresh one. Choose **Make first text** and send
the entire message privately. On the host, paste it and choose **Make
reply**. Send the reply back. On the joining device, paste the reply
and choose **Make second text**. Repeat the exchange with that text,
then paste the final reply and choose **Connect**.

Only select **The other device has no password** when the host was
deliberately set up that way. That flow begins with the second text.
Use **Start over** if you need a new exchange. Keep both devices open
until they connect.

## Check the code on the host

In **Sharing > Who can join**, choose **Link, password and code** for
invite links. For password pairing, open **Ways to connect > More ways
to connect**, choose a method such as Local Pair and select **Password
and 6-digit code**. The two settings use the same authenticator key.
Check the saved mode in each place. Peer Link has a separate key.

1. Choose **Set up authenticator**. Scan the QR code in your own
   authenticator app or enter a private setup key. Keep the QR code and
   key private. Anyone who copies either can generate future codes.
2. Enter the six digits from your app. Choose **Save** if you set up
   the key separately. **Key verified** means the key works. **On and
   verified** means the saved method also requires it for new devices.
3. **Check a code** uses that code. Wait for the next one before
   connecting. **Share a code** lets you copy digits from your
   authenticator for one person joining now. It leaves the code on
   your clipboard. Clear the clipboard after use.
4. **Rotate key** requires a fresh code from each key. Keep your old
   entry until verification succeeds. Canceling setup leaves the
   current key in place. Rotating does not revoke paired devices.

## Use a provider's call settings

In **Settings > Calls**, choose **Import JSON** and paste a provider's
server list or choose a JSON file. Review the number of addresses and
select **Save list**. Checking the format does not check the connection.
New calls use the saved list. Existing calls keep their connection.

Use the server list returned by the provider. Keep the provider's API
key out of Connect. The profile stores the imported list, including
relay credentials, in a separate local file protected by account
permissions. Replace the list before credentials expire. **Remove**
restores your previous settings. A managed file takes precedence.
**This computer only** keeps external call servers off.

## Known limits

* Anyone holding a `link`-mode link can enrol until it is rotated: use
  `password`/`password_totp` or an `Approver` for links that travel widely.
* `identity.key` is a file protected by OS file permissions (owner-only on
  Unix, the user profile on Windows). Sealing it with the OS keystore
  (DPAPI, Keychain, Android Keystore) belongs in the platform adapters.
* `public` mode uses Iroh's public relays to reach peers behind NAT; they
  forward encrypted packets only. Use `direct` or your own relay to avoid them.
* Browser calls and Peer Link can use public discovery servers by default.
  Your choice of invite relay does not change those services. Private call
  credentials stay on the device. A local browser that handles a call needs
  access to them. Keep the dashboard URL and its session token private.
* For sign-in to an AutoYou server on another computer, use a valid HTTPS
  certificate. A separate Local Pair session uses its own password exchange.
  Older desktop clients may check a password over HTTP on the same computer.
  This check creates no login session. It expires after 30 seconds or the
  next request on that connection. The host still verifies the encrypted
  offer and any required authenticator code. The password form is unavailable
  to other computers.
