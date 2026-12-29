# AY/1 pairing links

An AY link carries an invitation or reply in its fragment. Reading the link needs no
web page or account. Making a connection requires a reachable path to the other
device. If a messaging app shows plain text, copy the complete link and paste it in
AutoYou. A web link is an explicit sharing option for a recipient without the app.

## Encoding

The wire format is ASCII, case-sensitive, and at most 131072 bytes. Use precisely
one fragment, with no path, query, credentials, port, percent encoding or padding.

~~~
ay://ACTION#1.ACTION.EXPIRY.NONCE.MODE.KEY.QUIC.IROH.LAN.WEBRTC.PAYLOAD
~~~

The two actions must agree. The literal version is 1. Each dot separates fields.
An absent key or route is the single character `-`. Every other binary field uses
canonical unpadded base64url. Text fields encoded this way contain UTF-8 unless a
narrower character set is specified.

| Field | Required interpretation |
| --- | --- |
| EXPIRY | Ten decimal digits in Unix seconds. Accept only during `now < expiry <= now + 600` and respect any earlier inner expiry. |
| NONCE | 16 bytes, unique per invitation. For an existing randomly generated invitation the first 16 bytes of its SHA-256 digest can give repeated displays the same receipt. |
| MODE | A literal lower-case mode from the table below. |
| KEY | 32-byte host public key, when available. A route requires this field. |
| QUIC | Encoded printable ASCII direct route starting with `quic://`. |
| IROH | Encoded printable ASCII Iroh endpoint ticket beginning with `endpoint`. |
| LAN | Encoded IP address and port. Bracket an IPv6 address. |
| WEBRTC | Encoded HTTPS or WSS signaling endpoint. In-band message exchanges can omit this field. |
| PAYLOAD | Encoded original message of 1 to 65536 bytes. NUL is forbidden. |

Each route decodes to at most 4096 bytes without whitespace or control characters.
An absent hint never authorizes a receiver to infer a host from the sender's text.

| Action | Mode | Inner message |
| --- | --- | --- |
| `p` | `request` | Auto Pair hello or offer for an active messaging exchange |
| `p` | `reply` | Slash command with its original body, including Auto Pair and OTP replies |
| `p` | `live` | Live pairing JSON object |
| `c` | `invite`, `link`, `password` or `password_totp` | Original `ayc1.` Connect ticket |
| `a` | `pap` | Signed `aypap1.` Personal Agent Protocol invitation |
| `l` | `peer` | Encrypted `/peerpair` or `/peerpair_answer` message, LF and `v3.` body |

## Receipt and approval

1. Bound the input before decoding. Reject malformed fields, unsupported versions,
   unknown actions, invalid UTF-8 and expired requests. Treat route and identity
   hints as unverified until the inner protocol authenticates them.
2. Show the requested operation, the claimed identity when available, and the
   applicable access mode. Cancellation must leave the device unpaired. Never
   join, redeem, launch another handler or change a profile on receipt alone.
3. Recheck the deadline at approval and remember accepted nonces through expiry.
   Pass the original bytes to the appropriate inner protocol. Never use fragment
   fields alone to authorize a connection or to select a destination.
4. Preserve the host's authentication, allowed services, agent approval and scope
   checks. The issuer atomically consumes a one-use invitation. A local receipt
   only suppresses repeated openings on that device. Reusable Connect shares keep
   their explicit host policy. Wrapping a message cannot extend its authority.

## Transport and compatibility

With a Connect ticket, a native client can try the direct QUIC endpoint, then the
Iroh route for the same host. The host may advertise both. A client can exchange
Auto Pair messages over an authenticated Connect session or a separate messenger.
WebRTC negotiates its own transport with the remote endpoint. A WebRTC upgrade
inside a Connect session requires that session to exist first.

Accept existing `autoyou://` and `autoyou-connect://` links through their original
validators. The `ay://` handler is shared at the operating system level. A desktop
with both apps installed can let AutoYou handle `ay://` and use `autoyou-connect://`
to deliver a confirmed Connect invitation. Treat all invitation text, QR frames
and fragment contents as private. Omit them from logs, analytics and previews.

## Telegram Link negotiation

The client sends /ayl_ping inside the existing AYL1 framing. The computer advertises
the numeric field ay equal to 1 in /ayl_pong when it accepts request tickets. The
client wraps the original /autopair_hello and /autopair commands separately.
The computer returns reply tickets. Older peers and messages whose wrapper would
exceed eight 3500-character frames use the original command format. An approval
request stops pairing until the owner allows the device.

For one native exchange, the owner selects a previously approved device in Live
connect and offers direct pairing. Only that bot receives the native flag. The
client sends /ayl_route followed by a newline and the lowercase SHA-256 digest of
the complete ASCII request ticket. The response is a one-use Connect invitation
or /ayl_no_route. The client tries the direct QUIC address and then Iroh. The host
accepts only the request bound to the approved bot. Both paths use the same
redemption record and the existing pairing authentication.

The client can use the original Telegram route if no native channel opens.
It must never resend an offer after an uncertain delivery. Native signaling
delivers the WebRTC answer to the existing media session. Browser clients use
the Telegram path. Never launch an operating system handler for an in-band frame.
