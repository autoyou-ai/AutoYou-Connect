# AutoYou Connect: Mac App Store listing draft

## 81.9.1 release notes and review response

What's New: Maintenance and compatibility update for AutoYou Connect 81.9.1.

Use the existing App Review notes below for version 81.9.1. The automated
Guideline 2.4.5 message on the 81.9.0 submission is still in `Waiting for
Review`, not a rejection. Keep `com.apple.security.network.server`: the
Rust app's live QUIC/Iroh UDP, Local Pair TCP, shared-app HTTP/WebSocket,
WebRTC UDP, and authenticated loopback media listeners require incoming
connections. The reviewer reply already explains why the Cocoa API scan does
not see these Rust socket listeners.

The 81.9.1 App Store package is build 3. Attach the validated universal package
to the new 81.9.1 version, include the full listener explanation from App Review
notes below in version review information, and retain the existing privacy,
export-compliance, availability, and age-rating answers.

Release status: 81.9.1 is being prepared and has not yet been submitted. The
81.9.0 submission remains `Waiting for Review`; its automated Guideline 2.4.5
message flags `com.apple.security.network.server` because the Rust binary uses
`tokio`/`quinn`/`iroh`/`hyper`/WebRTC rather than Cocoa `NWListener` APIs. The
five-listener justification was added to App Review Information and replied to
in the submission thread. Remove the pending 81.9.0 version from review before
submitting 81.9.1. The App Store Connect record is `6848445466`, "AutoYou
Connect", bundle ID `me.autoyou.connect`, separate from record `6787168736`,
"AutoYou for Mac", bundle ID `com.autoyou.connect`. Attach build 3 to 81.9.1 and
verify the version-level screenshots and review notes before submitting.

App: the Rust tray app in `apps/autoyou-connect-desktop`, bundle ID
`me.autoyou.connect`, version 81.9.1. App Store Connect record `6848445466`,
separate from record 6787168736 (`com.autoyou.connect`, "AutoYou for Mac").

## Record

- Name: AutoYou Connect (created as record 6848445466 after renaming record
  6787168736 to "AutoYou for Mac")
- Subtitle (29/30): Private links between devices
- Primary category: Utilities. Secondary: Productivity
- Price: Free. No in-app purchases.
- SKU: AUTOYOU-CONNECT-RUST-MACOS
- Primary language: English (U.S.)
- Content rights: does not contain, show or access third-party content
- Copyright: 2026 OpenStorey LLC
- Support URL: https://www.autoyou.me/support/
- Privacy Policy URL: https://www.autoyou.me/privacy/
- Availability: 173 storefronts — all territories except China mainland (China
  now needs a separate security assessment filing) and France (excluded until
  an ANSSI French encryption declaration is filed specifically for
  `me.autoyou.connect`).

## Promotional text (149/170)

Connect your own Macs, PCs and servers directly. Chat, call, send files and
open each other's local web apps over encrypted links. No account needed.

## Description

AutoYou Connect links the devices you own and the people you invite, directly
and privately. It runs in the menu bar, so your connections stay ready when
the window is closed.

INVITE IN SECONDS
- Send an invite link or show its QR code. Each invite link works once and
  expires after 10 minutes.
- Or use one shareable link for a group, and reset it whenever you like.
- Choose what each device may do: chat, web apps, files and media, voice and
  video.

TALK AND SHARE
- Chat with one device or with everyone in a space.
- Make voice and video calls.
- Send files in either direction. Each file is checked when it arrives, so you
  know it is complete and unchanged.

OPEN YOUR LOCAL WEB APPS ANYWHERE
- Share a web app or dashboard that runs on this Mac, such as a local
  development server, and open it from your other devices through the
  encrypted connection, as if it ran locally.

SPACES
- Make this Mac a space: everyone who joins sees who is online and shares one
  group chat and files.

PRIVATE BY DESIGN
- No account and no sign-up.
- Connections are encrypted end to end between your devices.
- Devices connect directly when they can. When a network blocks a direct
  path, a relay server forwards the encrypted traffic and cannot read it. You
  can also use your own relay, or keep connections on your local network.

WORKS WITH
- AutoYou Connect on Mac, Windows and Linux.
- AutoYou server: join it with its invite or its address.

A second device running AutoYou Connect, or an AutoYou server, is needed to
connect.

## Keywords (95/100)

p2p,mesh,file transfer,chat,video call,voice call,share,local,encrypted,invite,LAN,QUIC,devices

## What's New

Maintenance and compatibility update for AutoYou Connect 81.9.1.

## App Review notes

AutoYou Connect links two or more devices directly over end-to-end encrypted
peer-to-peer connections. It requires no account and has no sign-in.

To test:
1. Open AutoYou Connect, enter a device name, and select Get started.
2. Select Invite someone to generate a single-use invite link and QR code
   (valid for 10 minutes). For a link that works more than once, first choose
   A shareable link under Sharing.
3. On a second Mac running this Mac App Store build (or a Windows/Linux device
   running AutoYou Connect, or an AutoYou-Server), select Join a device
   or server and paste the link. Both devices appear under Connections.
4. Open the connection to chat, transfer files (verified by SHA-256 and saved
   to Downloads), open a shared local web app, or place a voice/video call.

Why `com.apple.security.network.server` (Incoming Network Connections) is required:
AutoYou Connect is written in Rust (using `tokio`, `quinn`/`iroh`, `hyper`, and
WebRTC) rather than Cocoa `NWListener`/`CFSocket` APIs, which is why static API
analysis did not detect macOS Cocoa server symbols. The app actively binds
incoming network listeners and cannot operate without
`com.apple.security.network.server`:
1. Direct P2P QUIC / Iroh host server (UDP): Accepts incoming end-to-end
   encrypted peer-to-peer connections from invited devices for chat, SHA-256
   verified file transfers, Spaces group hosting, and shared local web apps.
2. Local Pair LAN listener (TCP): Listens on the local network for direct LAN
   pairing handshakes from nearby Macs, PCs, and phones without requiring any
   cloud account.
3. Shared Web App local tunnel proxy (`127.0.0.1` TCP): Binds local loopback
   HTTP/WebSocket servers so web apps shared by a remote peer open in the
   user's browser at `http://127.0.0.1:<port>`.
4. WebRTC voice and video calls (UDP): Binds local UDP sockets to accept
   incoming ICE/DTLS/SRTP media streams during peer-to-peer calls.
5. Local media and file-streaming bridge (`127.0.0.1` TCP): Binds a
   token-authenticated loopback HTTP server on `127.0.0.1` to stream media
   previews and handle large file uploads/downloads inside the app's native
   WebView.

Other sandbox permissions:
- Camera and microphone: Used only when the user starts or accepts a voice or
  video call.
- Bluetooth: Used only for the optional Bluetooth Pair mode to discover and
  pair nearby devices.
- Local network: Used for direct LAN peer discovery and connections.
- Downloads and user-selected files: Used only when the user sends a file or
  saves a received file.

## App Privacy (nutrition label)

Proposed answer: Data Not Collected. The developer does not receive or store
user data. Messages, calls and files travel between the user's own devices,
encrypted end to end. Relay servers only forward encrypted packets in real
time. The Store build has no account sign-in, analytics or ads. Confirm this
against the privacy policy before publishing.

## Export compliance

The app uses standard encryption (TLS 1.3, QUIC, DTLS) for user data in
transit. `package-macos.sh` omits `ITSAppUsesNonExemptEncryption` until
`AUTOYOU_EXPORT_COMPLIANCE_CODE` is set (Apple rejects `true` with an empty
compliance code). The existing 81.9.0 version's Export Compliance answer was
**Standard encryption algorithms** with **France: No**; carry that answer into
81.9.1 unless the encryption review determines it changed. France is excluded
from App Availability for `me.autoyou.connect` until an
ANSSI declaration is filed for this bundle ID).

## Age rating

Proposed answers: no objectionable content. Messaging and chat: yes, but only
with people the user invites (no public discovery, no strangers). No
unrestricted web browsing inside the app (shared web apps open in the user's
browser).

## Screenshots (2880×1800)

`platforms/apple/store-screenshots/`, in this order:
1. 01-home-2880x1800.png: devices connected to this Mac
2. 02-chat-2880x1800.png: chat and a received file in a space
3. 03-invite-2880x1800.png: invite link and QR code
4. 04-space-2880x1800.png: members of a space
5. 05-setup-2880x1800.png: first-run setup

All names, messages and files in them are made-up demo data on loopback.

These were taken with 81.9.0 and show its older names (such as Pairing Modes and
Join peer or AutoYou-Server). Take them again from the 81.9.1 build before
submitting it.
