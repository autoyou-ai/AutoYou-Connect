# Native desktop implementation status

The Rust workspace contains the desktop control contract and an encoded WebRTC
media transport. These are building blocks. The application does not yet offer
a native Rust remote desktop host or viewer, and does not advertise that
capability to mobile clients.

## Implemented and tested

- `autoyou-connect-wire::desktop` parses the existing
  `remote_desktop_control`, `remote_desktop_input` and
  `remote_desktop_keyboard` event shapes used by the current mobile clients.
  Invalid identifiers, incomplete coordinates, nonfinite values, oversized
  text and control characters are rejected before native dispatch.
- `autoyou-connect-app::desktop` binds control to an authenticated endpoint,
  call session and generation, a local consent decision and a current captured
  source. A second controller cannot take over an active lease. Capture/source
  changes, disconnect, expiry, stale queued input and backend failures release
  held input. Physical monitor coordinates can have negative origins. Padding
  outside the captured source is rejected. Viewer pan/zoom mapping is separate
  from host monitor mapping. Keyboard hide releases keys and modifiers while
  preserving pointer control and held pointer buttons, matching the current
  Server/mobile behavior. The inactivity lease is ten minutes, matching the
  Server; the desktop clients do not require a new heartbeat message.
- `RtcPeer::create_offer_with_media` negotiates native media with existing
  WebRTC SDP. Encoded H.264/VP8 and Opus use RTP/SRTP. Audio and video have
  separate bounded receive queues. A slow video consumer requests a new
  keyframe without blocking call control or audio. Send admission is bounded;
  keyframe requests and bandwidth estimates are observable by a future native
  encoder and capture scheduler.
- Real loopback peers exchange fragmented H.264 transport fixtures, Opus
  silence packets and data-channel control. Tests also exercise video
  backpressure and RTCP feedback. These fixtures test packet transport, not
  video decoder conformance or physical audio capture.

This work adds no Cargo dependencies and retains workspace `unsafe_code =
"forbid"`. Existing dependencies and operating-system runtimes retain their
own implementations and license terms.

## Required before enabling the product feature

The application still needs permission-aware native capture, monitor/window
enumeration, H.264 encode/decode, system-audio loopback and Opus encode/decode,
native input backends, a host consent/revoke flow, a rendered viewer with
monitor/resize/zoom controls, and integration with the authenticated engine and
the current server/mobile call signaling. The `NativeInput` trait is a contract,
not an installed input backend. Caller-supplied admission data must come from
the trusted engine, never from JSON source/platform fields.

Windows, macOS, Linux X11, Linux Wayland and WSLg need separate native acceptance
evidence. A WSLg window is not the Windows desktop; Linux capture/input access
does not grant control of arbitrary Windows applications. macOS requires user
screen/audio and Accessibility permission. Wayland capture/input is controlled
by the compositor's portal policy. Secure desktops and locked sessions have
additional OS restrictions.

Qualification must cover both host and viewer, real monitor geometry and DPI,
sound playback/capture, keyboard/button release after interruption, peer
revocation, resize/zoom mapping, graphics-device loss and CPU fallback, slow
links, sustained memory/CPU use, and current iOS/Android and AutoYou Server
interoperability. Report executable and package sizes separately. A successful
build or startup smoke does not prove those features.

The reference Iroh branch's source-available implementation is not copied into
this Apache-2.0 product. Protocol compatibility is based on the current public
message contract. Platform wrappers and codecs require their own license and
binary-size review before inclusion.
