# App-sharing marketing claims: implementation and evidence

This audit checks product behavior, configuration and interoperability evidence.
It is not a cryptographic hardness assessment, independent security audit,
platform certification or internet performance benchmark. Source and tests are
authoritative; architecture documents alone do not prove a deployed result.

## The strongest supported message

**Build local. Share the working app.**

Run a web app or browser game on your computer, choose what to share, and invite
people you trust. With a compatible AutoYou client installed, they connect and
open the working app in a browser. They do not need to clone the project or
build that web app themselves. The creator keeps the app running on their own
computer. Ordinary app setup, browser origin rules and network access still
apply.

## Claim-by-claim result

| Proposed claim | Result | Accurate wording / evidence |
| --- | --- | --- |
| Anyone can deploy apps and games on their computer and share the working app | Supported for selected web apps/browser games, with prerequisites | Run a trusted, compatible web app locally and share its named service. This does not deploy arbitrary code or turn all native games into browser games. `ConnectNode::share`, HTTP/TLS forwarding and the real demo support this narrower claim. |
| Trusted contacts can use invites or passwords | Supported, mode-dependent | Default invites are single-use and expire after ten minutes. Other modes add reusable links, passwords or password plus authenticator code. A device that enrolled remains paired until revoked; password/code checks on every saved session are an explicit strict option. |
| Anyone on the open internet connects within seconds | Not established as a universal promise | Connection time and success depend on network, firewall, relay availability, endpoint setup and compatible clients. No WAN/mobile timing study was performed. Say "Connect with a private invite" without a speed guarantee. |
| iOS, Android, Windows, macOS, Ubuntu/Mint and Chrome all work identically | Not established | Desktop packaging, native AutoYou clients, mobile FFI shells and the Chrome companion are different surfaces. Pairing methods and feature support differ. Mint and physical mobile parity were not verified here. See the matrix below. |
| Viewers need no installation or setup | Incorrect as an absolute | They need a compatible installed AutoYou client and browser. For compatible web apps they do not need the app's source checkout, development dependencies or local build. The creator still runs the app. |
| No sandbox or interoperability hassles | Incorrect as an absolute | Browser/OS sandboxing remains active. CORS, fixed origins, redirects, HTTPS trust, media permissions and native dependencies can need configuration. Connect reduces connection/deployment work; it does not eliminate every compatibility issue. |
| The creator's computer is the server | Supported | The selected upstream app remains on the host. Connect forwards requests through an authenticated peer session; the host must remain running, awake and reachable. |
| No open ports | Needs qualification | Normal relay-capable peer sharing does not require exposing the app's HTTP port or manually configuring router port forwarding. Network sockets and outbound connectivity still exist. Direct-only and container/WSL configurations can require additional networking. |
| No cloud hosting for the app | Supported | The app need not be deployed to a cloud application server. Signaling, STUN/TURN or encrypted relays may still be infrastructure dependencies, depending on the path. Do not equate "no app deployment" with "no servers anywhere". |
| No DNS or public hostname required | Supported for the shared app, not all infrastructure | No public app domain is required for peer sharing. Relays, account services, APIs and optional services may use DNS/hostnames. The Iroh path clears address lookup and carries routes in tickets. |
| No data leaks to anyone, even developers | Not a defensible absolute | Peer transport encrypts payload between endpoints. Relay operators may see connection metadata; the authorized recipient sees shared content. An app, configured API/model provider, compromised endpoint or optional service can have its own data flows. Say what is encrypted and what stays hosted locally. |
| Peer-to-peer works by WebRTC | Incomplete | Connect has Iroh/QUIC, raw QUIC and WebRTC paths. Canonical Connect invitations can use Iroh/QUIC; AutoYou Server/Peer Link and browser media use WebRTC paths. The captured demo is local Iroh/QUIC, not a WebRTC/WAN demonstration. |
| Real-time bidirectional chat, voice and video | Implemented, acceptance varies | Chat and transfer/session code exists. Real local bidirectional chat is captured here. Calls/screen sharing require compatible runtimes, network paths and device permissions; no microphone/camera call was recorded here. |
| Local AI shared over the internet | Supported through a host or harness integration | Connect can reach AutoYou Server and exposes local MCP tools to harnesses. It is not a built-in LLM inference runtime. Local models use the host/harness; API inference sends the selected inputs to that provider. |
| End-to-end encryption | Supported as an endpoint transport property | State the endpoints and route. An invited endpoint receives usable app content. Hosted spaces relay member content through their host; this is not participant-only group encryption against that host. App-layer/external API data flows are separate. |
| Two-factor authentication using post-quantum cryptography | Conflates different features | Optional password plus RFC 6238 authenticator codes is the authentication feature. Hybrid post-quantum key exchange is a distinct transport capability. One does not describe the other. |
| DTLS 1.3 and post-quantum on every client, call and connection | Not established | Rust WebRTC configuration prefers DTLS 1.3 and allows DTLS 1.2 fallback by default. Rust transport providers have hybrid negotiation support when compatible peers negotiate it. Browser media and native clients do not inherit all Rust transport features automatically. Do not say every session uses them. |
| Embedded Zero Trust Security framework | Supported as design principles, not certification | Identity binding, explicit enrollment, per-device/lane authorization and revocation align with zero-trust principles. No product label guarantees safe operation, NIST conformance or immunity from compromise. |
| SaaS cost becomes $0.00 | Needs qualification | Apache-2.0 Connect software and invite-based peer connections do not require a Connect subscription. No app-hosting subscription is required for this workflow. Hardware, electricity, internet, relay operation, paid AI and maintenance can still cost money. Not every SaaS feature is replaced automatically. |
| Connect is Apache-2.0 open-source software | Public source available; native downloads require qualification | LICENSE, Cargo metadata and first-party scope agree on Apache-2.0. The [public repository](https://github.com/autoyou-ai/AutoYou-Connect) contains the standalone Connect tree without parent history. [Native release qualification](../NATIVE_RELEASES.md) governs downloadable candidates, signing labels and build evidence. |

## Platform and product boundary

| Surface | Source support found | Evidence in this task |
| --- | --- | --- |
| Rust Connect on Windows x64 | Desktop UI, CLI, named app forwarding, invites, chat, permissions | Actual CLI engines and shared UI captures; actual HTTP forwarding and synthetic bidirectional chat. Desktop packaging/build checks exist. |
| Rust Connect on macOS Apple Silicon | Tauri/native packaging and shared engine | Source/build lane; not newly built on a Mac for this content task. |
| Rust Connect on Ubuntu x86_64 | CLI and desktop packaging | Source/build lane. Linux calls use a supported local browser. No new Linux/Mint hardware run here. |
| Linux Mint | Potentially compatible Linux dependencies | No Mint installation or physical acceptance evidence here. Do not promote to "tested". |
| iOS / Android | Native AutoYou clients with their own pairing paths; Rust UniFFI embedding shells | Source adapters are not proof that existing installed mobile apps redeem canonical Rust Connect tickets or have full desktop parity. Actual chosen pairing paths need device testing. |
| Chrome extension | AutoYou Server browser client and local Connect companion | Different role from a native daemon. No full-browser-extension parity claim or physical cross-client run here. |
| Coding harnesses | CLI and standard local stdio MCP adapter | Existing real subprocess tests; provider configuration examples. Inference and model API credentials stay in the selected harness/host. |

`autoyou-connect://` tickets and the native clients' Server/Peer Link pairing
flows are not interchangeable promises. Use a matching path and validate the
specific host, client and browser combination before advertising it as tested.

## What was actually captured

The opt-in [capture fixture](tools/capture_demo.py) starts two real Connect CLI
engines, each with a fresh temporary profile and `AUTOYOU_TEST_ROOT`. It serves
the included Local Rally demo from a dedicated loopback directory, enrolls the
second profile, forwards a real HTTP request and exchanges synthetic messages.
The browser UI is the actual shared Connect UI used by the desktop application.
It was not generated from a mockup or populated with invented UI elements.

The screenshots show Creator Studio, a real invite dialog, Friend Device's app
list/chat, the forwarded browser game and device permissions. The game footage
is a looped narrow browser capture on Windows, not an iPhone/Android recording.
The invitation was a temporary loopback-only demo and is inactive after fixture
shutdown. No operator profile, live remote device, account, camera or microphone
was used. App-discovery scanning was avoided to prevent probing other services.

The displayed 1 ms local RTT is not an internet claim. The edited 60-second
explainer is a product explanation, not a continuous connection-timing record.
File hashes and capture boundaries are in the story assets' `provenance.json`.

## Implementation references

- [ConnectNode and named service registration](../../crates/autoyou-connect/src/lib.rs): `share`, `join` and transport selection.
- [HTTP service parsing/forwarding](../../crates/autoyou-connect-http/src/lib.rs): selected targets, upstreams and forwards.
- [Iroh transport](../../crates/autoyou-connect-iroh/src/lib.rs): `NetworkMode`, `IrohTransport::bind`, disabled lookup and public/custom relay configuration.
- [App command API](../../crates/autoyou-connect-app/src/api.rs): invites, joining, chat, sharing, permissions and revocation.
- [Engine state and remote app opening](../../crates/autoyou-connect-app/src/engine.rs): `open_app`, conversation state and active sessions.
- [Authentication policy/state](../../crates/autoyou-connect-auth/src/store.rs): invite/password/code modes and persisted grants.
- [DTLS configuration](../../crates/autoyou-connect-webrtc/src/crypto.rs): `DtlsPolicy::AutoPrefer13`, `Require13`, legacy fallback and negotiated-group reporting.
- [TLS provider integration](../../crates/autoyou-connect-tls/src/lib.rs): configured provider and negotiated hybrid group support, not universal client/media acceptance.
- [Chrome role](../../platforms/chrome/README.md), [support boundaries](../SUPPORT.md), [interoperability](../INTEROPERABILITY.md), [harness integration](../HARNESSES.md) and [security model](../SECURITY.md).

## Independent standards and infrastructure context

WebRTC's documentation explains that TURN can relay a connection when a direct
path is unavailable. This supports a qualified infrastructure statement, not an
always-direct guarantee. [WebRTC TURN guidance](https://webrtc.org/getting-started/turn-server).

Iroh documents encrypted relay fallback, visible routing metadata, public-relay
rate limits and production relay options. Those facts make an unconditional
zero-infrastructure/zero-total-cost promise inappropriate. Our code configuration
remains the authority for which services this app uses.
[Iroh FAQ](https://docs.iroh.computer/about/faq).

NIST describes zero trust as removing implicit trust based on network location;
it is an architectural approach. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final).
The standards name DTLS 1.3 as a transport protocol and TOTP as an authentication
code mechanism; they are distinct. [RFC 9147](https://www.rfc-editor.org/info/rfc9147/),
[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html).
