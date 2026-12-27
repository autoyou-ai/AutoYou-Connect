# Support and claim boundaries

AutoYou Connect shares selected local services over encrypted connections. It is
not a universal hardware layer or a guarantee that every network will connect.

| Surface | Implementation | Evidence and limits |
| --- | --- | --- |
| Windows x64 desktop | Rust/Tauri tray app and NSIS packaging | Local build/install and protocol tests on Windows. The current CLI source includes MCP; older packages can lag. Store and standalone installations are separate. |
| macOS Apple Silicon | Rust/Tauri desktop and Apple packaging | Existing release lane and recorded tests. New native Apple builds, permission prompts and signing require a Mac. |
| Linux x86_64 | CLI, Ubuntu packaging, Tauri desktop | Source/build lane exists. Calls use a supported local browser. Distribution libraries and WebView packages matter. |
| Headless server/container | Same Rust engine and CLI | Forward only a service reachable from that process's network namespace. A server/container is an endpoint, not necessarily the user's laptop. |
| Other desktop architectures | Rust sources and build scripts | Build, dependency and device testing required; no blanket ARM, Intel Mac, embedded or GPU compatibility claim. |
| iOS / Android | UniFFI bindings, embedding shells and native AutoYou clients | Source adapters exist. Native AutoYou clients are separate products. Physical-device/mobile parity is not established by desktop tests. |
| Chrome | MV3 browser companion / server client | A browser extension is not a full native Connect daemon. Follow its supported connection paths. |
| Coding harnesses | CLI and local stdio MCP adapter | Real protocol subprocess tests; provider-specific examples in [HARNESSES](HARNESSES.md). Actual harness versions need client acceptance. |

## What can be shared

Selected HTTP/HTTPS origins, WebSockets and browser games are the primary
localhost workflow. The peer runs Connect, opens a local forward, then uses
their ordinary browser. A browser alone cannot redeem a Connect invite.
Browser origin policies, HTTPS trust, hard-coded host names, OAuth redirects,
absolute URLs, service workers and camera permissions can require app setup.
The CLI also supports selected TCP services; the deliberately narrower MCP
adapter exposes HTTP/HTTPS loopback origins only.

This is not arbitrary native-game streaming, a general UDP tunnel, a remote
desktop implementation or an anti-cheat compatibility promise. A browser game
that already has its own multiplayer backend keeps that backend's requirements.

Chat, voice/video calls, screen sharing and file transfer are implemented in
Connect. Calling depends on runtime/device permissions, codecs and network
paths. A protocol test does not validate physical microphones or cameras.

## Accounts, costs and privacy

Invite-based peer connections do not require an AutoYou account or Connect
subscription. Website package downloads currently require sign-in; local source
builds do not. Optional Cloud Pair uses an account and service-specific
eligibility. AI providers, internet access and relay hosting have separate costs.
Original Connect software is Apache-2.0, including commercial use under its
terms. Third-party components, hosted services and trademarks remain separate.

Connect encrypts traffic between its endpoints. Direct paths depend on network
reachability; relays may carry encrypted traffic and see connection metadata.
Receiving peers can read, save and share content delivered to them. Local
malware, an unsafe shared app, leaked invites and compromised endpoints are
outside a blanket transport-security guarantee. Review [SECURITY](SECURITY.md).

The CLI/desktop keeps local identity and pairing state. "No account" does not
mean no identifiers, no local records, no metadata or anonymity. Single-use
ten-minute invites enroll a device; revoke it separately to end later access.

## Open-source status

Original Connect software has its own [Apache-2.0 license](../LICENSE). The
monorepo root license explicitly excludes the covered Connect materials.
[LICENSING](LICENSING.md) explains the scope, original campaign/demo code,
third-party notices and artwork/trademark boundaries. Existing published or
installed binaries retain the license shipped with them; the source change
does not claim to update those artifacts automatically.
