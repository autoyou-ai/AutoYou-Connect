# Connect interoperability audit

Source and isolated regression evidence for sign-in, pairing and the shared UI.
This document describes implementation support, not a production account login
or an on-device certification of every client.

## Sign-in contract

The account service in `autoyou-core/services/account-service/app.py` supports
Google, Apple and GitHub. Microsoft and email/magic-link OAuth are unsupported.
Connect checks `/v1/auth/oauth/providers`, offers only the three supported
providers, and refuses unavailable providers before opening a login listener.
Provider secrets and provider callbacks remain in the account service. The
native handoff uses a separate one-time AutoYou code and S256 proof.

| Surface | Sign-in implementation | Artwork |
| --- | --- | --- |
| Connect desktop/dashboard | System browser, loopback callback, one-time native session exchange | Bundled official Google/Apple button images and GitHub mark |
| AutoYou account website | Account-service provider callbacks | Same bundled official web artwork |
| AutoYou-Server | Opens the account-service sign-in/link page; no separate Microsoft login | Account website artwork |
| iOS client | Native Apple authorization; managed browser session for Google/GitHub | Native Apple button, official iOS Google button and GitHub mark |
| Android client | Browser Custom Tabs with browser fallback and verified app callback | Official Google/Apple button images and GitHub mark |
| Chrome client | Provider sign-in in a browser tab and native-session handoff | Official web artwork in both account onboarding and Cloud Pair |
| v2 macOS | Native Apple in Store builds; managed browser sessions otherwise | Native Apple buttons, official Google button and GitHub mark |
| v2 Windows | System-browser sign-in and native callback | Official Google/Apple button images and GitHub mark |

The Connect callback accepts only its callback path, GET and matching attempt
state. Unrelated requests do not consume sign-in. Account-service `auth_error`
is handled as a failure, cancellation closes the listener, and the callback page
acknowledges receipt rather than claiming that registration has completed.

## Identifiers and shared access

| Value | Meaning | Where it works |
| --- | --- | --- |
| Connect device ID | Public device identity used in Connect tickets | Connect invite links and Connect device permissions |
| Cloud computer ID | 15 lowercase letters/digits identifying an account-service server record | Cloud Pair, with account authorization and the computer's password or an active sharing grant |
| Cloud client device ID | Registered phone, browser or desktop client record | Delivery and client binding; it is not a Cloud Pair host target |
| Sharing/grant ID | Account-service grant identifying access to one computer | Resolved from active shared computers; not a password, invitation or standalone authorization |

The Cloud Pair form lists owned server records from `/v1/devices` (`items`) and
ready, active received grants from `/v1/shared-devices` (`granted_to_me`). It
excludes client records and unavailable grants. The owner manages sharing in the
AutoYou account; Connect's Sharing and Devices screens manage Connect invites
and permissions, not the cloud account directory.

Shared-device credentials come from `/v1/shared-devices/credential`. Connect
verifies the returned grant, server ID, client ID, client public key, and Secure /
Tier A profile before deriving the existing interoperable credential. A changed
saved server key is refused. Shared pairing sends neither the owner's password
nor an authenticator code. Python-server compatibility vectors and existing
iOS/Android/desktop implementations use the same credential context.

Relay replies support both the account service's synchronous
`data.autopair_response` and the asynchronous SSE reply path. The HTTP wait covers
the account service's 45-second server-reply window.

Connect cloud hosting remains an advanced password-based feature requiring
credentials registered for that installation. It has no cloud shared-session
lease/revocation enforcement, so incoming `shared_device_auth` requests are
explicitly refused. Do not copy another computer's server credentials. Share a
Connect host using its invite links instead. This is different from joining a
shared AutoYou-Server computer, which follows the credential flow above.

## Disconnect behavior

Peer Link sends its existing `peer_bye` notice before stopping the transport.
Channel closure, transport closure and local disconnect wake the session reader
and clear the online session, latency, pending calls and browser proxy links.
Any session receiving no application messages for 60 seconds is closed, including
a peer whose transport remains open but no longer answers heartbeat messages.
An old session's cleanup cannot remove a newer connection to the same computer.

Regression coverage uses two real local Connect engines for host-initiated and
client-initiated disconnects, replacement connections, a channel-close reader
test, and a silent-peer timeout tested with a virtual clock. These checks do not
connect to the operator's saved computers or alter live settings.

## Screen review

| Screen/flow | Implementation checked | Verification |
| --- | --- | --- |
| Home, onboarding, role selection | Engine state, host/join controls, invitations, conversations | Shared UI walker, role and space integration tests |
| Personal Agents | Local chat with Ollama or llama.cpp, separate editor and thread per agent, per-device permissions, personal or automatic replies | Run `python scripts/smoke_agents.py --binary <path>` against the CLI to exercise both roles over loopback |
| Agent invite and server agents | Live server discovery, approved Ollama questions and revocation | Connect peers must support the collection messages to browse files and edit records. An agent invite alone does not grant collection access. |
| Peer Link replies | Direct text with the existing peer message and automatic reply metadata | A Connect device can answer with its own model. The other app receives text. Collection browsing requires Connect on both computers. |
| Ways: Telegram Link | Dedicated bots, enrollment, policy and revoke | Synthetic local Bot API integration; no live bot credentials |
| Ways: Local Pair / Auto Pair | Passwords, codes, offer and reply order, host and join roles | Two-way chat with the v2 desktop runtime and Android client code in an emulator. Swift code completed Local Pair and both Auto Pair formats with a Rust data channel. |
| Ways: Cloud Pair | Providers, callback errors, account computers, shared grant binding, relay envelope | Rust callback, registration and relay tests, browser interaction tests and a Swift client exchange through a test relay |
| Ways: Bluetooth Pair | Selection, host state and permission errors | In-memory BLE framing and real local data-channel tests; hardware not exercised |
| Ways: Peer Link | Offer/answer matching, replay refusal and invitation handling | Rust integration tests and two-way chat with the Android client's Peer Link and WebRTC code in an emulator |
| Sharing / Devices | Invite security, permissions, per-device removal | Engine tests plus all relevant UI states; these are Connect devices |
| Conversations, files, apps and calls | API dispatch, role controls, transfer handlers and browser handoff | Transfer/server/space tests and UI walker; camera/microphone hardware not exercised |
| Settings | Rename, role, network, appearance, identity wording | UI states and command-handler review; restart-dependent settings remain explicit |

The Android checks used the client's signaling, message and WebRTC components
in a test app. The harness mapped the test host's loopback address to the
emulator's host address. These checks cover pairing and chat on a local
network. They do not exercise a physical phone or a carrier network.

Screen tests render host, join and both roles, success/error states, agent
tabs, conversations, dialogs and narrow layouts. Rendering checks do not prove
provider consent or physical-device behavior.

## Provider artwork and integration guidance

Assets are copied without redrawing or recoloring provider marks. They are
bundled locally, with decorative images hidden from accessibility and an
accessible sign-in action on each button. Google and Apple full button images
retain their original aspect ratios. Each platform packages its own copy; macOS
also copies the SwiftPM resource bundle into the app's Resources directory.

- [Google branding and pre-approved button assets](https://developers.google.com/identity/branding-guidelines),
  archive `https://developers.google.com/static/identity/images/signin-assets.zip`.
  Web/Android: Light, text Yes, Square. iOS: the corresponding iOS variant.
- [Google desktop authorization guidance](https://developers.google.com/identity/protocols/oauth2/native-app).
- [Apple buttons and integration on other platforms](https://developer.apple.com/documentation/signinwithapple/incorporating-sign-in-with-apple-into-other-platforms),
  image `https://appleid.cdn-apple.com/appleid/button?height=40&width=180&color=white&border=true&type=sign-in&border_radius=4&scale=3&locale=en_US`.
- [Apple sign-in design guidance](https://developer.apple.com/design/human-interface-guidelines/sign-in-with-apple).
- [GitHub brand toolkit](https://brand.github.com/foundations/logo), archive
  `https://brand.github.com/GitHub_Logos.zip`, black Invertocat SVG/PNG.
- [GitHub authorization flow](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps).

## Pairing with other clients

A connection should carry messages in both directions. The Android emulator
and the v2 desktop runtime each exchanged chat with a Connect host. Android
covered Local Pair, the two-step and quick forms of Auto Pair, and Peer
Link. The desktop runtime covered two variants each of Local Pair and Auto Pair.
A separate AutoYou Server accepted Connect over Local Pair and both Auto Pair
formats, with and without a second factor.

The Swift tests used the app's Auto Pair parser and the shared Local Pair
and Cloud Pair code in a Linux test harness. Swift handled the pairing
messages, including compressed offers. Connect supplied the WebRTC data
channel. Cloud Pair used a test relay. These checks leave the phone UI,
physical radios and live account services untested.

For the host, check **On and verified** after saving the six-digit option.
**Key verified** on its own only confirms the authenticator key. The tests
decoded the QR in Chromium and WebKit, reloaded the saved choice and checked
that a code used for one connection could not be used for another.

## Verification boundaries

Tests use synthetic data, temporary state and loopback fixtures. No live AutoYou
configuration, account, registry or credential store is changed. Real provider
consent requires account interaction and is not automated here. A public
provider-status request from this environment returned HTTP 403, so deployed
provider availability could not be verified. Apple builds require a Mac; physical
iOS/Android/Bluetooth and camera/microphone flows need their platform checks.

Run the tracked regression gate with `python scripts/e2e_validate.py changed`.
Focused checks include `tests/clients/test_connect_cloud_signin.py`,
`tests/clients/test_connect_plain_language.py`, Connect application/pairing Rust
tests, account-service OAuth identity tests, Chrome Cloud Pair tests and Windows
shell contracts. Test outcomes and build limits are reported with the change.
