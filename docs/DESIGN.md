# AutoYou Connect design system

One UI (`crates/autoyou-connect-app/ui/`) serves the desktop app (Tauri), the
CLI dashboard and the Linux call page. Plain HTML, CSS and JavaScript, no build
step. AutoYou components use the tokens below. Provider sign-in buttons retain
the providers' official artwork, dimensions and colours; see
[interoperability](INTEROPERABILITY.md#provider-artwork-and-integration-guidance).

## Principles

1. **Plain words.** Invite, Join, Who can join, Share an app, Devices. Anyone
   who uses a phone and a computer should understand every label, hint and error
   without looking a word up. See [Words](#words).
2. **One memorable element.** The connection map on Home: you in the middle,
   a thread to each space you joined and each device connected to you. An
   azure pulse (the glow in the logo) travels only along live threads.
   Everything else is quiet.
3. **Safe defaults that work.** Single-use invite links, network "Anywhere",
   calls with no third-party servers. Stronger options are one choice away.
4. **Hierarchy over cards.** Sections and list rows, not a grid of identical
   cards. Radius follows role: inputs and buttons 8 px, groups 12 px, dialogs
   and the map 18 px, pills and avatars round.
5. **Status has one colour language.** Online green, connecting azure,
   offline grey, needs action red.
6. **The brand is the AutoYou client logo.** The square `assets/logo-alt` tile
   (the client mark; servers use the circular `logo`) is the app icon, the
   tray icon, the window icon, the in-app mark and the Windows installer's
   icon, welcome sidebar and page header, used as is. The palette is taken
   from it: indigo core, azure glow, deep violet edges. Every derived file
   comes from `apps/autoyou-connect-desktop/icons/make_icons.py`, which copies
   `assets/logo-alt.ico` byte for byte and only scales the artwork for the
   other sizes; rerun it when the logo changes.

## Words

Protocol names (SCTP, DTLS, WebRTC, QUIC, Iroh, CPace, TOTP, SHA-256, PAP and the
like), and words such as peer, tunnel, endpoint, scope or grant, belong in code,
logs, `PROTOCOL.md` and the README, never in the interface or in an error message.
`tests/clients/test_connect_plain_language.py` checks this.

| Say | For |
|---|---|
| Encrypted | Any connection type |
| AutoYou server | AutoYou-Server, whatever the connection |
| Open in browser, "Studio in your browser" | The server's web pages (`web-workspace`) |
| Both, Host, Join | The roles `both`, `host`, `client` |
| Device, the other device | Peer, host, client |
| Pairing code, 6-digit code | One-time pairing code, authenticator code |
| Server invite (it starts with /otp) | The `/otp` payload |
| Agent invite | An `aypap1.` ticket |
| Security code | A key fingerprint, shown as its first 12 characters |
| Verified | The whole file arrived: its checksum matched, or its size for a file from an AutoYou server |
| Access key | The token for an address on this computer |
| Internet access | The shared internet proxy |
| Call helper server | A STUN or TURN server |

- An error says what went wrong and what to do next. The technical detail goes to
  the log.
- Telegram Link, Local Pair, Auto Pair, Cloud Pair, Bluetooth Pair, Peer Link, Secure,
  Secure Professional and Normal keep their names, because people match them with the other
  AutoYou apps. Each one is explained where it appears.
- Three words stay because the person has to find them somewhere else: a bot
  **token** (from @BotFather), a **server token** (Cloud Pair), and the browser's own
  **Proxy** setting.

## Tokens

| Token | Light | Dark | Use |
|---|---|---|---|
| `--paper` | `#f4f4fb` | `#0c0a1f` | Window background |
| `--surface` | `#ffffff` | `#151236` | Lists, dialogs, sidebar |
| `--surface-2` | `#ecebf7` | `#1e1a47` | Hover, segmented track |
| `--ink` / `--ink-2` / `--ink-3` | `#14112e` / `#4b4870` / `#6c6990` | `#ecebfb` / `#b4b1d8` / `#8f8cb8` | Text: primary, secondary, tertiary |
| `--line` / `--line-strong` | `#dcdaee` / `#c2bfe0` | `#2a2559` / `#3a3473` | Dividers, control borders |
| `--primary` | `#3821c4` | `#8f84ff` | Logo indigo: primary actions, selection, own messages |
| `--signal` | `#007ce6` | `#3aa0ff` | Logo azure glow: live pulse, unread badges, connecting, ringing |
| `--online` | `#1f9a5f` | `#45d08a` | Online status |
| `--danger` | `#c2413b` | `#ff7a6e` | Destructive actions, needs action |

Theme: follows the system, overridable in Settings (`data-theme` on `<html>`).

Type: system UI face for text (native, no downloads); rounded display face
(`ui-rounded`, SF Pro Rounded, Segoe UI Variable Display) for headings.
Scale 12 / 13.5 / 15 (body) / 18 / 22 / 28 / 36 px; sentence case everywhere.

Spacing 4 / 8 / 12 / 16 / 24 / 32 / 48 px. Motion 120 ms (hover), 220 ms
(panels), `cubic-bezier(.2,.8,.2,1)`; `prefers-reduced-motion` removes motion
and the map pulse.

## Components

| Component | Variants and states | Accessibility |
|---|---|---|
| Button | primary, default, ghost, danger, danger solid; sm, md, lg; icon-only; busy (spinner, disabled) | Native `<button>`, icon-only buttons carry `aria-label` |
| Field | label, hint, error; input, textarea | `<label for>`; errors in `role="alert"` |
| Choice cards | radio group with title, description, badge (Recommended, Current), inline extra fields | `role="radiogroup"`, native radios |
| Segmented control | two to four options | `aria-pressed` |
| Toggle | on, off, disabled | Native checkbox with a visible label and description |
| Check chips | permission sets | Native checkboxes, focus ring on the chip |
| Avatar | sm, md, lg; initials on one of six hues from the name; status dot | Decorative (`aria-hidden`); the name is text next to it |
| List row | avatar, title, meta, trailing action; clickable rows are links | `role="link"`, Enter opens |
| Banner | info (azure), danger | Text plus one action |
| Toast | info, error; dismissible; auto-hide | `role="status"`, `aria-live="polite"` |
| Dialog | default, wide, non-dismissible (setup, incoming call) | `role="dialog"`, `aria-modal`, focus trap, Escape closes, focus returns |
| Chat | own and other bubbles, sender names in spaces, inline image lightbox / HTTP 206 video / custom speed-adjustable audio & voice-note player / file cards marked Verified, drag-drop & clipboard paste staging tray, live waveform voice recorder, draft kept per conversation | `role="log"`, Enter sends, Shift+Enter new line |
| Call panel | voice (live audio-reactive halo), video (remote and PiP self view), screen sharing (`getDisplayMedia`), call timer; mute, camera, share screen, hang up | Pressed state on toggles |
| Connection map | interactive constellation on Home with live node inspector, transfer burst pulses, and SVG empty-state illustrations | Nodes are focusable links with status in their label |
| Search & role bar | `Cmd+K` / `Ctrl+K` search across devices, actions and settings; 3-way sidebar role switcher (Both / Host / Join); macOS overlay traffic-light titlebar drag strip | Full keyboard navigation (`ArrowUp`/`ArrowDown`/`Enter`/`Escape`) |

## Screens

Home (interactive constellation map + node inspector, Invite / Join / Share an app,
active transfer shelf, Ready to open, connections, shared apps) ·
Conversation (Chat with media/voice/file attachments, Apps or, for a server, Web
pages, Files history & Downloads export, People; status banner with the next
step) · Personal Agents (My agents, Devices and questions, Invites, Approvals,
Activity) · Ways to connect (Agent invite, Telegram Link, Local Pair, Auto Pair,
Cloud Pair, Bluetooth Pair, Peer Link) · Sharing (Shared apps with on-demand detection, Space, Personal Agents,
Who can join, What new devices can do, Internet access) · Devices (permissions per device, remove) · Settings (name,
role, network, calls, appearance, startup, about) · First-run setup · Dialogs:
invite (QR, copy, expiry), join (invite link or server invite with a preview,
password, code), search, media lightbox, incoming call, authenticator
setup, confirmations.
