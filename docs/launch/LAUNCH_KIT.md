# AutoYou Connect launch kit

Status: prepared locally, not published. Original Connect software and the
original campaign/demo code are licensed under Apache-2.0. See the
[license scope](../LICENSING.md). Claims below describe source behavior;
published packages and hardware acceptance can lag.

## The two messages

**Your localhost. Their browser.**

Run a local web app or browser game. Invite a friend through Connect. They open
the app in their normal browser while it keeps running on your computer. Both
people need Connect. No deployment project is required for this workflow.

**A connection. Not another account.**

Invite-based connections need no AutoYou account or Connect subscription. Chat,
send files and start a voice/video call. Local models and API providers stay in
your chosen harness or connected AutoYou Server.

Supporting line: **Bring your harness. Keep your model.** The CLI now includes a
local stdio MCP adapter, with setup examples for Codex, Claude Code, Google
Antigravity and OpenCode. Examples follow provider documentation; do not imply
every client version was tested or that those providers endorse Connect.

## Ready-to-review materials

- Landing page: `site/index.html`.
- Original campaign art: `assets/localhost-hero.png` and
  `assets/conversations.png` in that page's directory.
- Playable sample: `site/demo/index.html`.
- Harness setup: [HARNESSES](../HARNESSES.md).
- Platform and capability boundaries: [SUPPORT](../SUPPORT.md).
- Cross-client pairing audit: [INTEROPERABILITY](../INTEROPERABILITY.md).
- Artwork provenance and briefs: [ARTWORK](ARTWORK.md).
- Cargo dependency declaration inventory: [dependencies.json](dependencies.json),
  generated without local machine paths; original notices still need review.
- Local checks and remaining acceptance: [VALIDATION](VALIDATION.md).
- Real-screen 60-second explainer: `site/story/`,
  with [claim validation](CLAIMS_AUDIT.md) and [prepared wording](EXPLAINER_COPY.md).

The existing website `/connect/` is the AutoYou Server setup page. The new
`/autoyou-connect/` page is a distinct product page; do not replace the server
setup flow or point existing server links at an unrelated installer.

## Copy bank

Short description:

> Share a local web app with a friend, then stay connected with chat, files and
> calls. AutoYou Connect forwards selected apps over encrypted peer connections.
> Invite-based pairing needs no AutoYou account.

Developer post, draft only:

> Your localhost. Their browser. We built AutoYou Connect for the moment you
> want a friend to actually try what is running on your machine. Both people
> run Connect, pair with a private invite, and open the shared app in a normal
> browser. Chat, files and calls come along. The CLI has a local MCP adapter for
> compatible coding harnesses. Source and platform notes are on the project page.

Game-builder post, draft only:

> Made a browser game tonight? Let someone play it tonight. Run it locally,
> share its port in AutoYou Connect, and send a private invite. Your friend joins
> in Connect and opens the game in their browser. The included Local Rally demo
> shows the flow. Native game streaming and multiplayer backends are separate.

Harness post, draft only:

> Keep your coding harness and your model. Add `autoyou-connect mcp`, then ask
> it to share the local app you approve. Standard stdio tools handle selected
> localhost sharing, private invites and peer chat. Your model API keys stay
> in the harness. Read the setup and permission notes before enabling tools.

Repository description:

> Open-source peer connections for localhost apps, browser games, chat, files
> and calls. CLI, desktop UI and local stdio MCP integration.

Use the Apache-2.0 label for the covered source. Keep third-party terms,
trademarks, optional hosted services and artwork provenance distinct. Existing
published packages retain the license they ship with until rebuilt and released.

## A 35-second silent demonstration

| Time | Picture | Caption |
| --- | --- | --- |
| 0-5s | Local Rally running at localhost on the host | Your localhost. |
| 5-11s | Share only the game origin in Connect | One app. One invitation. |
| 11-18s | Synthetic test invite accepted on a second real computer | Both people run Connect. |
| 18-25s | The second computer opens the game through its browser | Their browser. |
| 25-30s | One approved chat message, then a call shown only after a real permission/device check | Stay in the same room. |
| 30-35s | Disconnect; show the remote computer becomes offline | Your app. Your access choices. |

Record an actual two-computer session. Never composite a conceptual illustration
into a purported app screenshot or show a successful call without capturing it.
Use synthetic names and invites; redact credentials. No soundtrack is needed.
The browser demo is single-player, not a claim of multiplayer synchronization.

## Distribution sequence

1. Publish a reproducible source snapshot with its Apache-2.0 license and scoped
   notices. Provide build instructions, security reporting and a
   platform matrix. Keep packaged-build availability distinct from source.
2. Record the two-computer browser workflow. Offer the tiny game so readers can
   try the same steps. Explain that both sides need Connect before the CTA.
3. Share provider-specific setup guides in relevant builder communities only
   after a person reviews the draft and the community's posting rules. Do not
   automatically post or message users.
4. Run a small volunteer pilot: Windows to macOS, desktop to Linux, restrictive
   NAT, relay fallback, reconnect, revocation and media permissions. Publish
   outcomes, including failures, with consent and synthetic evidence.
5. Promote a harness/client combination to "tested" only after using that exact
   client and recording the connection, app-forwarding and consent behavior.

Useful opt-in feedback: time to first working browser app, successful first
invite ratio, direct/relay outcome when volunteered, platform-specific failures,
and whether people understood device revocation. Do not add hidden tracking or
collect device IDs, conversations, invites or API keys to measure conversion.

## Claim review

| Say | Avoid | Evidence / reason |
| --- | --- | --- |
| Selected localhost web apps and browser games | Every app or native game | HTTP/HTTPS/WebSocket forwarding; browser origin restrictions still apply. |
| No AutoYou account for invite-based connections | No account anywhere | Website packages require sign-in; optional Cloud Pair uses an account. |
| No Connect subscription for invite-based peer connections | Free forever in every setting | External network, relay and AI costs are separate. |
| End-to-end encrypted endpoint transport | Absolute privacy, unhackable, anonymous | Endpoints see content; relays can observe metadata; application trust matters. |
| Direct where possible, encrypted relay when needed | Always direct or no infrastructure | NAT/firewall/relay conditions differ. |
| Standard MCP adapter, provider-specific setup examples | Works with every harness | Protocol tests are not all-client acceptance. |
| Windows x64, macOS Apple Silicon, Linux x86_64 build lanes | Every OS, machine and piece of hardware | See the support matrix and device acceptance boundaries. |
| Local/API AI through your harness or AutoYou Server | Built-in universal AI model support | Connect provides connection tools, not inference. |
| Original Connect software is Apache-2.0 open source | Every monorepo component or asset is Apache-2.0 | The root license explicitly excludes the covered Connect materials; third-party and other product terms remain separate. |

The distinction between source availability and open source follows the
[Open Source Definition](https://opensource.org/osd), including redistribution
and use across fields of endeavor. The source and test files remain the
implementation authority, not this campaign plan.
