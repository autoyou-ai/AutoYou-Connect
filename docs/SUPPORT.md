# Using AutoYou Connect

## Which download do I need?

Install Connect on both computers. They can use different operating systems.
The [download page](https://autoyou-ai.github.io/AutoYou-Connect/) has one
installer for each system and processor.

| Computer | Choose |
| --- | --- |
| Windows | Open Settings, System, About. Use the x64 installer for Intel or AMD and the Arm64 installer for an ARM-based PC. |
| Mac | Open About This Mac. Choose Apple silicon for an M-series chip or Intel for an Intel processor. |
| Ubuntu | Run `dpkg --print-architecture`. Choose the Intel or AMD package for `amd64` or the Arm package for `arm64`. |
| Ubuntu in WSL2 | Use the Ubuntu package for a Linux app in WSLg. Use the Windows installer if you want Connect to run on Windows. |

Windows uses WebView2. The Windows installers are unsigned. The Mac app uses
an ad-hoc signature and has no Apple notarization. The operating system can
warn you or block installation. Leave your security settings on.

The Ubuntu downloads are built on Ubuntu 24.04. An older distribution may
lack the required system libraries. On a server without a display, run the
CLI and open the dashboard locally. A container can reach only the services
available from its own network.

## My friend has a phone. Can they just open the invite in a browser?

A regular Connect invite needs Connect at both ends. A browser opens the
shared app after pairing. The Chrome companion, mobile development libraries
and native AutoYou phone apps have different connection options. They do
not replace the desktop installer for these steps.

## What can I share?

Start with a web app that already works on the host computer. Choose
**Share an app**, give it a short name and paste its local address. Invite
your friend. After joining, they open **Apps** and choose **Open**.

- HTTP, HTTPS and WebSockets work through the local forward. A web app can
  still require a login, a trusted certificate or an allowed browser origin.
- A browser game keeps its existing rules. Sharing a single-player game gives
  each person their own round. It does not add multiplayer.
- Chat, files and calls use separate device permissions. Voice, video and
  screen sharing during calls also depend on the browser, hardware and OS.
- The CLI can forward selected TCP services. Its MCP tools share loopback
  HTTP or HTTPS apps. They do not expose a general UDP tunnel.

Giving someone access to a web app does not grant keyboard or mouse control.
For control, use the desktop app on both computers. The host must enable
Remote control for the paired device and allow it again on that invitation.
Press Esc to release control. Stop sharing ends the session.

## Why did my friend reconnect after their invite expired?

A default invite is single-use and expires in ten minutes. Once someone
joins, Connect remembers the pairing on both computers. To take just one
app offline, choose **Stop sharing** under **Sharing**. To remove a device,
open **Devices**, choose **Permissions** next to its name, then choose
**Remove device**. Reset any reusable link they know.

Peer Link uses its own key. In **Devices**, you can allow web apps and
internet access for an active connection. Disconnecting ends those
permissions. Review your own Peer Link key separately.

## Is an account required?

Regular invites do not require an AutoYou account or subscription. Cloud
Pair uses an account. Your network, AI provider or relay operator may charge
for their own services.

Connect encrypts traffic between devices. A relay can see connection metadata
when it carries encrypted traffic. A recipient can keep copies of anything
they receive. Check what the shared app exposes before inviting someone.

## Something still looks wrong

Report the operating system and processor on both computers, the Connect
version, what you clicked and what happened. Replace private details with
made-up examples. Never post an invite, password, dashboard URL or personal
log in a public issue.

The original Connect code is available under [Apache 2.0](../LICENSE),
including for commercial use under its terms. Third-party licenses, artwork,
trademarks and hosted services have their own terms.
