# AutoYou Connect

**Let a friend try the web app running on your computer.** You both open Connect.
You send a private invite. They use the app in their browser while you keep it
running locally. Neither of you needs an AutoYou account for this.

![A game running on localhost reaches a friend's browser through Connect](site/assets/share.svg)

## Download

Pick **one installer** on each computer. Different systems can connect to each other.

| Computer | Download |
| --- | --- |
| Windows | [Intel or AMD](https://github.com/autoyou-ai/AutoYou-Connect/releases/download/v81.9.2/AutoYou-Connect-81.9.2-Windows-x64-UNOFFICIAL-UNSIGNED-setup.exe) / [Arm](https://github.com/autoyou-ai/AutoYou-Connect/releases/download/v81.9.2/AutoYou-Connect-81.9.2-Windows-arm64-UNOFFICIAL-UNSIGNED-setup.exe) |
| Mac | [Apple silicon](https://github.com/autoyou-ai/AutoYou-Connect/releases/download/v81.9.2/AutoYou-Connect-81.9.2-macOS-arm64-UNOFFICIAL-ADHOC.dmg) / [Intel](https://github.com/autoyou-ai/AutoYou-Connect/releases/download/v81.9.2/AutoYou-Connect-81.9.2-macOS-x86_64-UNOFFICIAL-ADHOC.dmg) |
| Ubuntu or WSL2 | [Intel or AMD](https://github.com/autoyou-ai/AutoYou-Connect/releases/download/v81.9.2/AutoYou-Connect-81.9.2-Ubuntu-x86_64.deb) / [Arm](https://github.com/autoyou-ai/AutoYou-Connect/releases/download/v81.9.2/AutoYou-Connect-81.9.2-Ubuntu-arm64.deb) |

Windows builds are unsigned. Mac builds are ad-hoc signed and have no Apple
notarization. Your computer may warn you or block installation.

<details>
<summary>Which one do I need? How do I install it?</summary>

- **Windows** - In Settings, open System, then About. Choose Intel or AMD for
  an x64 processor, or Arm for ARM64. Run the setup EXE. The app uses WebView2.
- **Mac** - Open About This Mac. An M-series chip means Apple silicon.
  Open the DMG and drag AutoYou Connect into Applications.
- **Ubuntu** - Run `dpkg --print-architecture`. Choose Intel or AMD for
  `amd64` and Arm for `arm64`. From the download folder, run
  `sudo apt install ./filename.deb`, replacing `filename.deb` with your file.
  The packages are built on Ubuntu 24.04.
- **WSL2** - Use the Ubuntu package inside Ubuntu. WSLg displays the app.
  To run it on the Windows side, choose the Windows installer instead.

[Portable versions, command-line downloads and checksums](https://github.com/autoyou-ai/AutoYou-Connect/releases/latest)

</details>

## Share your first app

Suppose you're making a browser game. You can already play it at
`http://127.0.0.1:3000`. [Watch the one-minute walkthrough](https://autoyou-ai.github.io/AutoYou-Connect/story/)
or follow along with a friend.

1. **On your computer**, choose **Share an app**. Enter `game` and the address
   above, then click **Share**. Use your own app's address if it differs.
2. Choose **Invite someone**. Send the link privately to your friend.
   The default link works once and expires in ten minutes.
3. **On their computer**, your friend clicks **Join**, pastes the link and
   selects **Connect**. They choose your computer, open **Apps** and click
   **Open** next to the game. They can play without installing your project.

<img src="site/assets/open-game.png" alt="The guest's Apps tab shows game with its Open button" width="615">

**When you're done**, choose **Stop sharing** under **Sharing**. To prevent a
paired device from reconnecting, open **Devices**, choose **Permissions** next
to its name, then **Remove device**. Reset any reusable link they know too.
An expired invite does not end a pairing.

<details>
<summary>Try the included game if you don't have an app running</summary>

[Play Local Rally](https://autoyou-ai.github.io/AutoYou-Connect/demo/) in your browser first.
To share your own copy, run these commands on the host with Git and Python 3 installed.
Use `python` in place of `python3` on Windows if needed.

```sh
git clone --depth 1 https://github.com/autoyou-ai/AutoYou-Connect.git
cd AutoYou-Connect
python3 -m http.server 3000 --bind 127.0.0.1 --directory site/demo
```

Open `http://127.0.0.1:3000` and click **Start game**. Each browser plays its
own round of Local Rally. Leave that terminal open while you share. Press
Ctrl+C to stop the game server.

</details>

## What can they access?

Connect forwards requests to the web app you share. Your friend can use its
buttons, read its pages and download anything it serves. Check the apps and
permissions on your device before inviting someone. Keep admin panels and
development consoles private.

You can also chat, send files and make calls. Voice, video and screen sharing
depend on browser support and device permissions. Sharing a web app gives
your friend no control over your desktop.

<details>
<summary>What if the app won't open?</summary>

Check that both computers are awake, connected and running Connect. Try the
same address in a browser on the host. If the app redirects to a fixed host
name or rejects the guest's browser address, review its allowed origins and
redirect settings. Connect forwards HTTP, HTTPS and WebSockets. Your app's
login and browser security rules still apply.

</details>

<details>
<summary>Where does the traffic go?</summary>

Connect encrypts the connection between devices. When a direct path is
unavailable, a relay can carry the encrypted traffic and see connection
metadata. You can keep the app on your computer without publishing its port
on the internet. Stop the host and the app goes offline for your friend.

**Peer Link** is a separate way to pair. It uses its own key and can open
everything you share, regardless of the invite password and individual
device permissions. Use a regular invite for the steps above.

</details>

## From the terminal

With the CLI on your path, share the same game with one command.

```sh
autoyou-connect host --share game=http://127.0.0.1:3000
```

Keep the dashboard URL private. Send only the invite. You can also run
`autoyou-connect mcp` from a local MCP client to manage sharing and chat.

For a source build, start with [the contributor guide](CONTRIBUTING.md).
Original Connect code is available under [Apache 2.0](LICENSE).
