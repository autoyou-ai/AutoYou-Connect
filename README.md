# AutoYou Connect

**Let a friend try the app running on your computer.** Send a private invite.
They open your app in a browser while you keep coding. Both of you need
Connect. Neither of you needs an account for an invite.

Want to fix a bug together? Show one screen or invite them to take control.
For game night, share the track files and let a model on your computer
answer questions about the rules. You choose what to share.

![A game running on localhost reaches a friend's browser through Connect](site/assets/share.svg)

## Download

Pick **one installer** on each computer. Different systems can connect to each other.

[Choose an installer on the latest release page](https://github.com/autoyou-ai/AutoYou-Connect/releases/latest). Use the Windows setup EXE, the Mac DMG or the Ubuntu DEB for your processor. WSL2 uses the Ubuntu package.

Check the signing details on the release page. Windows may warn you about
an unsigned installer. Mac builds marked ad-hoc have no Apple notarization.
Keep your system protections enabled.

<details>
<summary>Which one do I need? How do I install it?</summary>

- **Windows** - In Settings, open System, then About. Choose Intel or AMD for
  an x64 processor, or Arm for ARM64. Run the setup EXE. The app uses WebView2.
- **Mac** - Open About This Mac. An M-series chip means Apple silicon.
  Open the DMG and drag AutoYou Connect into Applications.
- **Ubuntu 24.04 or newer** - Run `dpkg --print-architecture`. Choose Intel or AMD for
  `amd64` and Arm for `arm64`. From the download folder, run
  `sudo apt install ./filename.deb`, replacing `filename.deb` with your file.
  The packages are built on Ubuntu 24.04.
- **WSL2** - Use the Ubuntu package inside Ubuntu. WSLg displays the app.
  To run it on the Windows side, choose the Windows installer instead.

[Release notes and SHA-256 checksums](https://github.com/autoyou-ai/AutoYou-Connect/releases/latest)

</details>

## Share your first app

Suppose you're making a browser game. You can already play it at
`http://127.0.0.1:3000`. [Watch the one-minute walkthrough](https://autoyou-ai.github.io/AutoYou-Connect/story/)
or follow along with a friend.

1. **On your computer**, choose **Share an app**. Enter `local-rally` and the address
   above, then click **Share**. Use your own app's address if it differs.
2. Choose **Invite someone**. Send the link privately to your friend.
   The default link works once and expires in ten minutes.
3. **On their computer**, your friend clicks **Join**, pastes the link and
   selects **Connect**. They choose your computer, open **Apps** and click
   **Open** next to the game. They can play without installing your project.

<img src="site/assets/open-game.jpg" alt="The guest opens local-rally from the Apps tab under Captain Cache" width="800">

**When you're done**, choose **Stop sharing** under **Sharing**. To prevent a
paired device from reconnecting, open **Devices**, choose **Permissions** next
to its name, then **Remove device**. Reset any reusable link they know too.
An expired invite does not end a pairing.

On the joining device, **Stop reconnecting** cancels a pending connection and
keeps the computer saved. Choose **Connect** to resume. **Leave and forget**
removes the pairing from that device.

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

Your friend needs a live connection to play this way. You can also send a
`.aygame` file, but Connect has no offline player for those packages.

</details>

## Show your screen

Open your friend's conversation in the desktop app. Choose **Share desktop**,
select one monitor and click **Invite to view**. Your friend chooses **View
desktop**. The viewer starts in a window. Move it to another monitor and
press **F11** to hide all Connect controls. **Esc** brings them back and
releases control. [Try the window and full screen preview](https://autoyou-ai.github.io/AutoYou-Connect/#desktop).

- **Viewing** starts with a separate invitation. Close private windows first.
  The guest sees notifications and anything else on that display. Select
  **Stop sharing** to end the session. To switch displays, invite them again.
- **Computer sound** is optional on both ends. It includes sound from all apps.
- **Control** lets a guest use your keyboard and pointer across the computer.
  Only offer it to someone you trust. Enable **Remote control** under
  **Devices > Permissions**, save and reconnect. Offer control when you
  invite them. Your guest can then choose **Take control**.

One guest can view one display at a time. Both people use the Connect desktop
app. Windows, macOS and Linux with X11 can host. Wayland and WSLg can view.

## Make an agent for game night

Put the rules, a start time and the track files in one place. Answer your
friends yourself, or let a model on your computer answer from your notes.

1. In **Personal Agents**, select **Create agent**. Call it **Byte Club**
   and choose **Game night**. Leave **I will reply** selected to start.
2. Choose **Add**. Write a note like "Three laps. First across the line wins."
   Add an event, a reminder, a recording or a folder of photos and game files.
   Files are copies. Editing the originals won't change what friends see.
3. Connect with a friend. Open **Share** inside Byte Club. Choose **View**
   next to their device and confirm. They open **Personal Agents > Shared
   with me** and select Byte Club. Choose their conversation to reply.

![A friend asks how many laps to race while the rules and track folder sit beside the chat](site/assets/byte-club.png)

**View** includes asking questions and downloading items. **Edit and add**
also lets a friend write notes, change dates, rename files and add content.
**Admin** also allows deleting items. Only you control instructions, models
and access. Each device has its own conversation. Everyone with access sees
all current and future items in that agent. Set access to **No access** to
stop sharing. Friends can keep copies they already saved.

<details>
<summary>How do I use a local model, with or without a friend?</summary>

Run Ollama with a local GGUF or Safetensors chat model, or start
llama.cpp's `llama-server` with a local chat model.
Open **Agent settings**, select the service, check its port and choose
**Find models**. You can download a model through Ollama. Check its license
and disk requirements first. Once installed, you can chat privately offline.
Connect uses the running service on this computer. Model files are separate.

**In newer source builds**, **Local AI** and **Agent settings** also let you
choose how a model responds. New setups use **Auto** thinking and **As generated** replies.
Existing setups keep their behavior until you edit them.

- **Thinking** can improve harder answers and take longer. Auto asks Ollama
  for thinking on supported models. Choose **On**, **Off** or an effort
  level reported by the model. Some models use their lowest level for Off.
  With llama.cpp, Auto uses the template default. Explicit choices require
  a template that supports them.
- **Stream replies** shows the answer as it arrives. Choose **All at once**
  to wait for the full answer. The thinking indicator contains no reasoning
  text. Updated Connect peers can see progress on approved Local AI questions
  and shared agent questions. Older peers receive the final answer.

Set **Questions from devices** to **Let the model reply** to answer
automatically. The model can use a limited amount of shared text and recent
messages from that thread. It cannot open attachments. Keep secrets out of
instructions and notes. Models can repeat them or give a wrong answer.

For an ordinary direct chat, choose **Replies** and pick your agent.
This can reveal information from its notes to that person even if you
haven't shared the collection. It ends when you disconnect. Both people
can choose their own assistant. Shared use needs a live connection.

</details>

<details>
<summary>What about dates, storage and larger files?</summary>

Open a saved event or reminder and choose **Calendar file**. Import the file
into a compatible calendar to use its alerts. Times are local. Connect does
not send invitations or schedule system notifications.

The local Connect profile stores agent instructions, content and recent
conversations. It keeps the last 40 messages per thread. You can have 24
agents with 256 items each. Attachments are limited to 256 MiB each and
1 GiB total. Use the regular Files tab for larger transfers.

</details>

## Approve individual model questions

If you want to approve each question, share a local model on its own.
Open **Personal Agents**. Nothing is shared on a fresh installation.
Run Ollama with a local GGUF or Safetensors chat model on this computer.

1. Choose **Set up Local AI** and **Find models**. Pick one, add instructions
   and click **Save model**. Use **Try privately** to check its answers.
   Keep secrets out of the instructions. A model can repeat them.
2. Turn on **Share**. Choose **Manage devices** to allow a paired device,
   or **Invite a device** to pair a new one.
3. Your friend opens **Devices and questions** and clicks **Ask**. Read
   their question in **Approvals**. Choose **Allow once** to run it.

Connect sends text to the local model one question at a time. AutoYou
Server is optional. If you connect one, you only see the agents its owner
makes available to this device.

For a server on another computer, use its HTTPS address and a trusted
certificate. For Peer Link, Cloud Pair or an agent invitation, open
**Ways to connect** and expand **More ways to connect**.

## Keep in touch

Send files, chat or start a call while you test. Calls depend on browser
support and device permissions. Connect follows your system colors by
default. [Try the six themes](https://autoyou-ai.github.io/AutoYou-Connect/#appearance)
or change yours under **Settings > Appearance**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/assets/themes/dark.jpg">
  <img src="site/assets/themes/light.jpg" alt="Two friends in Connect chat trying to get past the first hurdle in Local Rally" width="800">
</picture>

## What can they access?

Your friend can use the buttons, read the pages and download anything a
shared app serves. Check your apps and permissions before inviting someone.
Keep admin panels and development consoles private. Sharing a web app alone
gives your friend no control over your desktop.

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
If you run Docker, you can [host a space](platforms/docker/README.md) or
[run your own invite relay](platforms/docker/relay/README.md).

Open **Auto Pair** on Home or **Ways to connect** in the sidebar. Your devices appear first. To add your own computer over Local Pair, Cloud Pair or Bluetooth, use its password and a current six-digit authenticator code. Choose one to open its conversation, use **Pair on this network** for Local Pair, or open **Peer Link** to exchange invitations. The **Your space** shortcut appears when you host a space. Start voice or video calls with a connected person from their conversation. AutoYou Cloud is optional and is absent from the Mac App Store build.

**Peer Link** uses its own key. Accepting a link leaves your own key
unchanged. To share web apps or internet access, open **Devices** and
enable those permissions for the current connection. They expire when
the connection closes. Use a regular invite to save device permissions.

</details>

## From the terminal

Install Rust 1.91 or newer. On Ubuntu also run
`sudo apt-get install build-essential pkg-config libdbus-1-dev`. Then run `cargo build --release --locked -p autoyou-connect-cli`
in the source folder to build the CLI. With `target/release` on your path,
share the same game with one command.

```sh
autoyou-connect host --share local-rally=http://127.0.0.1:3000
```

Keep the dashboard URL private. Send only the invite. You can also run
`autoyou-connect mcp` from a local MCP client to manage sharing and chat.

For a source build, start with [the contributor guide](CONTRIBUTING.md).
Community standards are documented in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Release numbers (`81.9.x`) follow the AutoYou release train; see
[CHANGELOG.md](CHANGELOG.md) for version history.
Original Connect code is available under [Apache 2.0](LICENSE).

See [AY/1 pairing links](docs/AY.md) for the shared invitation format and approval flow.
