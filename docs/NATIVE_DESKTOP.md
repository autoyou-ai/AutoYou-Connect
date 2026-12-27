# Share one display with another computer

Use the Connect desktop app on both computers. Pairing alone never starts a
screen share. The CLI, browser dashboard and phone apps cannot start or accept
these invitations.

## Try it with someone you trust

1. Pair two computers using **Invite someone** and **Join**. Keep both copies
   of Connect open. On the computer you want to share, close private windows
   and turn off notifications.
2. Open the other device in the sidebar and choose **Share desktop** beside
   the call buttons. Select the display. Leave both boxes clear to share
   a picture only.
3. Choose **Invite to view**. The other person selects **View desktop**.
   The picture fits their window. **Zoom in**, **Zoom out** and **Fit** change
   the view without changing your display resolution.
   Move the window to any local monitor and choose **Full screen** or press
   **F11** to hide Connect's controls. The picture keeps its proportions. If
   the two screens have different shapes, there may be black bars.
   **F11** brings the toolbar back. **Esc** or a two-finger tap also releases
   control. The host keeps a **Stop sharing** button in Connect. Anything
   visible on the shared display, including that window, is in the picture.
4. Choose **Stop sharing** on the host or **Leave** on the viewer. To show
   another display, stop and invite them again with that display selected.

**Sound** requires both people to opt in. The host chooses **Include computer
sound** and the guest chooses **Listen to computer sound**. This shares sound
from applications across the host computer. There is no microphone fallback.

**Control** gives the other person the ability to type, open files, run
programs and make changes on the host. Choosing a display limits the picture
and pointer coordinates. Keyboard input goes to the focused application,
including applications on other displays.

To allow control, the host opens **Devices**, selects **Permissions** for that
guest, enables **Remote control**, and saves. Wait for the device to reconnect.
Keep **Voice, video and desktop** enabled. The host must also allow control
on this specific invitation. The guest clicks **Take control** and can then
type, click, drag, scroll or use one finger as a pointer. **Esc** or leaving
the viewer's input area by moving keyboard focus releases control. The guest
can take control again while this share remains active. Stop sharing on the
host to end that authorization. Remove the device permission to prevent a
future grant without another permissions change.

## Platform limits

| Computer | Host | Viewer |
| --- | --- | --- |
| Linux on X11 | RandR, 24/32-bit TrueColor, XTest. Sound needs a PulseAudio-compatible output monitor. | WebKitGTK, with a PulseAudio-compatible output for sound. |
| Wayland and WSLg | Hosting disabled. To show the Windows desktop, run the Windows app on Windows. | Uses the Linux viewer. |
| Windows | Screen capture and input in the interactive user session. Sound uses output loopback. | WebView2 and the default audio output. |
| Mac | Allow Screen Recording and, for input, Accessibility. System audio needs macOS 14.2 or newer and permission. | Uses the system web view and audio output. |

The table describes the code paths. Hardware qualification is still in
progress. A locked device, protected content or an operating system prompt can
prevent access. A sound device that also acts as a microphone may be refused.
If a share closes when sound is enabled, try again without sound.

## How it works

The native app uses the existing authenticated Connect session. It installs
no additional remote desktop service. Rust handles session authorization,
capture, JPEG encoding, sound, transport and input. The packaged web view
decodes the latest frame, sizes it to the window and forwards input events.
The host fits each frame inside 1600 x 1000 at up to 10 frames per second.
An unchanged screen is refreshed every two seconds. Sound uses 48 kHz mono
16-bit PCM. The current capture and encode path runs on the CPU. The system
web view determines how the image is composited.

A share belongs to one peer, session, connection generation and screen source.
The host starts capture after acceptance. A changed display, disconnected
peer, expired grant or stalled participant ends sharing. Invitations expire
after 45 seconds. During sharing the app checks both ends every two seconds
and times out after eight seconds without a response. If the guest takes
control and sends no input for ten minutes, sharing ends on both computers.
Press **Esc** to release control and keep watching without that time limit.
Held keys and buttons are released on teardown.

The Connect desktop channel uses JPEG and PCM over the existing media lane.
It does not negotiate desktop sharing with AutoYou Server, iOS or Android.
The wire tests cover their control message shapes and separate WebRTC tests
exercise H.264, VP8 and Opus transport. Those tests do not establish end-to-end
mobile compatibility. Simultaneous multi-monitor viewing, native multi-touch,
GPU encoding and Wayland portal capture remain unimplemented.

## Reproduce the checks on Linux

Install the desktop build dependencies plus Xvfb, xauth, PulseAudio and
pactl. Run from the source root as a regular user.

```sh
python3 scripts/validate.py
bash scripts/test_desktop_x11.sh
bash scripts/test_desktop_audio.sh
```

The first opt-in test uses two loopback profiles and a private X server.
It checks a real received JPEG, pointer coordinates, a held button, keyboard
input and cleanup on disconnect. The second starts a private PulseAudio
instance with a null output and checks a known signal on its monitor. Neither
test requires the operator's normal desktop or sound hardware.

To check toolbar visibility, fullscreen exit, input mapping and disconnects
with synthetic frames, install Python Playwright and its Chromium and WebKit
browsers in a test environment. Run `python3 scripts/test_desktop_viewer.py`
and repeat with `--browser webkit`. This test simulates the native window.

For hardware testing, check real displays with mixed scaling, sound in both
directions, permission denial, revocation, display removal, long sessions and
slow links on each operating system. Measure the executable and package sizes
separately. Keep the public release description limited to verified builds.
