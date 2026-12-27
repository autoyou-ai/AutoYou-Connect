# Showing Connect to someone new

Use the game in `site/demo`. It is small enough to run with Python's built-in
web server. A guest can open it in a browser and play a round without
installing the source.

## A short demonstration

1. Run `python3 -m http.server 3000 --bind 127.0.0.1 --directory site/demo`
   from the standalone checkout. Open the page locally and play a round.
2. In Connect on the host, choose **Share an app**. Use the name `game`
   and address `http://127.0.0.1:3000`. Click **Share**.
3. Keep the invitation, QR code and dashboard URL off the recording.
   Send the invite privately to the second computer.
4. Show the guest choosing **Apps** and clicking **Open**. Each browser
   runs its own game. Send a message back to the host.
5. Stop sharing and remove the test device. Close the game server.

## What readers can try

The root README walks through the same steps. The site includes a playable
copy of the game and a captioned minute-long walkthrough. Running the game
directly on the site demonstrates the gameplay. Running it through two
paired profiles demonstrates the connection.

For a recording, use disposable profiles named **Captain Cache** and **Bug Whisperer**. The fixture
in `tools/capture_demo.py` runs two instances of the real CLI on loopback.
Never publish its temporary profile directory.
