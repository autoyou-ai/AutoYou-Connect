# What was tested

The six desktop builds in the [public release](https://github.com/autoyou-ai/AutoYou-Connect/releases/latest)
ran on matching Windows, macOS and Ubuntu processors. Each passed the CLI
protocol checks and shipped desktop startup. The installed Windows x64 and
Ubuntu x64 binaries also paired across Windows and WSL2. They exchanged chat,
forwarded HTTP and WebSocket traffic and transferred files in both directions.
The received 8 MiB and 5 MiB files matched their source hashes.

The [first native workflow](https://github.com/autoyou-ai/AutoYou-Connect/actions/runs/52102512193)
reported a publishing failure after its native jobs succeeded. The publisher
was fixed, then the same draft was verified and published with the original tag.
The first release's 50 uploaded files were downloaded anonymously and checked.
The verification records are now distributed together.

The walkthrough uses two temporary profiles on a single Windows PC. It shows
the dashboard, pairing, chat and opening a shared game. A separate test of the
published Windows CLI used the guest's Apps tab to start the game in a browser.

## Repeatable checks

Run `python scripts/validate.py` to verify the lockfile and notices, check documentation links, run the isolated workspace tests and enforce Clippy warnings. The native build compares packaged executables with the binaries that passed startup and protocol tests. See [native qualification](../NATIVE_RELEASES.md).
