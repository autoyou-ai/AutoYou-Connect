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

## What this leaves open

These checks did not test a physical mobile device, restrictive networks,
camera or microphone hardware, system audio, GPU performance or remote
desktop control. A Linux window on WSLg is separate from the Windows desktop.

## Earlier development checks

The following record describes tests before the public launch. References
to unpublished packages and earlier snapshots are historical.

These results cover the local working tree and the prepared campaign, not an
external publication or certification of every supported platform.

| Check | Result |
| --- | --- |
| `python scripts/e2e_validate.py changed` | Passed, `ALL_OK (fallback gate)`: Rust workspace tests and Clippy, native-client contracts, website publication audit, release docs, maintainer-memory governance and registry integrity. Registry checks included one existing skip. |
| `cargo test -p autoyou-connect-cli` / workspace gate | Passed: protocol and origin-validation unit checks, plus two real subprocess tests. |
| `cargo clippy -p autoyou-connect-cli --all-targets -- -D warnings` | Passed. |
| `cargo build --release -p autoyou-connect-cli` | Passed on Windows x64. |
| Release executable, synthetic temporary MCP profile | Initialization, nine-tool discovery, engine startup and stdin-EOF shutdown passed over real stdio. |
| Two real MCP CLI processes on loopback | Selected local HTTP app reached the other process's forward; approved synthetic chat arrived; disconnect changed status; duplicate profile writer refused; EOF exited cleanly. |
| Browser preview, desktop and narrow viewport | Page and both illustrations loaded; narrow viewport had equal content/client widths, with no horizontal overflow. No browser console errors observed. |
| Local Rally demo | Start button changed to Jump; playing state and rendered game confirmed in the browser. Demo is single-player and silent. |
| `node --check site/connect.js` | Passed. |
| Website publication audit, release docs and `.llm` validation | Passed independently and in the required gate. |
| New copy and source text | ASCII checks passed. |
| Dependency declaration export | 805 resolved external packages, 39 expressions, none missing. Original notices and distribution compatibility still require review. |
| Scoped Apache-2.0 checks in the workspace gate | Four tests passed: complete standard text, effective license on every Cargo package, required desktop legal resources, and no conflicting first-party personal-use headers. The browser companion license/notices also match. |
| Windows NSIS package build | Passed with the Connect Apache license page and all six legal resources in the generated installer plan. Local unsigned artifact; not installed or published. |
| Windows MSIX package build and unpack | Passed with a synthetic Example identity. All six legal resources in the actual archive matched source bytes exactly; executable and package identity checks passed. Not installed or published. |
| Shell / PowerShell packaging syntax | Four shell scripts and both Windows scripts passed syntax checks. Native macOS/Linux/mobile builds remain separate acceptance work. |
| Website/legal and desktop release contracts | 34 focused checks passed. Publication audit, docs, maintainer memory and the full changed regression gate passed after the license transition. |

The protocol tests use temporary state, synthetic names and loopback networking.
They do not enroll a live device, send a real person's message, change the
installed desktop profile or use a production account/credential store.

The release CLI is built at `AutoYou-Connect/target/release/autoyou-connect.exe`.
It has not been installed into a user's harness configuration or published as a
download. The previously updated desktop installation is a separate artifact;
this source-only MCP addition does not imply it has a new CLI installed.

Remaining acceptance boundaries: distribution-specific rights/notice
review; actual sessions in each named harness; newly built macOS/Linux packages;
physical mobile devices; cross-machine WAN and restrictive-network/relay paths;
real microphone, camera and screen-sharing permissions. Existing protocol tests
do not establish those outcomes. See [SUPPORT](../SUPPORT.md) and
[HARNESSES](../HARNESSES.md).

The campaign page and draft posts have not been published or sent. Original
Connect software and original campaign/demo code are now Apache-2.0; see
[LICENSING](../LICENSING.md). Package notices and license metadata have been
updated for new builds. Previously installed or published packages retain their
accompanying terms.

The vendored dimpl tree, including upstream license texts, copyright and patch
record, was compared with the tracked source and remains unchanged. Original
code licensing and distribution-specific third-party clearance are distinct.

## Real-screen explainer evidence

- The opt-in capture fixture ran two real Connect engines with isolated
  temporary identities, a selected loopback game service and synthetic chat.
  A real forwarded HTTP request and bidirectional messages succeeded. The
  fixture was stopped after capture; installed profiles were not used.
- The silent MP4 is 60 seconds, 1920 x 1080, with eight captioned chapters,
  actual dashboard screenshots, looped game motion and a labeled conceptual
  route animation. It contains no audio track or live voice/video/AI session.
- Browser QA confirmed playable video, chapter seeking, pause and relay-path
  illustration controls. Desktop and narrow layouts had no horizontal
  overflow. No browser console errors were observed.
- The initial changed gate exposed an unavailable-service response race:
  a 502 could arrive before the HTTP client sent its request. The error path
  now waits for a bounded request head before replying. The added regression
  covers delayed and fragmented headers. All four HTTP integration tests
  passed in 30 consecutive concurrent runs. This additional source fix has not
  been installed into the desktop application.
- After that fix, `python scripts/e2e_validate.py changed` passed with
  `ALL_OK (fallback gate)`, including Rust workspace tests and Clippy,
  native-client contracts, website publication, release docs, maintainer
  memory and registry integrity. Registry integrity retained one existing
  skip.

The [claims audit](CLAIMS_AUDIT.md) and [prepared copy](EXPLAINER_COPY.md)
separate this local proof from WAN timing, all-platform acceptance, physical
mobile testing, universal cryptographic negotiation and total-cost promises.
The story and its captures are prepared local artifacts, not a publication.

## Standalone candidate qualification

Frozen source revision: `65a46d2277cebbbefa797518bf3f8846339a123f`.
The subsequent documentation receipt does not change compiled sources.

- The committed-source export contains 385 files, including its own public
  site, sample game, artwork, movie, notices and packaging helpers. Standalone
  `scripts/validate.py --check` passed. The clean source ZIP contains no compiled packages,
  parent products or Git history. Build scripts used the existing compiler
  cache; first-party crates were rebuilt from exported source paths.
- Windows x64 release CLI, desktop, real NSIS installer and portable ZIP built
  successfully. Tauri builds once, then bundles without patching the already
  signed/unsigned executable. Failed or stale installer output is rejected by
  functional PowerShell tests. Artifacts remain local and unsigned.
- The actual release CLI passed nine-tool MCP discovery, private invite
  enrollment, real forwarding of the included Local Rally game, synthetic chat
  delivery in both directions, duplicate-profile rejection, disconnect/pause
  and clean EOF shutdown. Both processes used isolated temporary test roots.
- The MSIX pack/unpack test used a synthetic Example identity, not a Store
  submission. Its identity, version and executable checks passed. Both MSIX and
  portable ZIP executables and all six legal resources matched input bytes.
- Source, installer, archive and executable hashes, byte counts and artifact
  inventories were recorded in the private candidate manifest. Cargo graph
  declarations remain distinct from binary linkage and legal clearance.
- The required changed regression gate passed. The gate-entrypoint focused
  tests also passed (29); standalone Python contracts passed (three tests,
  including separate failed and stale NSIS cases). Four shell packagers passed
  syntax checks. Maintainer-memory validation passed.

The initial preparation record above predates the standalone public repository.
Current source and live CI results are available at
[AutoYou-Connect](https://github.com/autoyou-ai/AutoYou-Connect) and its
[Actions page](https://github.com/autoyou-ai/AutoYou-Connect/actions).
[Native release qualification](../NATIVE_RELEASES.md) requires matching source
commits, tested executable hashes, archive contents, license resources and
GitHub attestations across all six native targets before download publication.

Subsequent local checks built a Windows NSIS installer and portable ZIP, ran
the shipped Windows CLI and desktop startup smoke, and installed the Ubuntu
24.04 DEB in a minimal container without network access. Its CLI and WSLg
desktop startup smoke passed. These use disposable profiles and synthetic
identities. They do not prove physical audio/capture/input or mobile/WAN
interoperability. See [native desktop status](../NATIVE_DESKTOP.md) for the
implemented Rust transport/control layer and remaining product integration.
