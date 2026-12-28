# Native GitHub releases

The standalone repository's `release.yml` builds Windows x64 and ARM64, macOS
Apple Silicon and Intel, and Ubuntu x64 and ARM64 on matching native runners.
Every job checks out one resolved source commit. Ordinary source pushes run
validation; release publication is triggered by a matching version tag or an
explicit publish dispatch after qualification.

Run the workflow with `publish=false` to build candidates. The output contains
installers/archives, checksum sidecars, dependency inventories and one native
build receipt per target. A receipt identifies executable OS/CPU headers and
the hashes that passed the CLI and desktop startup checks. A cross-compilation
alone cannot produce a qualified native receipt.

We aim to keep each uncompressed desktop and CLI executable at or below
50 MB (50,000,000 bytes). Larger builds show a warning with the target
platform, component and byte count. They remain eligible for release.
Use the actual installer size when quoting a download size.

The publish job requires all six targets, rejects mixed commits and versions,
verifies the actual asset bytes, and checks GitHub's remote asset digests before
and after publishing. A failed target blocks the release. Existing public
releases are not overwritten. GitHub provenance is attached to public builds.
Before any publication, the publisher also verifies each receipt's GitHub
attestation against this repository, the native release workflow and the exact
source commit. It rejects self-hosted provenance. Archive payload checks bind
the packaged executables and license resources to their tested hashes.
Windows qualification also checks normal and delay-loaded PE imports and
rejects executables that need a separately installed Visual C++ runtime. The
packager links the CLI's CRT statically, matching Tauri's desktop policy.
WebView2 remains the documented GUI runtime prerequisite.

Windows source candidates retain `UNOFFICIAL-UNSIGNED` labels when no
Authenticode identity is configured. Ad-hoc Apple candidates retain
`UNOFFICIAL-ADHOC` labels and are not notarized. Store publication and production
signing are separate operations. This workflow does not submit to a store or
change a developer account.

## Public downloads

The release has one installer for each supported system and processor,
plus a single `SHA256SUMS` covering the six installers. GitHub also adds
two source archives. Older releases may list additional files.

Native jobs still build and check all fourteen packages, including the
portable archives and Mac CLI builds. They are available as temporary
workflow artifacts. The publisher verifies all six attested receipts before
creating a tag. It can save the receipts, individual checksums, dependency
inventories and qualification report with `--records-dir DIR`. Use a separate
directory outside the candidate folder. The publish job keeps the resulting
`Build-verification.zip` in Actions, separate from the installer list.

To verify an installer directly, substitute its filename and the full commit
behind the release tag. The release workflow attests each installer as well
as the corresponding build receipt.

```sh
gh attestation verify ./INSTALLER --repo autoyou-ai/AutoYou-Connect \
  --signer-workflow autoyou-ai/AutoYou-Connect/.github/workflows/release.yml \
  --source-digest FULL_COMMIT_SHA --deny-self-hosted-runners
```

After a successful publication update the direct links in `README.md` and
`site/index.html` together. Keep them on the last working tag until downloads
have been verified. The source validation checks both lists.

## Local qualification

Start from a clean, committed standalone checkout on the matching OS and CPU.
Install the build prerequisites in the platform README, the pinned Rust
toolchain, Python, and cargo-tauri on Windows. Linux GUI tests need a usable
display and session bus; a CI machine can use Xvfb and `dbus-run-session`.

```sh
python scripts/validate.py
python scripts/build_release.py --target x86_64-unknown-linux-gnu --output /tmp/connect-release
```

Use a new output directory for each candidate. The build refuses stale output.
The target list is declared in `scripts/release.py`; select the native Windows,
macOS or ARM64 target when running on that host.

The desktop smoke sets `AUTOYOU_TEST_ROOT` and
`AUTOYOU_CONNECT_DESKTOP_SMOKE=1`, loads the shipped WebView UI, verifies its
native engine IPC initialization, writes an isolated report, and exits. It
does not grant screen/audio/input permissions. A normal application launch has
no smoke output or automatic shutdown.

## Coverage boundaries

Binary identity, native startup, protocol tests, hashes and build provenance are
different checks. Native startup does not prove physical screen capture,
computer-audio loopback, multi-monitor geometry, input injection or mobile
interoperability. Those require feature-specific integration tests and the
intended OS permissions and hardware. Release notes and the support matrix must
describe the evidence that actually passed.
See [native desktop implementation status](NATIVE_DESKTOP.md) for the Rust
desktop sharing, its two-profile checks and platform limits.

The public product publisher is AutoYou Connect contributors. Existing
copyright/attribution and third-party notices remain in the legal resources;
optional product branding does not change those license obligations.
