# AutoYou Connect third-party notices

This software is based in part on the work of the Independent JPEG Group.
The desktop build uses jpeg-encoder. Its MIT, Apache and IJG terms are
included in the bundled Cargo notices.

Original Connect software is licensed under [Apache-2.0](LICENSE). Separately
licensed dependencies, assets, runtimes and services retain their terms. This
file is not a substitute for the applicable license texts or source obligations.

## Vendored dimpl

`vendor/dimpl` is derived from [dimpl](https://github.com/algesten/dimpl),
copyright its upstream authors and contributors. It retains its upstream
`MIT OR Apache-2.0` grant. Preserve `vendor/dimpl/LICENSE-MIT.txt`,
`vendor/dimpl/LICENSE-APACHE.txt`, upstream copyright notices and the existing
`AUTOYOU-PATCH.md` / patch record. The Connect licensing change does not replace
or remove that dual-license choice. Binary bundles include both license texts
under `licenses/dimpl/`.

## Vendored Bluetooth peripheral

[ble-peripheral-rust](https://github.com/rohitsangwan01/ble-peripheral-rust)
is copyright 2024 Rohit Kumar. Its MIT license is in
`vendor/ble-peripheral-rust/LICENSE` and the bundled Cargo notices. The
[change record](vendor/ble-peripheral-rust/AUTOYOU-PATCH.md) describes the iOS
linker correction.

## Rust dependency declarations

[Dependency inventory](docs/launch/dependencies.json) records the resolved Cargo
workspace graph without local machine paths. Packaged copies are at
`licenses/dependencies.json`. It includes platform-conditional dependencies and
is not a binary-specific SBOM or a license-compatibility opinion. Cargo source
packages retain their own license files and notices. Redistributions must carry
the notices, license texts and any other materials required by the components
actually included. An inventory alone does not satisfy every obligation.

Binary packages also carry `licenses/cargo-notices.zip`. It contains preserved
crate/upstream redistribution texts, author metadata and `CARGO-LICENSES.json`
with source access URLs and notice hashes for the resolved Cargo graph. Missing
crate license files are collected from the upstream commit recorded by Cargo;
declared Apache-2.0 alternatives, MPL-2.0 and Unlicense texts can use the pinned
SPDX license text. Unchanged MPL-covered source remains available under MPL-2.0
at the versioned source URLs in that inventory. The validation gate rejects a
stale lockfile, altered notices or a mismatched dependency inventory.

Maintainers regenerate this bundle with `python scripts/collect_licenses.py`
and the declarations with `python scripts/export_dependency_inventory.py
--output docs/launch/dependencies.json`, then review the result. Collection
uses Cargo's registry and GitHub's public API, with optional GitHub CLI
authentication. Normal builds use the checked-in
bundle and do not need to contact upstream license repositories.

## Sign-in artwork

The bundled `oauth-google.svg`, `oauth-apple.png` and `oauth-github.svg` are
provider-supplied assets, not original Apache-2.0 Connect artwork:

- Google sign-in button: [Google Identity branding guidance](https://developers.google.com/identity/branding-guidelines),
  official `signin-assets.zip`, Light / text Yes / Square variant.
- Apple sign-in button: [Sign in with Apple on other platforms](https://developer.apple.com/documentation/signinwithapple/incorporating-sign-in-with-apple-into-other-platforms),
  official Apple button image service; preserve its approved appearance.
- GitHub Invertocat: [GitHub brand toolkit](https://brand.github.com/foundations/logo),
  official `GitHub_Logos.zip`, black mark.

Provider names, marks and artwork remain subject to their branding/usage terms.
They are not relicensed by the Connect code license. See
[INTEROPERABILITY](docs/INTEROPERABILITY.md) for integration and provenance URLs.

## Platform runtimes and branding

WebView2, WebKit/GTK, system media components, OS services and optional hosted
providers have their own terms and platform requirements. System prerequisites
are not relicensed by this project. Project and company trademarks and logos
are distinct from the covered code. Generated campaign illustrations are outside
the code grant; see [LICENSING](docs/LICENSING.md) and
[ARTWORK](docs/launch/ARTWORK.md).
