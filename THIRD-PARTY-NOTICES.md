# AutoYou Connect third-party notices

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

## Rust dependency declarations

[Dependency inventory](docs/launch/dependencies.json) records the resolved Cargo
workspace graph without local machine paths. Packaged copies are at
`licenses/dependencies.json`. It includes platform-conditional dependencies and
is not a binary-specific SBOM or a license-compatibility opinion. Cargo source
packages retain their own license files and notices. Redistributions must carry
the notices, license texts and any other materials required by the components
actually included. An inventory alone does not satisfy every obligation.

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
are not relicensed by this project. AutoYou/OpenStorey marks and existing logos
are distinct from the covered code. Generated campaign illustrations are outside
the code grant; see [LICENSING](docs/LICENSING.md) and
[ARTWORK](docs/launch/ARTWORK.md).
