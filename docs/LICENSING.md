# AutoYou Connect licensing

Original first-party Connect software and runtime UI assets, tests, build scripts and documentation
under `AutoYou-Connect/` are licensed under the [Apache License, Version 2.0](../LICENSE).
The monorepo root license explicitly excludes these covered materials from its
source-available personal-use terms. Cargo packages declare `Apache-2.0`.

Apache-2.0 permits use, modification and redistribution of the covered software,
including commercial use, subject to its terms. There is no personal-use-only,
training-use, enterprise-agreement or no-fee restriction on that covered code.
The standard Apache license text is used without additional code restrictions.

## Scope

- Covered: original software and runtime UI assets, tests, build scripts and documentation in the
  Connect workspace, including its desktop app, CLI, FFI and platform adapters.
- Also covered: original `index.html`, `connect.css`, `connect.js` and
  `demo/index.html` in `site/`. This makes the campaign
  page and sample game code reusable under the same license. Its copy of the
  runtime icon, `assets/connect-icon.png`, carries the same copyright grant.
- Original explainer HTML, CSS, JavaScript and chapter data under
  `site/story/` also use Apache-2.0. Actual UI captures
  derive from the covered runtime UI; generated conceptual campaign artwork
  remains distinct. The captured demo contains no live user profile or media.
- The standalone `site/` carries these same original campaign/demo sources,
  captures and explainer. The monorepo website is a deployment copy; no parent
  checkout is required to preview the included public materials.
- Third-party dependencies and vendored material keep their own licenses.
  `vendor/dimpl` retains MIT OR Apache-2.0 and its existing attribution/patch
  record. Provider sign-in buttons and marks retain their provider terms.
- AutoYou/OpenStorey names and logos remain trademarks. Apache-2.0 section 6
  governs the trademark boundary; it is not an extra restriction on the code.
- Generated campaign illustration PNGs are not software and are outside this
  code-license grant. Their generation briefs and provenance remain documented.
  The existing runtime logo and its `connect-icon.png` copy retain trademark
  terms separately from the Apache-2.0 copyright grant for those runtime assets.
- Other monorepo clients, `v2/`, `autoyou-core/`, hosted services, credentials and
  unrelated materials are outside this change. AutoYou Server has its separate
  Apache-2.0 license in its own repository.

## Distribution

Include `LICENSE`, applicable copyright/attribution, `NOTICE`, prominent notices
for changed files and the third-party materials required by the components you
distribute. See [THIRD-PARTY-NOTICES](../THIRD-PARTY-NOTICES.md). Official signing,
hosted-service access and provider approval do not come with a source license.
Source forks and commercial distributions are permitted under Apache-2.0;
do not imply they are official or endorsed.

Desktop packaging carries the Connect license and notices rather than the
monorepo's personal-use license. The dependency inventory and both dimpl license
texts accompany the legal bundle. Mobile FFI output carries matching notices.
Dependencies and bundled runtimes still require distribution-specific review.

This licensing change applies to source carrying the new grant and new builds
from it. It does not silently replace the terms shipped with older installed or
published binaries. No publication or installation is performed by changing
these files.

## Dependency review

[The inventory](launch/dependencies.json) records 805 resolved external packages
and 39 declared license expressions with no missing expressions. It is not a
compatibility clearance or binary-specific bill of materials. Reproduce it from
the repository root with:

```sh
python AutoYou-Connect/scripts/export_dependency_inventory.py --output AutoYou-Connect/docs/launch/dependencies.json
```

The source is the [official Apache-2.0 text](https://www.apache.org/licenses/LICENSE-2.0.txt).
Keep its wording intact and preserve upstream notices when packaging.
