# Using and sharing AutoYou Connect

You can run, modify, sell and redistribute the original Connect software
under the [Apache License, Version 2.0](../LICENSE). You do not need a
separate commercial agreement to use the covered code. The license includes
a patent grant subject to section 3 and the warranty and liability terms in
sections 7 and 8. The full license controls.

## If you distribute a copy

- Give recipients a copy of the license. Keep the applicable copyright,
  patent, trademark and attribution notices in any source you distribute.
- Mark the files you changed. Carry forward the applicable attributions
  from [NOTICE](../NOTICE) as described in section 4.
- Include the terms and notices for the components you ship. The native
  downloads include the dependency inventory, upstream license texts and
  source links. Read the [third-party notices](../THIRD-PARTY-NOTICES.md)
  when choosing which components to redistribute.
- Use your own signing credentials and store identities. Section 6 limits
  trademark use. A fork must not imply endorsement.

## What the license covers

The grant covers original Connect code, runtime artwork, tests, build
scripts and documentation, including the desktop app, CLI, FFI and adapters.
It also covers the original website, demo game, interactive walkthrough
code and chapter data in `site/`. The app icon and its website copy carry
the same copyright grant. Trademark rights remain separate. Captures show
the Connect interface and demo profiles. Generated campaign illustrations
are outside the code grant. See the [artwork notes](launch/ARTWORK.md).

Libraries retain their licenses. The local `vendor/dimpl` fork includes
its upstream MIT and Apache-2.0 terms, notices and change history. Provider
logos, operating system components, hosted services and separate products
retain their own terms. The license here applies to this source and builds
from it. Earlier releases retain the terms they shipped with.

## Checking the distribution

Run `python3 scripts/validate.py --check` to check the lockfile, bundled
notice hashes, license inventory and release inputs. The
[dependency inventory](launch/dependencies.json) covers every supported
target. Packages vary by system. Each release also provides records for
individual packages. The inventory describes the resolved packages.
License compatibility still depends on what you distribute.
