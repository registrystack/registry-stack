// SPDX-License-Identifier: Apache-2.0
//! The `AGENTS.md` that `init` writes into every project it creates.
//!
//! It sends an AI coding tool to the documentation of the installed version.
//! The text names no version, because nothing rewrites the file after an
//! upgrade. The file is not project source: the compiler never reads it, so it
//! changes neither the registry revision nor a package.

use std::collections::BTreeMap;

pub(crate) const PATH: &str = "AGENTS.md";

const TEXT: &str = "<!-- BEGIN:bregctl-agent-rules -->

## This is a Base Registry Engine project

Keys, commands and file structure change between versions and may differ from your training data. Read the documentation of the installed version before you write any configuration.

- Run `bregctl --version`. The documentation of a release is at `https://docs.registrystack.org/v/VERSION/`, with that number in place of VERSION. For a nightly or development build it is at `https://docs.registrystack.org/dev/`.
- If that address does not answer, the release is no longer online. Use `https://docs.registrystack.org/`, which describes the newest release.
- `llms.txt` there lists all pages.

Start with `service.yaml` if the project has one. It names the roles and the project of each product. Add a role or a product there first, then write the file of that product, which holds its own rules. For Base Registry Engine that file is `registry.yaml`. Read these two pages of the documentation first:

- `configure/run-a-project-with-rstack-dev.md` explains `service.yaml`.
- `configure/breg.md` explains `registry.yaml`.

Run `bregctl check` after each change to `registry.yaml`. If `rstack` is installed, also run `rstack dev check`. It checks `service.yaml` and all products together. Where a check disagrees with a page, the check is right.

Ask a person before you widen who can read or change data.

<!-- END:bregctl-agent-rules -->
";

/// Adds the file to those `init` is about to write.
pub(crate) fn add(files: &mut BTreeMap<String, Vec<u8>>) {
    files.insert(PATH.to_owned(), TEXT.into());
}
