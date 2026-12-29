// SPDX-License-Identifier: Apache-2.0
//! The `AGENTS.md` that `init` writes into every project it creates, and what
//! `init` says when a service already exists. The text is shared by every
//! product. The compiler never reads the file, so it changes neither the
//! registry revision nor a package.

use std::collections::BTreeMap;
use std::path::Path;

use registry_breg::Diagnostic;
use registry_platform_config::starter::{StarterProduct, AGENT_RULES_FILE};

pub(crate) const PATH: &str = AGENT_RULES_FILE;

pub(crate) const PRODUCT: StarterProduct = StarterProduct {
    tool: "bregctl",
    name: "Base Registry Engine",
    manifest: "registry.yaml",
    page: "configure/breg.md",
    check: "bregctl check .",
    entry: "breg: {projects: {PROJECT: {path: DIRECTORY}}}",
};

/// Adds the file to those `init` is about to write.
pub(crate) fn add(files: &mut BTreeMap<String, Vec<u8>>) {
    files.insert(PATH.to_owned(), PRODUCT.agent_rules().into());
}

/// Adds to a refused destination that holds a service what to do instead.
pub(crate) fn explain_refusal(destination: &Path, mut diagnostic: Diagnostic) -> Diagnostic {
    if let Some(note) = PRODUCT.join_existing_service(destination) {
        diagnostic.message = format!("{}; {note}", diagnostic.message);
    }
    diagnostic
}
