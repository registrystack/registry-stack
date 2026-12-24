// SPDX-License-Identifier: Apache-2.0

//! The `configurationRevision` of every requirement in the shipped packages
//! and in two packages built for the declarations no shipped one has,
//! as the released v0.61.0 programs computed it.
//!
//! Callers send the revision they reviewed with each request, and Evidence
//! refuses any other. A revision that moves while its package does not
//! therefore strands every caller at a program upgrade.

use std::collections::BTreeMap;
use std::path::Path;

use registry_evidence::bundle::{evidence_package_limits, Bundle};
use registry_platform_config::verify_package;
use serde::Deserialize;

/// The `packageDigest` and `requirements` that
/// `evidence bundle-check --bundle <path> --json` of v0.61.0 reported, by
/// package path from the repository root.
const RELEASED: &str = include_str!("golden/configuration_revisions_v0.61.0.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Released {
    package_digest: String,
    configuration_revisions: BTreeMap<String, String>,
}

#[test]
fn an_unchanged_package_keeps_the_revisions_an_earlier_release_gave_it() {
    let released: BTreeMap<String, Released> = serde_json::from_str(RELEASED).unwrap();
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (path, released) in released {
        let root = repository.join(&path);
        let package =
            verify_package(&root, &evidence_package_limits(), "evidencectl package").unwrap();
        assert_eq!(
            package.digest(),
            released.package_digest,
            "{path} was edited, so its recorded values no longer apply. Record both again with the \
             latest released program that loads the edited package."
        );
        let bundle = Bundle::load_as_found(&root, &package).unwrap();
        let revisions: BTreeMap<String, String> = bundle
            .config
            .requirements
            .iter()
            .map(|requirement| {
                let revision = bundle.configuration_revision(&requirement.id).unwrap();
                (requirement.id.clone(), revision.to_owned())
            })
            .collect();
        assert_eq!(
            revisions, released.configuration_revisions,
            "{path} did not change, but its revisions did. Keep the projection of a \
             configuration as it was: leave a new member out while the package does not state it."
        );
    }
}
