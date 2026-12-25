// SPDX-License-Identifier: Apache-2.0
//! Check authoring companions without adding them to the executable workflow.
use super::{checked_offers, packs};
use crate::{CoordinatorError, Result};
use registry_platform_yaml::Report;
use std::{collections::BTreeMap, path::Path};

// A portable executable can stand on its own. When it travels with a
// service installation, the pinned sources and local examples must agree.
pub(crate) fn verify_companions(root: &Path) -> Result<()> {
    let present = |name: &str| match root.join(name).symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(
            CoordinatorError::from_diagnostics(&[crate::project_check::unreadable(
                &root.join(name),
            )])
            .with_exit(3),
        ),
    };
    let packs = present("packs")?;
    if packs || present("dependencies.yaml")? {
        verify(root, packs, true, &mut Report::default())?;
    }
    Ok(())
}

pub(crate) fn verify(
    root: &Path,
    has_packs: bool,
    authored: bool,
    diagnostics: &mut Report,
) -> Result<BTreeMap<String, String>> {
    let installation = packs::installed_services(root, diagnostics)?;
    // A companion was present. Do not accept an empty installation if
    // the pins are missing or disappeared after the directory scan.
    if installation.digest.is_empty() {
        return Err(
            CoordinatorError::from_diagnostics(&[crate::project_check::unreadable(
                &root.join("dependencies.yaml"),
            )])
            .with_exit(3),
        );
    }
    let (starts, offers) = checked_offers(&installation.services).map_err(|error| {
        if error
            .file
            .as_ref()
            .is_some_and(|file| file.starts_with("packs"))
        {
            error
        } else {
            error.at(root.join("dependencies.yaml"), "/releases")
        }
    })?;
    super::check_offices(&installation)?;
    super::draft::share::verify(root, &installation, &offers, diagnostics)?;
    // Discovery reads just the selected releases. Before marking the whole
    // directory checked, account for every entry at the alias level too.
    if has_packs {
        let directory = packs::Release::project(root)?
            .child("packs")
            .map_err(|error| error.at(root.join("packs"), ""))?;
        directory
            .exact_files(
                installation
                    .services
                    .keys()
                    .chain(installation.activities.keys())
                    .map(String::as_str),
            )
            .map_err(|error| {
                if error.code != "pack.inventory" {
                    return error.at(root.join("packs"), "");
                }
                CoordinatorError::new(
                    "pack.inventory",
                    "The packs directory does not match the selected releases.",
                )
                .at(root.join("dependencies.yaml"), "/releases")
                .suggest("Keep one directory under packs for each alias in dependencies.yaml and move other entries outside packs.")
            })?;
    }
    if authored {
        super::draft::verify_checked(root, &installation, &starts, &offers, diagnostics)?;
        return Ok(installation
            .work_lists
            .into_iter()
            .map(|(id, office)| (id.to_string(), office.label.to_string()))
            .collect());
    }
    Ok(BTreeMap::new())
}

pub(crate) fn empty_draft(root: &Path) -> bool {
    packs::Release::project(root)
        .and_then(|project| project.child("draft"))
        .and_then(|draft| draft.exact_files([]))
        .is_ok()
}
