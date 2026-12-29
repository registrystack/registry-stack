// SPDX-License-Identifier: Apache-2.0

//! The starter `notificationsctl init` writes: the maintained example under
//! `products/notifications/examples/starter`, embedded file for file, so the
//! command and the published example cannot drift apart.

use std::fs;
use std::io;
use std::path::Path;

use registry_platform_config::starter::{StarterProduct, AGENT_RULES_FILE};

pub(crate) const PRODUCT: StarterProduct = StarterProduct {
    tool: "notificationsctl",
    name: "Registry Notifications",
    manifest: "notifications.yaml",
    page: "configure/notifications.md",
    check: "notificationsctl check .",
    entry: "notifications: {path: DIRECTORY}",
};

/// Every file of the starter, by its path relative to the new directory.
pub(crate) const FILES: [(&str, &str); 22] = [
    (
        "service.yaml",
        include_str!("../../../products/notifications/examples/starter/service.yaml"),
    ),
    (
        "dev.yaml",
        include_str!("../../../products/notifications/examples/starter/dev.yaml"),
    ),
    (
        "notifications.yaml",
        include_str!("../../../products/notifications/examples/starter/notifications.yaml"),
    ),
    (
        "providers/sms-gateway/provider.yaml",
        include_str!("../../../products/notifications/examples/starter/providers/sms-gateway/provider.yaml"),
    ),
    (
        "providers/sms-gateway/scripts/interpret.rhai",
        include_str!("../../../products/notifications/examples/starter/providers/sms-gateway/scripts/interpret.rhai"),
    ),
    (
        "providers/sms-gateway/scripts/prepare.rhai",
        include_str!("../../../products/notifications/examples/starter/providers/sms-gateway/scripts/prepare.rhai"),
    ),
    (
        "providers/sms-gateway/scripts/receipt.rhai",
        include_str!("../../../products/notifications/examples/starter/providers/sms-gateway/scripts/receipt.rhai"),
    ),
    (
        "runtime.example.yaml",
        include_str!("../../../products/notifications/examples/starter/runtime.example.yaml"),
    ),
    (
        "templates/appointment-reminder-sms/1/en/text.j2",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder-sms/1/en/text.j2"),
    ),
    (
        "templates/appointment-reminder-sms/1/sample.json",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder-sms/1/sample.json"),
    ),
    (
        "templates/appointment-reminder-sms/1/schema.json",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder-sms/1/schema.json"),
    ),
    (
        "templates/appointment-reminder-sms/1/template.yaml",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder-sms/1/template.yaml"),
    ),
    (
        "templates/appointment-reminder/1/en/html.j2",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/en/html.j2"),
    ),
    (
        "templates/appointment-reminder/1/en/subject.j2",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/en/subject.j2"),
    ),
    (
        "templates/appointment-reminder/1/en/text.j2",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/en/text.j2"),
    ),
    (
        "templates/appointment-reminder/1/fr/html.j2",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/fr/html.j2"),
    ),
    (
        "templates/appointment-reminder/1/fr/subject.j2",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/fr/subject.j2"),
    ),
    (
        "templates/appointment-reminder/1/fr/text.j2",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/fr/text.j2"),
    ),
    (
        "templates/appointment-reminder/1/sample.json",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/sample.json"),
    ),
    (
        "templates/appointment-reminder/1/schema.json",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/schema.json"),
    ),
    (
        "templates/appointment-reminder/1/template.yaml",
        include_str!("../../../products/notifications/examples/starter/templates/appointment-reminder/1/template.yaml"),
    ),
    (
        "dev-journeys.yaml",
        include_str!("../../../products/notifications/examples/starter/dev-journeys.yaml"),
    ),
];

#[derive(Debug)]
pub(crate) enum InitError {
    Exists,
    Io(io::Error),
}

impl From<io::Error> for InitError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Write the starter into `directory`, which must not exist. The files are
/// written into a staging directory beside it and published by one rename,
/// so a failure leaves no partial starter behind.
pub(crate) fn write(directory: &Path) -> Result<Vec<&'static str>, InitError> {
    match fs::symlink_metadata(directory) {
        Ok(_) => return Err(InitError::Exists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(InitError::Io(error)),
    }
    let parent = match directory.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    let staging = tempfile::Builder::new()
        .prefix(".notifications-init-")
        .tempdir_in(parent)?;
    let mut created = Vec::with_capacity(FILES.len() + 1);
    for (relative, contents) in FILES {
        let target = staging.path().join(relative);
        if let Some(folder) = target.parent() {
            fs::create_dir_all(folder)?;
        }
        fs::write(target, contents)?;
        created.push(relative);
    }
    fs::write(staging.path().join(AGENT_RULES_FILE), PRODUCT.agent_rules())?;
    created.push(AGENT_RULES_FILE);
    let staging_path = staging.keep();
    if let Err(error) = fs::rename(&staging_path, directory) {
        // The rename is the failure reported; removing the staging
        // directory it left behind is best effort.
        let _ = fs::remove_dir_all(&staging_path);
        return Err(
            if error.kind() == io::ErrorKind::AlreadyExists
                || error.kind() == io::ErrorKind::DirectoryNotEmpty
            {
                InitError::Exists
            } else {
                InitError::Io(error)
            },
        );
    }
    Ok(created)
}
