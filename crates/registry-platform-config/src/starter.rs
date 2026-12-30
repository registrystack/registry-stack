//! What every `init` says beside the project it writes: the `AGENTS.md` for
//! an AI coding tool, and how to join a service that already exists.
//!
//! The rules send a tool to the documentation of the installed version. They
//! name no version, because nothing rewrites the file after an upgrade. The
//! file is not project source, so no product reads it.

use std::path::{Path, PathBuf};

/// The name of the rules file `init` writes.
pub const AGENT_RULES_FILE: &str = "AGENTS.md";

/// The steps that put the projects of several products under one service.
const SEVERAL_PRODUCTS: &str = "https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#run-several-products-together";

/// What the shared text says about one product.
#[derive(Clone, Copy, Debug)]
pub struct StarterProduct {
    /// The tool that owns `init` and `check`.
    pub tool: &'static str,
    pub name: &'static str,
    /// The file that holds the product's own rules.
    pub manifest: &'static str,
    /// The documentation page that explains `manifest`.
    pub page: &'static str,
    /// The command that checks the project from its own directory.
    pub check: &'static str,
}

impl StarterProduct {
    /// The `AGENTS.md` of a new project.
    #[must_use]
    pub fn agent_rules(&self) -> String {
        let Self {
            tool,
            name,
            manifest,
            page,
            check,
            ..
        } = self;
        format!(
            "<!-- BEGIN:{tool}-agent-rules -->

## This is a {name} project

Keys, commands and file structure change between versions and may differ from your training data. Read the documentation of the installed version before you write any configuration.

- Run `{tool} --version`. The documentation of a release is at `https://docs.registrystack.org/v/VERSION/`, with that number in place of VERSION. For a nightly or development build it is at `https://docs.registrystack.org/dev/`.
- If that address does not answer, the release is no longer online. Use `https://docs.registrystack.org/`, which describes the newest release.
- `llms.txt` there lists all pages.

Start with `service.yaml` if there is one, here or in the parent directory. It names the roles and the project of each product. Add a role or a product there first, then write the file of that product, which holds its own rules. For {name} that file is `{manifest}`. Read these two pages of the documentation first:

- `configure/run-a-project-with-rstack-dev.md` explains `service.yaml`.
- `{page}` explains `{manifest}`.

Run `{check}` after each change to `{manifest}`. If `rstack` is installed, also run `rstack dev check` in the directory of `service.yaml`. It checks that file and all products together. Where a check disagrees with a page, the check is right.

Ask a person before you widen who can read or change data.

<!-- END:{tool}-agent-rules -->
"
        )
    }

    /// Where to read how the project just written to `destination` joins the
    /// service that its parent directory describes. A starter comes with a
    /// service of its own, and no check covers two services together.
    #[must_use]
    pub fn join_parent_service(&self, destination: &Path) -> Option<String> {
        let parent = match destination.parent()? {
            parent if parent.as_os_str().is_empty() => Path::new("."),
            parent => parent,
        };
        Some(format!(
            "{} already describes a service, and the new project is not part of it. To run them together, follow {SEVERAL_PRODUCTS}",
            service_file(parent)?.display(),
        ))
    }

    /// What to do instead when `init` refuses `destination` because it exists
    /// and it holds a service, unless this product already has a project there.
    #[must_use]
    pub fn join_existing_service(&self, destination: &Path) -> Option<String> {
        let service =
            service_file(destination).filter(|_| !destination.join(self.manifest).exists())?;
        Some(format!(
            "{} already describes a service. To add {} to it, give each product its own directory: {SEVERAL_PRODUCTS}",
            service.display(),
            self.name,
        ))
    }
}

fn service_file(directory: &Path) -> Option<PathBuf> {
    let file = directory.join("service.yaml");
    file.is_file().then_some(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOKING: StarterProduct = StarterProduct {
        tool: "bookingctl",
        name: "Registry Booking",
        manifest: "booking.yaml",
        page: "configure/booking.md",
        check: "bookingctl check .",
    };

    #[test]
    fn the_rules_name_the_product_and_leave_no_placeholder() {
        let rules = BOOKING.agent_rules();
        assert!(rules.starts_with("<!-- BEGIN:bookingctl-agent-rules -->\n"));
        assert!(rules.ends_with("<!-- END:bookingctl-agent-rules -->\n"));
        for named in [
            "This is a Registry Booking project",
            "Run `bookingctl check .` after each change to `booking.yaml`.",
            "- `configure/booking.md` explains `booking.yaml`.",
        ] {
            assert!(rules.contains(named), "{named}");
        }
        assert!(!rules.contains('{'), "{rules}");
    }

    #[test]
    fn a_project_beside_a_service_is_told_how_to_join_it() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("schedule");
        assert_eq!(BOOKING.join_parent_service(&project), None);
        assert_eq!(BOOKING.join_existing_service(root.path()), None);

        std::fs::write(root.path().join("service.yaml"), "").unwrap();
        for note in [
            BOOKING.join_parent_service(&project).unwrap(),
            BOOKING.join_existing_service(root.path()).unwrap(),
        ] {
            assert!(note.contains("service.yaml already describes"), "{note}");
            assert!(note.ends_with(SEVERAL_PRODUCTS), "{note}");
        }

        std::fs::create_dir(&project).unwrap();
        assert!(BOOKING.join_existing_service(&project).is_none());
        // A second init on the same project has nothing to join.
        std::fs::write(project.join("service.yaml"), "").unwrap();
        std::fs::write(project.join("booking.yaml"), "").unwrap();
        assert_eq!(BOOKING.join_existing_service(&project), None);
    }
}
