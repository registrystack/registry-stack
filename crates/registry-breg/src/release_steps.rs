// SPDX-License-Identifier: Apache-2.0
//! What this release changes by itself when it rebuilds a package that an
//! earlier release sealed from the same sources.
//!
//! Threat: a rebuild carries a difference nobody read, because a list says
//! that this release makes it. Enforcement: the list is data and cannot
//! describe a difference in general. It names only an engine table that the
//! earlier release did not have, with the digest of everything that defines
//! it, its grants included. No entry can name a packaged file, an access rule,
//! a policy, a function or a table that exists.
//!
//! A step holds for exactly one earlier release, this release, one PostgreSQL
//! major version and one role mode. The release text comes from the package.
//! It selects a step and proves nothing about who built the package.

use crate::postgres::EngineTable;

/// The differences between two exact releases on one kind of database.
#[derive(Debug)]
pub(crate) struct ReleaseStep {
    /// The release that sealed the active package.
    pub(crate) from: &'static str,
    /// The release that builds the candidate. An entry of an earlier release
    /// does not hold for the next one until somebody rehearses it again.
    pub(crate) to: &'static str,
    pub(crate) postgres_major: u16,
    /// `single` or `split`, as the activation plan names it.
    pub(crate) role_mode: &'static str,
    pub(crate) tables: &'static [NamedTable],
}

/// A table of the engine that the earlier release does not install.
#[derive(Debug)]
pub(crate) struct NamedTable {
    pub(crate) id: &'static str,
    /// What a person learns from it.
    pub(crate) reason: &'static str,
    pub(crate) table: &'static str,
    /// What the runtime role may do with it. The digest covers it too.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "a test compares it with the installed table")
    )]
    pub(crate) runtime_privileges: &'static str,
    /// `table_definition` of the table on this PostgreSQL major version and
    /// with these roles.
    pub(crate) definition: &'static str,
}

/// Every rehearsed step. The upgrade rehearsal of a release runs each one.
pub(crate) const RELEASE_STEPS: &[ReleaseStep] = &[];

/// A stand-in for a rehearsed step. Tests need one while [`RELEASE_STEPS`] has
/// no entry. It starts at a release that was never published, and no program
/// that ships holds it.
#[cfg(any(test, feature = "postgres-test"))]
pub(crate) const STAND_IN_STEP: ReleaseStep = ReleaseStep {
    from: "0.62.9999",
    to: env!("CARGO_PKG_VERSION"),
    postgres_major: 17,
    role_mode: "split",
    tables: &[NamedTable {
        id: "table-action-continuations",
        reason: "stores the list of earlier register revisions; the runtime role may read it",
        table: "registry_internal.registry_action_continuations",
        runtime_privileges: "SELECT",
        definition: "sha256:49693ff5142913b43a944d93b089d4413960c551dd9cc226946c2f13af62bb8a",
    }],
};

/// The step from the release that sealed the active package to this one, if
/// it was rehearsed for this PostgreSQL major version and role mode.
pub(crate) fn release_step(
    active_release: Option<&str>,
    postgres_major: u16,
    role_mode: &str,
) -> Option<&'static ReleaseStep> {
    let steps = RELEASE_STEPS.iter();
    #[cfg(any(test, feature = "postgres-test"))]
    let steps = steps.chain([&STAND_IN_STEP]);
    steps.into_iter().find(|step| {
        Some(step.from) == active_release
            && step.to == env!("CARGO_PKG_VERSION")
            && step.postgres_major == postgres_major
            && step.role_mode == role_mode
    })
}

impl ReleaseStep {
    /// The engine tables this step names.
    pub(crate) fn engine_tables(&self) -> Vec<EngineTable<'static>> {
        self.tables
            .iter()
            .map(|named| EngineTable {
                name: named.table,
                definition: named.definition,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
