// SPDX-License-Identifier: Apache-2.0

//! The one rule that decides whether a deployment needs its `database`
//! block. `adapter serve`, `adapterctl check` and `adapterctl provision`
//! all ask it. `serve` counts the writes it serves, while `check` and
//! `provision` count every write the project binds, so they are never less
//! strict than `serve` and never call a stateful deployment read-only.
//!
//! A deployment keeps state in PostgreSQL when it serves a write (exact
//! response custody, asynchronous and resumable progress) or hosts the
//! payment module. One that does neither keeps none: a `database` block it
//! declares anyway is never connected to, never migrated, and never read by
//! readiness.

use std::fmt;

use registry_platform_config::PooledDatabaseConfig;

use crate::profile::AdapterProfile;

/// What a deployment does that keeps state in PostgreSQL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateNeeds {
    /// A served operation is a write.
    pub serves_write: bool,
    /// The deployment hosts the payment module (`--payments-config`).
    pub hosts_payments: bool,
}

impl StateNeeds {
    /// Whether any of the needs keeps state.
    #[must_use]
    pub const fn keeps_state(self) -> bool {
        self.serves_write || self.hosts_payments
    }
}

/// How a deployment uses the `database` block it declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseUse<'a> {
    /// The deployment keeps state in the declared database.
    Used(&'a PooledDatabaseConfig),
    /// The deployment keeps no state and declares no database.
    NotDeclared,
    /// The deployment keeps no state, so the declared database is unused.
    DeclaredUnused,
}

impl<'a> DatabaseUse<'a> {
    /// The database the deployment connects to, if any.
    #[must_use]
    pub const fn used(self) -> Option<&'a PooledDatabaseConfig> {
        match self {
            Self::Used(database) => Some(database),
            Self::NotDeclared | Self::DeclaredUnused => None,
        }
    }
}

/// Why a deployment without a `database` block is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseRequired {
    /// The deployment serves a write.
    ServedWrite,
    /// The deployment hosts the payment module.
    Payments,
}

impl DatabaseRequired {
    /// The diagnostic code `adapterctl check` reports.
    pub const CODE: &'static str = crate::diagnostics::CheckCode::RuntimeDatabaseRequired.code();

    /// The refusal, worded once for every caller.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::ServedWrite => "database is required: this deployment serves a write, and a write keeps idempotency custody, asynchronous and resumable progress in PostgreSQL; add a database block to the runtime configuration",
            Self::Payments => "database is required: the payment module keeps payment state in PostgreSQL; add a database block to the runtime configuration",
        }
    }

    /// The next step for a reader of the refusal.
    #[must_use]
    pub const fn suggested_action(self) -> &'static str {
        "Add a database block with runtimeUrlRef and migrationUrlRef, then run adapterctl provision."
    }

    /// The refusal as an `adapterctl check` finding at `/database`.
    #[must_use]
    pub fn diagnostic(self) -> registry_platform_yaml::Diagnostic {
        crate::diagnostics::finding(
            crate::diagnostics::CheckCode::RuntimeDatabaseRequired,
            "/database",
            self.message(),
            self.suggested_action(),
        )
    }
}

impl fmt::Display for DatabaseRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for DatabaseRequired {}

/// What `adapterctl check` says about a declared `database` block that a
/// project serving only reads does not use, when the check was not told of
/// a payment configuration.
pub const DATABASE_UNUSED_NOTE: &str = "declared but unused: the project serves no write, so adapter serve neither connects to nor migrates this database and readiness does not depend on it. It is used only when the deployment also hosts payments, which adapter serve --payments-config enables; pass the same --payments-config to adapterctl check to check that deployment.";

/// Decide how a deployment uses `declared`, the runtime file's `database`
/// block, given what the deployment does.
///
/// # Errors
///
/// [`DatabaseRequired`] when the deployment keeps state and declares no
/// database, naming why it needs one. A served write is named first.
pub fn database_use(
    declared: Option<&PooledDatabaseConfig>,
    needs: StateNeeds,
) -> Result<DatabaseUse<'_>, DatabaseRequired> {
    match (declared, needs.keeps_state()) {
        (Some(database), true) => Ok(DatabaseUse::Used(database)),
        (Some(_), false) => Ok(DatabaseUse::DeclaredUnused),
        (None, false) => Ok(DatabaseUse::NotDeclared),
        (None, true) if needs.serves_write => Err(DatabaseRequired::ServedWrite),
        (None, true) => Err(DatabaseRequired::Payments),
    }
}

/// Whether any of `operations`, by profile operation id, is a write in
/// `profile`. An id the profile does not declare is not counted.
pub fn serves_write<'a>(
    profile: &AdapterProfile,
    operations: impl IntoIterator<Item = &'a str>,
) -> bool {
    operations.into_iter().any(|id| {
        profile
            .operations
            .get(id)
            .is_some_and(|operation| !operation.is_read())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> PooledDatabaseConfig {
        serde_json::from_str(
            r#"{"runtimeUrlRef": "secret:env/DB_RUNTIME", "migrationUrlRef": "secret:env/DB_MIGRATION"}"#,
        )
        .expect("database")
    }

    const READS: StateNeeds = StateNeeds {
        serves_write: false,
        hosts_payments: false,
    };
    const WRITES: StateNeeds = StateNeeds {
        serves_write: true,
        hosts_payments: false,
    };
    const PAYMENTS: StateNeeds = StateNeeds {
        serves_write: false,
        hosts_payments: true,
    };

    #[test]
    fn a_deployment_that_keeps_state_uses_its_database() {
        let declared = database();
        for needs in [
            WRITES,
            PAYMENTS,
            StateNeeds {
                serves_write: true,
                hosts_payments: true,
            },
        ] {
            assert_eq!(
                database_use(Some(&declared), needs),
                Ok(DatabaseUse::Used(&declared))
            );
        }
    }

    #[test]
    fn a_read_only_deployment_never_uses_a_declared_database() {
        let declared = database();
        let decided = database_use(Some(&declared), READS);
        assert_eq!(decided, Ok(DatabaseUse::DeclaredUnused));
        assert_eq!(decided.unwrap().used(), None);
        assert_eq!(database_use(None, READS), Ok(DatabaseUse::NotDeclared));
    }

    #[test]
    fn a_stateful_deployment_without_a_database_is_refused_with_the_reason() {
        assert_eq!(
            database_use(None, WRITES),
            Err(DatabaseRequired::ServedWrite)
        );
        assert_eq!(
            database_use(None, PAYMENTS),
            Err(DatabaseRequired::Payments)
        );
        assert_eq!(
            database_use(
                None,
                StateNeeds {
                    serves_write: true,
                    hosts_payments: true
                }
            ),
            Err(DatabaseRequired::ServedWrite),
            "a served write is named first"
        );
        let write = DatabaseRequired::ServedWrite.to_string();
        assert!(write.starts_with("database is required"), "{write}");
        assert!(write.contains("write"), "{write}");
        let payments = DatabaseRequired::Payments.to_string();
        assert!(payments.contains("payment"), "{payments}");
    }

    #[test]
    fn the_unused_note_names_the_payments_flag() {
        assert!(DATABASE_UNUSED_NOTE.contains("--payments-config"));
        assert!(DATABASE_UNUSED_NOTE.contains("no write"));
    }
}
