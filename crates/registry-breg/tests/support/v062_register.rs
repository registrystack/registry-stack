// SPDX-License-Identifier: Apache-2.0

//! A register as v0.62.0 left it.

use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ExpectedRegistryIdentity,
    RegistryStateTestIdentity, SqlIdentifier,
};
use registry_breg::CompiledRegistry;

/// The table this release adds to the engine's own schema.
pub const CONTINUATIONS: &str = "registry_internal.registry_action_continuations";

/// Leaves the empty database of `migration` as v0.62.0 left it with the package
/// of `registry` active, which served `registry_revision`: the schema of this
/// release without the table it adds. The caller compares the fingerprint with
/// the sealed one, which proves that nothing else differs.
pub async fn activate_as_v062(
    migration: &tokio_postgres::Client,
    runtime_role: &SqlIdentifier,
    database_id: &str,
    registry: &CompiledRegistry,
    package_digest: &str,
    registry_revision: &str,
) -> ExpectedRegistryIdentity {
    install_compiled_schema(migration, registry, runtime_role)
        .await
        .unwrap();
    migration
        .batch_execute(&format!("DROP TABLE {CONTINUATIONS}"))
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_for_test(
        migration,
        runtime_role,
        registry,
        RegistryStateTestIdentity {
            package_id: registry.registry_id(),
            database_id,
            label: package_digest,
        },
    )
    .await
    .unwrap();
    assert_eq!(identity.package_digest, package_digest);
    // An apply records the register revision it serves.
    migration
        .execute(
            "UPDATE registry_internal.registry_migrations SET registry_revision = $1",
            &[&registry_revision],
        )
        .await
        .unwrap();
    identity
}
