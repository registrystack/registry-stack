// SPDX-License-Identifier: Apache-2.0

//! A register as the released v0.62.0 left it, with a frozen package of that
//! release active. The packages are `tests/fixtures/v0.62.0-action-*`.

use std::path::{Path, PathBuf};

use registry_breg::package::VerifiedPackage;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ExpectedRegistryIdentity,
    RegistryStateTestIdentity, SqlIdentifier,
};

/// The table this release adds to the engine's own schema.
pub const CONTINUATIONS: &str = "registry_internal.registry_action_continuations";

/// A frozen package the released v0.62.0 sealed.
pub fn sealed_by_v062(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!(
            "../registry-breg/tests/fixtures/v0.62.0-action-{name}/package"
        ))
        .canonicalize()
        .unwrap()
}

/// Leaves the empty database of `migration` as the released v0.62.0 left it
/// with its own `package` active: the schema of this release without the table
/// it adds. The fingerprint v0.62.0 sealed proves that nothing else differs.
pub async fn activate_as_v062(
    migration: &tokio_postgres::Client,
    runtime_role: &SqlIdentifier,
    database_id: &str,
    package: &VerifiedPackage,
) -> ExpectedRegistryIdentity {
    let registry = package.registry();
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
            label: package.package_digest(),
        },
    )
    .await
    .unwrap();
    assert_eq!(identity.package_digest, package.package_digest());
    assert_eq!(
        identity.schema_fingerprint,
        package.manifest().schema_fingerprint
    );
    // An apply records the register revision it serves.
    migration
        .execute(
            "UPDATE registry_internal.registry_migrations SET registry_revision = $1",
            &[&registry.revision()],
        )
        .await
        .unwrap();
    identity
}
