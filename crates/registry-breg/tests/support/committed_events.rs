// SPDX-License-Identifier: Apache-2.0
//! Bind the native observer and inspect only its committed outbox entries.
use super::client_http::ClientFixture;
use registry_breg::api::VerifiedRequestClaims;
use registry_breg::event_destination::ActivatedEventDestinationRegistry;
use registry_breg::postgres::PostgresRecordMutationService;
use registry_breg::CompiledRegistry;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_hooks::{EnvelopeLimits, HookEnvelope};
use std::sync::Arc;
impl ClientFixture {
    pub async fn observing(
        registry: CompiledRegistry,
        claims: VerifiedRequestClaims,
        name: &str,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        let destinations = Arc::new(destination(&registry, name));
        Self::start_with_services(
            registry,
            claims,
            8,
            registry_breg::attachment_storage::AttachmentStorage::Database,
            Some(destinations),
            configure,
        )
        .await
    }

    pub async fn committed_events(&self) -> Vec<HookEnvelope> {
        self.database
            .admin
            .query(
                "SELECT o.payload FROM registry_internal.registry_outbox AS o
            JOIN registry_internal.registry_webhook_deliveries AS d ON d.event_id=o.event_id
            ORDER BY o.outbox_id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| {
                HookEnvelope::from_canonical_bytes(
                    &row.get::<_, Vec<u8>>(0),
                    &EnvelopeLimits::default(),
                )
                .unwrap()
            })
            .collect()
    }
}
fn destination(registry: &CompiledRegistry, name: &str) -> ActivatedEventDestinationRegistry {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let key = directory.path().join("notices");
    std::fs::write(&key, hex::encode([0x4bu8; 32])).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = include_str!("../../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace("/var/lib/breg/secrets", directory.path().to_str().unwrap());
    let config = format!(
        "{config}
destinations:
  hooks:
    {name}:
      origin: https://events.example.test/
      path: /records
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/notices
      classificationCeiling: restricted
      deliveryCeilings:
        attemptTimeoutMilliseconds: 2000
        maximumAttempts: 2
"
    );
    registry_breg::runtime_config::parse_runtime_config(
        &config,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        },
    )
    .unwrap()
    .activate_event_destinations(registry)
    .unwrap()
}
