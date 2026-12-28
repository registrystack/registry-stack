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
        let destinations = Arc::new(destination(&registry, name, None));
        Self::start_with_services(
            registry,
            claims,
            super::postgres_harness::TestDatabase::create(8).await,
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
pub(super) const SIGNING_KEY: [u8; 32] = [0x4b; 32];

pub(super) fn destination(
    registry: &CompiledRegistry,
    name: &str,
    port: Option<u16>,
) -> ActivatedEventDestinationRegistry {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let key = directory.path().join("notices");
    std::fs::write(&key, SIGNING_KEY).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = include_str!("../../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace("/var/lib/breg/secrets", directory.path().to_str().unwrap());
    let (origin, profile) = match port {
        Some(port) => (format!("http://127.0.0.1:{port}/"), "loopback-http"),
        None => (
            "https://events.example.test/".to_owned(),
            "production-https",
        ),
    };
    let config = format!(
        "{config}
destinations:
  hooks:
    {name}:
      origin: {origin}
      path: /records
      networkProfile: {profile}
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
