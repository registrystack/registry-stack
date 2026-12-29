// SPDX-License-Identifier: Apache-2.0

//! Fixed names of the Notifications runtime artifacts and HTTP wire contract.

/// apiVersion of the operator runtime configuration document.
pub const NOTIFICATIONS_RUNTIME_API_VERSION: &str =
    "id.registrystack.org/formats/notifications/runtime/v1alpha1";

/// The runtime configuration apiVersion before the format moved under
/// `id.registrystack.org/formats/`. The runtime refuses it and names
/// [`NOTIFICATIONS_RUNTIME_API_VERSION`] as its replacement.
pub const RETIRED_NOTIFICATIONS_RUNTIME_API_VERSION: &str =
    "registry.registrystack.org/messaging-runtime/v1alpha1";

/// Kind of the operator runtime configuration document.
pub const NOTIFICATIONS_RUNTIME_KIND: &str = "NotificationsRuntimeConfig";

/// apiVersion of the authored project document, `notifications.yaml`.
pub const NOTIFICATIONS_PROJECT_API_VERSION: &str =
    "id.registrystack.org/formats/notifications/project/v1alpha1";

/// The project apiVersion before the format moved under
/// `id.registrystack.org/formats/`, when the file was a package manifest.
/// The reader refuses it and names [`NOTIFICATIONS_PROJECT_API_VERSION`] as its
/// replacement.
pub const RETIRED_NOTIFICATIONS_PROJECT_API_VERSION: &str =
    "registry.registrystack.org/messaging-package/v1alpha1";

/// Kind of the authored project document.
pub const NOTIFICATIONS_PROJECT_KIND: &str = "NotificationsProject";

/// apiVersion of one template version's `template.yaml`.
pub const NOTIFICATIONS_TEMPLATE_API_VERSION: &str =
    "id.registrystack.org/formats/notifications/template/v1alpha1";

/// Kind of one template version's `template.yaml`.
pub const NOTIFICATIONS_TEMPLATE_KIND: &str = "NotificationsTemplate";

/// apiVersion of one HTTP provider's `provider.yaml`.
pub const NOTIFICATIONS_PROVIDER_API_VERSION: &str =
    "id.registrystack.org/formats/notifications/provider/v1alpha1";

/// Kind of one HTTP provider's `provider.yaml`.
pub const NOTIFICATIONS_PROVIDER_KIND: &str = "NotificationsProvider";

/// The immediately preceding format identifiers. Authors get a migration
/// diagnostic. Only a verified installed package can select the old reader.
pub const PREDECESSOR_PROJECT_API_VERSION: &str =
    "id.registrystack.org/formats/messaging/project/v1alpha1";
pub const PREDECESSOR_TEMPLATE_API_VERSION: &str =
    "id.registrystack.org/formats/messaging/template/v1alpha1";
pub const PREDECESSOR_PROVIDER_API_VERSION: &str =
    "id.registrystack.org/formats/messaging/provider/v1alpha1";

/// apiVersion of the report every `notificationsctl` command writes as JSON.
pub const NOTIFICATIONS_CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/notifications/ctl-report/v1alpha1";

/// Kind of the report every `notificationsctl` command writes as JSON.
pub const NOTIFICATIONS_CTL_REPORT_KIND: &str = "NotificationsCtlReport";

/// File name of the authored project document inside `package.root`.
pub const PACKAGE_FILE: &str = "notifications.yaml";

/// File name of the runtime configuration JSON Schema.
pub const RUNTIME_SCHEMA_FILE: &str = "runtime.schema.json";

/// `$id` of the runtime configuration JSON Schema.
pub const NOTIFICATIONS_RUNTIME_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/notifications/runtime/runtime.v1alpha1.schema.json";

/// File name of the project JSON Schema.
pub const PROJECT_SCHEMA_FILE: &str = "project.schema.json";

/// `$id` of the project JSON Schema.
pub const NOTIFICATIONS_PROJECT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/notifications/project/project.v1alpha1.schema.json";

/// File name of the template JSON Schema.
pub const TEMPLATE_SCHEMA_FILE: &str = "template.schema.json";

/// `$id` of the template JSON Schema.
pub const NOTIFICATIONS_TEMPLATE_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/notifications/template/template.v1alpha1.schema.json";

/// File name of the HTTP provider JSON Schema.
pub const PROVIDER_SCHEMA_FILE: &str = "provider.schema.json";

/// `$id` of the HTTP provider JSON Schema.
pub const NOTIFICATIONS_PROVIDER_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/notifications/provider/provider.v1alpha1.schema.json";

/// Base of every Notifications problem type URI.
pub const NOTIFICATIONS_PROBLEM_TYPE_BASE: &str =
    "https://id.registrystack.org/problems/registry-notifications/";

// HTTP wire names the runtime and every client share. They live here, beside
// the artifact names, because they are contract: a route that moves strands
// every caller at once.

/// Unauthenticated liveness route on the public listener.
pub const HEALTH_PATH: &str = "/health";

/// Unauthenticated readiness route on the public listener.
pub const READY_PATH: &str = "/ready";

/// Prometheus exposition route, served only on the metrics listener.
pub const METRICS_PATH: &str = "/metrics";

/// Route accepting message submissions.
pub const MESSAGES_PATH: &str = "/v1/messages";

/// Read-only lookup of an original submission receipt.
pub const MESSAGE_RECEIPT_PATH: &str = "/v1/messages/receipt";

/// Close the original sender's key without submitting a message.
pub const MESSAGE_SETTLEMENT_PATH: &str = "/v1/messages/settle";

/// Route template reading one message.
pub const MESSAGE_PATH: &str = "/v1/messages/{message_id}";

/// Route template withdrawing one message that has not been dispatched.
pub const MESSAGE_CANCEL_PATH: &str = "/v1/messages/{message_id}/cancel";

/// Route template rendering one template version without sending it.
pub const TEMPLATE_PREVIEW_PATH: &str = "/v1/templates/{template_id}/versions/{version}/preview";

/// Route template taking one provider's delivery callbacks, authenticated
/// by the provider's configured verifier rather than a bearer token.
pub const PROVIDER_CALLBACK_PATH: &str = "/v1/provider-callbacks/{provider_id}";

/// Route template taking one provider's delivery callbacks with the secret
/// token of a `path-token` verifier as the last path segment.
pub const PROVIDER_CALLBACK_TOKEN_PATH: &str = "/v1/provider-callbacks/{provider_id}/{token}";

/// Header carrying the scoped idempotency key of a mutating command.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// The most bytes of one idempotency key, mirroring the stack convention.
pub const MAXIMUM_IDEMPOTENCY_KEY_BYTES: usize = 256;

/// The most bytes of one caller-supplied correlation identifier.
pub const MAXIMUM_CORRELATION_ID_BYTES: usize = 128;

#[cfg(test)]
mod tests {
    use super::*;

    /// The names are contract: a change here is a product decision, never a
    /// formatting pass.
    #[test]
    fn fixed_names_are_pinned() {
        assert_eq!(
            NOTIFICATIONS_RUNTIME_API_VERSION,
            "id.registrystack.org/formats/notifications/runtime/v1alpha1"
        );
        assert_eq!(
            RETIRED_NOTIFICATIONS_RUNTIME_API_VERSION,
            "registry.registrystack.org/messaging-runtime/v1alpha1"
        );
        assert_eq!(NOTIFICATIONS_RUNTIME_KIND, "NotificationsRuntimeConfig");
        assert_eq!(
            NOTIFICATIONS_PROJECT_API_VERSION,
            "id.registrystack.org/formats/notifications/project/v1alpha1"
        );
        assert_eq!(
            RETIRED_NOTIFICATIONS_PROJECT_API_VERSION,
            "registry.registrystack.org/messaging-package/v1alpha1"
        );
        assert_eq!(NOTIFICATIONS_PROJECT_KIND, "NotificationsProject");
        assert_eq!(
            NOTIFICATIONS_TEMPLATE_API_VERSION,
            "id.registrystack.org/formats/notifications/template/v1alpha1"
        );
        assert_eq!(NOTIFICATIONS_TEMPLATE_KIND, "NotificationsTemplate");
        assert_eq!(
            NOTIFICATIONS_PROVIDER_API_VERSION,
            "id.registrystack.org/formats/notifications/provider/v1alpha1"
        );
        assert_eq!(NOTIFICATIONS_PROVIDER_KIND, "NotificationsProvider");
        assert_eq!(
            NOTIFICATIONS_CTL_REPORT_API_VERSION,
            "id.registrystack.org/formats/notifications/ctl-report/v1alpha1"
        );
        assert_eq!(NOTIFICATIONS_CTL_REPORT_KIND, "NotificationsCtlReport");
        assert_eq!(PACKAGE_FILE, "notifications.yaml");
        assert_eq!(RUNTIME_SCHEMA_FILE, "runtime.schema.json");
        assert_eq!(
            NOTIFICATIONS_RUNTIME_SCHEMA_ID,
            "https://id.registrystack.org/schemas/notifications/runtime/runtime.v1alpha1.schema.json"
        );
        assert_eq!(PROJECT_SCHEMA_FILE, "project.schema.json");
        assert_eq!(
            NOTIFICATIONS_PROJECT_SCHEMA_ID,
            "https://id.registrystack.org/schemas/notifications/project/project.v1alpha1.schema.json"
        );
        assert_eq!(TEMPLATE_SCHEMA_FILE, "template.schema.json");
        assert_eq!(
            NOTIFICATIONS_TEMPLATE_SCHEMA_ID,
            "https://id.registrystack.org/schemas/notifications/template/template.v1alpha1.schema.json"
        );
        assert_eq!(PROVIDER_SCHEMA_FILE, "provider.schema.json");
        assert_eq!(
            NOTIFICATIONS_PROVIDER_SCHEMA_ID,
            "https://id.registrystack.org/schemas/notifications/provider/provider.v1alpha1.schema.json"
        );
        assert_eq!(
            NOTIFICATIONS_PROBLEM_TYPE_BASE,
            "https://id.registrystack.org/problems/registry-notifications/"
        );
    }

    #[test]
    fn http_wire_names_are_pinned() {
        assert_eq!(HEALTH_PATH, "/health");
        assert_eq!(READY_PATH, "/ready");
        assert_eq!(METRICS_PATH, "/metrics");
        assert_eq!(MESSAGES_PATH, "/v1/messages");
        assert_eq!(MESSAGE_PATH, "/v1/messages/{message_id}");
        assert_eq!(MESSAGE_CANCEL_PATH, "/v1/messages/{message_id}/cancel");
        assert_eq!(
            PROVIDER_CALLBACK_PATH,
            "/v1/provider-callbacks/{provider_id}"
        );
        assert_eq!(
            PROVIDER_CALLBACK_TOKEN_PATH,
            "/v1/provider-callbacks/{provider_id}/{token}"
        );
        assert_eq!(
            TEMPLATE_PREVIEW_PATH,
            "/v1/templates/{template_id}/versions/{version}/preview"
        );
        assert_eq!(IDEMPOTENCY_KEY_HEADER, "idempotency-key");
        assert_eq!(MAXIMUM_IDEMPOTENCY_KEY_BYTES, 256);
        assert_eq!(MAXIMUM_CORRELATION_ID_BYTES, 128);
    }
}
