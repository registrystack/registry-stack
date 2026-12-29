// SPDX-License-Identifier: Apache-2.0

//! Fixed names of the Booking authoring and runtime artifacts.

/// apiVersion of the authored booking project file.
pub const BOOKING_POLICY_API_VERSION: &str =
    "id.registrystack.org/formats/booking/project/v1alpha1";

/// The project file's former apiVersion, refused with the current one named.
pub const RETIRED_BOOKING_POLICY_API_VERSION: &str =
    "registry.registrystack.org/scheduling-policy-package/v1alpha1";

/// A retained package has its original file name and envelope. Only a
/// verified package or a stored policy revision may use this format.
pub const PREDECESSOR_POLICY_FILE: &str = "scheduling.yaml";
pub(crate) const PREDECESSOR_POLICY_API_VERSION: &str =
    "id.registrystack.org/formats/scheduling/project/v1alpha1";
pub(crate) const PREDECESSOR_POLICY_KIND: &str = "SchedulingProject";

/// Kind of the authored booking project file.
pub const BOOKING_POLICY_KIND: &str = "BookingProject";

/// `$id` of the project file's JSON Schema.
pub const BOOKING_PROJECT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/booking/project/project.v1alpha1.schema.json";

/// apiVersion of an operator records document.
pub const BOOKING_RECORDS_API_VERSION: &str =
    "id.registrystack.org/formats/booking/records/v1alpha1";

/// Kind of an operator records document.
pub const BOOKING_RECORDS_KIND: &str = "BookingRecords";

/// `$id` of the records document's JSON Schema.
pub const BOOKING_RECORDS_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/booking/records/records.v1alpha1.schema.json";

/// File name of the authored policy inside a booking project.
pub const AUTHORED_POLICY_FILE: &str = "booking.yaml";

/// apiVersion of the operator runtime configuration document.
pub const BOOKING_RUNTIME_API_VERSION: &str =
    "id.registrystack.org/formats/booking/runtime/v1alpha1";

/// The runtime configuration's former apiVersion, refused with the current
/// one named.
pub const RETIRED_BOOKING_RUNTIME_API_VERSION: &str =
    "registry.registrystack.org/scheduling-runtime/v1alpha1";

/// Kind of the operator runtime configuration document.
pub const BOOKING_RUNTIME_KIND: &str = "BookingRuntimeConfig";

/// File name of the runtime configuration document.
pub const RUNTIME_SCHEMA_FILE: &str = "runtime.schema.json";

/// `$id` of the runtime configuration JSON Schema.
pub const BOOKING_RUNTIME_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/booking/runtime/runtime.v1alpha1.schema.json";

/// Base of every Booking problem type URI.
pub const BOOKING_PROBLEM_TYPE_BASE: &str =
    "https://id.registrystack.org/problems/registry-booking/";

/// apiVersion of an offline replay fixture.
pub const BOOKING_FIXTURE_API_VERSION: &str =
    "id.registrystack.org/formats/booking/fixture/v1alpha1";

/// A fixture's former apiVersion, refused with the current one named.
pub const RETIRED_BOOKING_FIXTURE_API_VERSION: &str =
    "registry.registrystack.org/scheduling-fixture/v1alpha1";

/// Kind of an offline replay fixture.
pub const BOOKING_FIXTURE_KIND: &str = "BookingFixture";

/// `$id` of the fixture's JSON Schema.
pub const BOOKING_FIXTURE_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/booking/fixture/fixture.v1alpha1.schema.json";

/// apiVersion of the report every `bookingctl` command writes as JSON.
pub const BOOKING_CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/booking/ctl-report/v1alpha1";

/// Kind of the report every `bookingctl` command writes as JSON.
pub const BOOKING_CTL_REPORT_KIND: &str = "BookingCtlReport";

// HTTP wire names the runtime and every client share. They live here, beside
// the artifact names, because they are contract: a route that moves strands
// every caller at once.

/// Route answering which deployment and which policy revision.
pub const BOOKING_PATH: &str = "/v1/booking";

/// Route listing the service catalogue.
pub const SERVICES_PATH: &str = "/v1/services";

/// Route listing the offering catalogue.
pub const OFFERINGS_PATH: &str = "/v1/offerings";

/// Route answering bounded availability searches.
pub const AVAILABILITY_PATH: &str = "/v1/availability";

/// Route answering read-scoped physical bundle capacity advice.
pub const AVAILABILITY_PREVIEW_PATH: &str = "/v1/availability/preview";

/// Route answering the separately authorized explanation of one refusal.
pub const AVAILABILITY_EXPLAIN_PATH: &str = "/v1/availability/explain";

/// Route minting holds.
pub const HOLDS_PATH: &str = "/v1/holds";

/// Route confirming holds and creating appointments.
pub const APPOINTMENTS_PATH: &str = "/v1/appointments";

/// Read-only lookup of an original appointment command receipt.
pub const APPOINTMENT_RECEIPT_PATH: &str = "/v1/appointments/receipt";

/// Route listing backing resources.
pub const RESOURCES_PATH: &str = "/v1/resources";

/// Route listing locations.
pub const LOCATIONS_PATH: &str = "/v1/locations";

/// Header carrying the scoped idempotency key of a mutating command.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Query parameter continuing a bounded listing.
pub const CURSOR_QUERY_PARAMETER: &str = "cursor";

/// Query parameter capping one page of a bounded listing.
pub const LIMIT_QUERY_PARAMETER: &str = "limit";

/// The most bytes of one idempotency key, mirroring the stack convention.
pub const MAXIMUM_IDEMPOTENCY_KEY_BYTES: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;

    /// The names are contract: a change here is a product decision, never a
    /// formatting pass.
    #[test]
    fn fixed_names_are_pinned() {
        assert_eq!(
            BOOKING_POLICY_API_VERSION,
            "id.registrystack.org/formats/booking/project/v1alpha1"
        );
        assert_eq!(
            RETIRED_BOOKING_POLICY_API_VERSION,
            "registry.registrystack.org/scheduling-policy-package/v1alpha1"
        );
        assert_eq!(BOOKING_POLICY_KIND, "BookingProject");
        assert_eq!(
            BOOKING_PROJECT_SCHEMA_ID,
            "https://id.registrystack.org/schemas/booking/project/project.v1alpha1.schema.json"
        );
        assert_eq!(
            BOOKING_RECORDS_API_VERSION,
            "id.registrystack.org/formats/booking/records/v1alpha1"
        );
        assert_eq!(BOOKING_RECORDS_KIND, "BookingRecords");
        assert_eq!(
            BOOKING_RECORDS_SCHEMA_ID,
            "https://id.registrystack.org/schemas/booking/records/records.v1alpha1.schema.json"
        );
        assert_eq!(AUTHORED_POLICY_FILE, "booking.yaml");
        assert_eq!(
            BOOKING_RUNTIME_API_VERSION,
            "id.registrystack.org/formats/booking/runtime/v1alpha1"
        );
        assert_eq!(
            RETIRED_BOOKING_RUNTIME_API_VERSION,
            "registry.registrystack.org/scheduling-runtime/v1alpha1"
        );
        assert_eq!(BOOKING_RUNTIME_KIND, "BookingRuntimeConfig");
        assert_eq!(RUNTIME_SCHEMA_FILE, "runtime.schema.json");
        assert_eq!(
            BOOKING_RUNTIME_SCHEMA_ID,
            "https://id.registrystack.org/schemas/booking/runtime/runtime.v1alpha1.schema.json"
        );
        assert_eq!(
            BOOKING_PROBLEM_TYPE_BASE,
            "https://id.registrystack.org/problems/registry-booking/"
        );
        assert_eq!(
            BOOKING_FIXTURE_API_VERSION,
            "id.registrystack.org/formats/booking/fixture/v1alpha1"
        );
        assert_eq!(
            RETIRED_BOOKING_FIXTURE_API_VERSION,
            "registry.registrystack.org/scheduling-fixture/v1alpha1"
        );
        assert_eq!(BOOKING_FIXTURE_KIND, "BookingFixture");
        assert_eq!(
            BOOKING_FIXTURE_SCHEMA_ID,
            "https://id.registrystack.org/schemas/booking/fixture/fixture.v1alpha1.schema.json"
        );
        assert_eq!(
            BOOKING_CTL_REPORT_API_VERSION,
            "id.registrystack.org/formats/booking/ctl-report/v1alpha1"
        );
        assert_eq!(BOOKING_CTL_REPORT_KIND, "BookingCtlReport");
    }

    /// The HTTP wire names are contract the same way: routes move only with
    /// the product's compatibility decisions, never in a formatting pass.
    #[test]
    fn http_wire_names_are_pinned() {
        assert_eq!(BOOKING_PATH, "/v1/booking");
        assert_eq!(SERVICES_PATH, "/v1/services");
        assert_eq!(OFFERINGS_PATH, "/v1/offerings");
        assert_eq!(AVAILABILITY_PATH, "/v1/availability");
        assert_eq!(AVAILABILITY_PREVIEW_PATH, "/v1/availability/preview");
        assert_eq!(AVAILABILITY_EXPLAIN_PATH, "/v1/availability/explain");
        assert_eq!(HOLDS_PATH, "/v1/holds");
        assert_eq!(APPOINTMENTS_PATH, "/v1/appointments");
        assert_eq!(RESOURCES_PATH, "/v1/resources");
        assert_eq!(LOCATIONS_PATH, "/v1/locations");
        assert_eq!(IDEMPOTENCY_KEY_HEADER, "idempotency-key");
        assert_eq!(CURSOR_QUERY_PARAMETER, "cursor");
        assert_eq!(LIMIT_QUERY_PARAMETER, "limit");
        assert_eq!(MAXIMUM_IDEMPOTENCY_KEY_BYTES, 256);
    }
}
