// SPDX-License-Identifier: Apache-2.0

use crate::PeerPolicy;
use std::fmt;

use chrono::{DateTime, SecondsFormat, Utc};
use registry_platform_httpsec::{response_trace_id, ProblemDocument, TraceContext};
use registry_platform_httputil::client::{
    build_client, classify_keyed_attempt, read_failure_kind, retry_keyed_mutation,
    send_failure_kind, KeyedMutationAttempt, OutboundOptions, RetryAfter, ServiceBaseUrl,
};
use registry_platform_httputil::{
    read_bounded, url::append_path_segments, validate_response_headers, ResponseHeaderError,
};
use registry_scheduling_core::{
    type_uri, valid_identifier, valid_reference, AdmissionRequest, AppointmentDocument,
    AppointmentHistoryEntryDocument, AvailabilityEntry, AvailabilityPreviewDocument,
    AvailabilityPreviewRequest, AvailabilitySelection, CancelAppointmentRequest,
    CreateAppointmentRequest, ExplainDocument, ExternalReference, HoldDocument, LocationDocument,
    OfferingDocument, OperationalAppointmentDocument, OperationalAppointmentQuery,
    OperationalTimeBasis, PageDocument, ProblemCode, RescheduleAppointmentRequest,
    ResourceDocument, SchedulingServiceDocument, ServiceDocument, APPOINTMENTS_PATH,
    APPOINTMENT_RECEIPT_PATH, AVAILABILITY_EXPLAIN_PATH, AVAILABILITY_PATH,
    AVAILABILITY_PREVIEW_PATH, CURSOR_QUERY_PARAMETER, HOLDS_PATH, IDEMPOTENCY_KEY_HEADER,
    LIMIT_QUERY_PARAMETER, LOCATIONS_PATH, MAXIMUM_BOOKING_DURATION_MINUTES,
    MAXIMUM_IDEMPOTENCY_KEY_BYTES, OFFERINGS_PATH, OPERATIONAL_APPOINTMENTS_PATH, RESOURCES_PATH,
    SCHEDULING_PATH, SERVICES_PATH,
};
use reqwest::header::{HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Method, RequestBuilder, Response, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::{
    AttendanceDocument, BusyApplyOutcome, BusyReconciliationPreview, BusyReconciliationRequest,
    RecordAttendanceRequest, SchedulingAuth, SchedulingClientConfig, SchedulingClientError,
    SchedulingComplete, SchedulingProtocolFailure, BUSY_SOURCE_APPLY_PATH,
    BUSY_SOURCE_PREVIEW_PATH,
};

const JSON_MEDIA_TYPE: &str = "application/json";
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";
const MAXIMUM_PROBLEM_BYTES: u64 = 8 * 1024;
const MAXIMUM_CURSOR_BYTES: usize = 4096;
const MAXIMUM_IDENTIFIER_BYTES: usize = 128;
const OFFERING_QUERY_PARAMETER: &str = "offering";
const START_QUERY_PARAMETER: &str = "start";
const END_QUERY_PARAMETER: &str = "end";
const DURATION_MINUTES_QUERY_PARAMETER: &str = "durationMinutes";
const RESOURCE_QUERY_PARAMETER: &str = "resource";
const EXTERNAL_REFERENCE_PRODUCT_QUERY_PARAMETER: &str = "externalReferenceProduct";
const EXTERNAL_REFERENCE_RECORD_TYPE_QUERY_PARAMETER: &str = "externalReferenceRecordType";
const EXTERNAL_REFERENCE_IDENTIFIER_QUERY_PARAMETER: &str = "externalReferenceIdentifier";
const SERVICE_QUERY_PARAMETER: &str = "service";
const LOCATION_QUERY_PARAMETER: &str = "location";
const TIME_BASIS_QUERY_PARAMETER: &str = "timeBasis";
const STATE_QUERY_PARAMETER: &str = "state";
const ACCESS_PROFILE_QUERY_PARAMETER: &str = "accessProfile";

pub struct SchedulingClient {
    trace: Option<TraceContext>,
    peer_policy: PeerPolicy,
    http: reqwest::Client,
    base_url: ServiceBaseUrl,
    maximum_response_bytes: u64,
    maximum_mutation_retries: u8,
}

impl fmt::Debug for SchedulingClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SchedulingClient")
            .field("base_url", &"<validated service URL>")
            .field("maximum_response_bytes", &self.maximum_response_bytes)
            .field("maximum_mutation_retries", &self.maximum_mutation_retries)
            .finish_non_exhaustive()
    }
}

impl SchedulingClient {
    /// Scope Scheduling calls and resends to one inbound request.
    /// Forward only the validated `traceparent`. Pass `None` to clear the context.
    /// The original client is unchanged.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            trace: trace.cloned(),
            peer_policy: self.peer_policy,
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            maximum_response_bytes: self.maximum_response_bytes,
            maximum_mutation_retries: self.maximum_mutation_retries,
        }
    }

    pub fn new(config: SchedulingClientConfig) -> Result<Self, SchedulingClientError> {
        let base_url = config.validate()?;
        let http = build_client(OutboundOptions {
            request_timeout: config.attempt_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent.as_deref(),
            trusted_root_certificates: config.trusted_root_certificates.as_deref(),
        })
        .map_err(|_| SchedulingClientError::configuration("the HTTP client could not be built"))?;
        Ok(Self {
            trace: None,
            peer_policy: config.peer_policy,
            http,
            base_url,
            maximum_response_bytes: config.maximum_response_bytes,
            maximum_mutation_retries: config.maximum_mutation_retries,
        })
    }

    /// Which deployment and which policy this service answers with.
    pub async fn get_scheduling(
        &self,
        auth: SchedulingAuth<'_>,
    ) -> Result<SchedulingComplete<SchedulingServiceDocument>, SchedulingClientError> {
        self.get_json(&auth, SCHEDULING_PATH, &[]).await
    }

    pub async fn list_services(
        &self,
        auth: SchedulingAuth<'_>,
        cursor: Option<&str>,
    ) -> Result<SchedulingComplete<PageDocument<ServiceDocument>>, SchedulingClientError> {
        validate_cursor(cursor)?;
        self.get_json(&auth, SERVICES_PATH, &cursor_query(cursor))
            .await
    }

    pub async fn list_offerings(
        &self,
        auth: SchedulingAuth<'_>,
        cursor: Option<&str>,
    ) -> Result<SchedulingComplete<PageDocument<OfferingDocument>>, SchedulingClientError> {
        validate_cursor(cursor)?;
        self.get_json(&auth, OFFERINGS_PATH, &cursor_query(cursor))
            .await
    }

    /// Bounded availability. Exact-time offerings answer in grid slots and
    /// arrival-window offerings in windows; `start` and `end` bound the
    /// searched interval, `cursor` and `limit` bound the page.
    pub async fn availability(
        &self,
        auth: SchedulingAuth<'_>,
        offering: &str,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<SchedulingComplete<PageDocument<AvailabilityEntry>>, SchedulingClientError> {
        self.availability_with_selection(
            auth,
            offering,
            start,
            end,
            cursor,
            limit,
            &AvailabilitySelection::default(),
        )
        .await
    }

    /// Bounded availability under caller-selected exact-time choices. A
    /// supplied duration or resource is a hard request constraint; omission
    /// preserves the offering's default duration and fungible allocation.
    #[allow(clippy::too_many_arguments)]
    pub async fn availability_with_selection(
        &self,
        auth: SchedulingAuth<'_>,
        offering: &str,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        cursor: Option<&str>,
        limit: Option<u32>,
        selection: &AvailabilitySelection,
    ) -> Result<SchedulingComplete<PageDocument<AvailabilityEntry>>, SchedulingClientError> {
        validate_availability(offering, start, end, cursor, limit)?;
        validate_availability_selection(selection)?;
        let mut query: Vec<(&str, String)> = Vec::new();
        query.push((OFFERING_QUERY_PARAMETER, offering.to_owned()));
        if let Some(start) = start {
            query.push((START_QUERY_PARAMETER, rfc3339(start)));
        }
        if let Some(end) = end {
            query.push((END_QUERY_PARAMETER, rfc3339(end)));
        }
        if let Some(duration_minutes) = selection.duration_minutes {
            query.push((
                DURATION_MINUTES_QUERY_PARAMETER,
                duration_minutes.to_string(),
            ));
        }
        if let Some(resource) = selection.resource.as_deref() {
            query.push((RESOURCE_QUERY_PARAMETER, resource.to_owned()));
        }
        if let Some(cursor) = cursor {
            query.push((CURSOR_QUERY_PARAMETER, cursor.to_owned()));
        }
        if let Some(limit) = limit {
            query.push((LIMIT_QUERY_PARAMETER, limit.to_string()));
        }
        let request = self.authorized(
            self.http
                .get(self.url_from_constant(AVAILABILITY_PATH)?)
                .query(&query),
            &auth,
        );
        self.send_json(request, StatusCode::OK).await
    }

    /// The separately authorized explanation of one refused start.
    pub async fn explain(
        &self,
        auth: SchedulingAuth<'_>,
        offering: &str,
        start: DateTime<Utc>,
    ) -> Result<SchedulingComplete<ExplainDocument>, SchedulingClientError> {
        self.explain_with_selection(auth, offering, start, &AvailabilitySelection::default())
            .await
    }

    /// Explain a refusal under the same hard exact-time choices used for an
    /// availability read.
    pub async fn explain_with_selection(
        &self,
        auth: SchedulingAuth<'_>,
        offering: &str,
        start: DateTime<Utc>,
        selection: &AvailabilitySelection,
    ) -> Result<SchedulingComplete<ExplainDocument>, SchedulingClientError> {
        validate_offering(offering)?;
        validate_availability_selection(selection)?;
        let mut query = vec![
            (OFFERING_QUERY_PARAMETER, offering.to_owned()),
            (START_QUERY_PARAMETER, rfc3339(start)),
        ];
        if let Some(duration_minutes) = selection.duration_minutes {
            query.push((
                DURATION_MINUTES_QUERY_PARAMETER,
                duration_minutes.to_string(),
            ));
        }
        if let Some(resource) = selection.resource.as_deref() {
            query.push((RESOURCE_QUERY_PARAMETER, resource.to_owned()));
        }
        let request = self.authorized(
            self.http
                .get(self.url_from_constant(AVAILABILITY_EXPLAIN_PATH)?)
                .query(&query),
            &auth,
        );
        self.send_json(request, StatusCode::OK).await
    }

    /// Read physical capacity for the complete requested bundle. A positive
    /// answer grants no admission authority and reserves no resource.
    pub async fn preview_availability(
        &self,
        auth: SchedulingAuth<'_>,
        request: &AvailabilityPreviewRequest,
    ) -> Result<SchedulingComplete<AvailabilityPreviewDocument>, SchedulingClientError> {
        // Rust callers can construct public structs without deserializing them.
        // Apply the owning wire bounds before starting any HTTP exchange.
        let body = serde_json::to_value(request).map_err(|_| {
            SchedulingClientError::invalid_request("the capacity preview request is invalid")
        })?;
        let checked: AvailabilityPreviewRequest = serde_json::from_value(body).map_err(|_| {
            SchedulingClientError::invalid_request("the capacity preview request is invalid")
        })?;
        let request = self.authorized(
            self.http
                .post(self.url_from_constant(AVAILABILITY_PREVIEW_PATH)?)
                .json(&checked),
            &auth,
        );
        self.send_json(request, StatusCode::OK).await
    }

    /// Preview one source-owned snapshot under the server-chosen or explicitly
    /// selected access profile.
    pub async fn preview_source_busy(
        &self,
        auth: SchedulingAuth<'_>,
        access_profile: Option<&str>,
        snapshot: &BusyReconciliationRequest,
    ) -> Result<SchedulingComplete<BusyReconciliationPreview>, SchedulingClientError> {
        let request =
            self.source_busy_request(auth, access_profile, snapshot, BUSY_SOURCE_PREVIEW_PATH)?;
        self.send_json(request, StatusCode::OK).await
    }

    /// Apply one bounded snapshot with compare-and-set revision semantics.
    /// No automatic retry is made. Recover uncertainty using the exact same
    /// body and expected revision; a stale different request proves no absence.
    pub async fn apply_source_busy(
        &self,
        auth: SchedulingAuth<'_>,
        access_profile: Option<&str>,
        snapshot: &BusyReconciliationRequest,
    ) -> Result<SchedulingComplete<BusyApplyOutcome>, SchedulingClientError> {
        let request =
            self.source_busy_request(auth, access_profile, snapshot, BUSY_SOURCE_APPLY_PATH)?;
        self.send_json(request, StatusCode::OK).await
    }

    fn source_busy_request(
        &self,
        auth: SchedulingAuth<'_>,
        access_profile: Option<&str>,
        snapshot: &BusyReconciliationRequest,
        path: &str,
    ) -> Result<RequestBuilder, SchedulingClientError> {
        if access_profile.is_some_and(|profile| !valid_identifier(profile))
            || snapshot.validate_wire().is_err()
        {
            return Err(SchedulingClientError::invalid_request(
                "the source busy request is invalid",
            ));
        }
        let mut builder = self.http.post(self.url_from_constant(path)?);
        if let Some(profile) = access_profile {
            builder = builder.query(&[(ACCESS_PROFILE_QUERY_PARAMETER, profile)]);
        }
        Ok(self.authorized(builder.json(snapshot), &auth))
    }

    /// Reserve an admission instead of committing it. The request body is
    /// the same admission ask a direct create carries.
    pub async fn create_hold(
        &self,
        auth: SchedulingAuth<'_>,
        idempotency_key: &str,
        request: &AdmissionRequest,
    ) -> Result<SchedulingComplete<HoldDocument>, SchedulingClientError> {
        self.post_json(
            &auth,
            HOLDS_PATH,
            idempotency_key,
            request,
            StatusCode::CREATED,
        )
        .await
    }

    /// Give a hold's capacity back. The hold identifier is opaque and is
    /// never invented here: it comes from a minted hold document.
    pub async fn release_hold(
        &self,
        auth: SchedulingAuth<'_>,
        hold_id: &str,
    ) -> Result<SchedulingComplete<()>, SchedulingClientError> {
        validate_identifier(hold_id, "the hold identifier is invalid")?;
        let url = self.url_from_constant(&format!("{HOLDS_PATH}/{hold_id}"))?;
        let request = self.authorized(self.http.delete(url), &auth);
        self.send_empty(request, StatusCode::NO_CONTENT).await
    }

    /// Confirm a hold or create an appointment directly; the two request
    /// shapes are mutually exclusive by the core's own contract.
    pub async fn create_appointment(
        &self,
        auth: SchedulingAuth<'_>,
        idempotency_key: &str,
        request: &CreateAppointmentRequest,
    ) -> Result<SchedulingComplete<AppointmentDocument>, SchedulingClientError> {
        self.post_json(
            &auth,
            APPOINTMENTS_PATH,
            idempotency_key,
            request,
            StatusCode::CREATED,
        )
        .await
    }

    /// Observe a retained original success without replaying a capacity command.
    /// A missing, changed or expired receipt is unresolved, not proof of no effect.
    pub async fn appointment_receipt(
        &self,
        auth: SchedulingAuth<'_>,
        idempotency_key: &str,
        body: &CreateAppointmentRequest,
    ) -> Result<SchedulingComplete<AppointmentDocument>, SchedulingClientError> {
        validate_idempotency_key(idempotency_key)?;
        let request = self
            .authorized(
                self.http
                    .post(self.url_from_constant(APPOINTMENT_RECEIPT_PATH)?)
                    .json(body),
                &auth,
            )
            .header(
                HeaderName::from_static(IDEMPOTENCY_KEY_HEADER),
                HeaderValue::from_str(idempotency_key).map_err(|_| {
                    SchedulingClientError::invalid_request("the idempotency key is invalid")
                })?,
            );
        self.send_json(request, StatusCode::OK).await
    }

    pub async fn get_appointment(
        &self,
        auth: SchedulingAuth<'_>,
        appointment_id: &str,
    ) -> Result<SchedulingComplete<AppointmentDocument>, SchedulingClientError> {
        validate_identifier(appointment_id, "the appointment identifier is invalid")?;
        self.get_json(&auth, &format!("{APPOINTMENTS_PATH}/{appointment_id}"), &[])
            .await
    }

    pub async fn list_appointments(
        &self,
        auth: SchedulingAuth<'_>,
        reference: &ExternalReference,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<SchedulingComplete<PageDocument<AppointmentDocument>>, SchedulingClientError> {
        validate_external_reference(reference)?;
        validate_cursor(cursor)?;
        validate_limit(limit)?;
        let mut query = vec![
            (
                EXTERNAL_REFERENCE_PRODUCT_QUERY_PARAMETER,
                reference.product.clone(),
            ),
            (
                EXTERNAL_REFERENCE_RECORD_TYPE_QUERY_PARAMETER,
                reference.record_type.clone(),
            ),
            (
                EXTERNAL_REFERENCE_IDENTIFIER_QUERY_PARAMETER,
                reference.identifier.clone(),
            ),
        ];
        if let Some(cursor) = cursor {
            query.push((CURSOR_QUERY_PARAMETER, cursor.to_owned()));
        }
        if let Some(limit) = limit {
            query.push((LIMIT_QUERY_PARAMETER, limit.to_string()));
        }
        let request = self.authorized(
            self.http
                .get(self.url_from_constant(APPOINTMENTS_PATH)?)
                .query(&query),
            &auth,
        );
        self.send_json(request, StatusCode::OK).await
    }

    pub async fn list_operational_appointments(
        &self,
        auth: SchedulingAuth<'_>,
        selection: &OperationalAppointmentQuery,
    ) -> Result<
        SchedulingComplete<PageDocument<OperationalAppointmentDocument>>,
        SchedulingClientError,
    > {
        validate_operational_selection(selection)?;
        let mut query = vec![
            (SERVICE_QUERY_PARAMETER, selection.service.clone()),
            (LOCATION_QUERY_PARAMETER, selection.location.clone()),
            (START_QUERY_PARAMETER, rfc3339(selection.start)),
            (END_QUERY_PARAMETER, rfc3339(selection.end)),
            (
                TIME_BASIS_QUERY_PARAMETER,
                match selection.time_basis {
                    OperationalTimeBasis::Displayed => "displayed",
                    OperationalTimeBasis::Occupied => "occupied",
                }
                .to_owned(),
            ),
        ];
        if let Some(offering) = selection.offering.as_deref() {
            query.push((OFFERING_QUERY_PARAMETER, offering.to_owned()));
        }
        if let Some(state) = selection.state {
            query.push((
                STATE_QUERY_PARAMETER,
                match state {
                    registry_scheduling_core::AppointmentStateDocument::Confirmed => "confirmed",
                    registry_scheduling_core::AppointmentStateDocument::Cancelled => "cancelled",
                }
                .to_owned(),
            ));
        }
        if let Some(resource) = selection.resource.as_deref() {
            query.push((RESOURCE_QUERY_PARAMETER, resource.to_owned()));
        }
        if let Some(reference) = selection.external_reference.as_ref() {
            query.extend([
                (
                    EXTERNAL_REFERENCE_PRODUCT_QUERY_PARAMETER,
                    reference.product.clone(),
                ),
                (
                    EXTERNAL_REFERENCE_RECORD_TYPE_QUERY_PARAMETER,
                    reference.record_type.clone(),
                ),
                (
                    EXTERNAL_REFERENCE_IDENTIFIER_QUERY_PARAMETER,
                    reference.identifier.clone(),
                ),
            ]);
        }
        if let Some(profile) = selection.access_profile.as_deref() {
            query.push((ACCESS_PROFILE_QUERY_PARAMETER, profile.to_owned()));
        }
        if let Some(cursor) = selection.cursor.as_deref() {
            query.push((CURSOR_QUERY_PARAMETER, cursor.to_owned()));
        }
        if let Some(limit) = selection.limit {
            query.push((LIMIT_QUERY_PARAMETER, limit.to_string()));
        }
        let request = self.authorized(
            self.http
                .get(self.url_from_constant(OPERATIONAL_APPOINTMENTS_PATH)?)
                .query(&query),
            &auth,
        );
        self.send_json(request, StatusCode::OK).await
    }

    pub async fn reschedule_appointment(
        &self,
        auth: SchedulingAuth<'_>,
        appointment_id: &str,
        idempotency_key: &str,
        request: &RescheduleAppointmentRequest,
    ) -> Result<SchedulingComplete<AppointmentDocument>, SchedulingClientError> {
        validate_identifier(appointment_id, "the appointment identifier is invalid")?;
        self.post_json(
            &auth,
            &format!("{APPOINTMENTS_PATH}/{appointment_id}/reschedule"),
            idempotency_key,
            request,
            StatusCode::OK,
        )
        .await
    }

    pub async fn cancel_appointment(
        &self,
        auth: SchedulingAuth<'_>,
        appointment_id: &str,
        idempotency_key: &str,
        request: &CancelAppointmentRequest,
    ) -> Result<SchedulingComplete<AppointmentDocument>, SchedulingClientError> {
        validate_identifier(appointment_id, "the appointment identifier is invalid")?;
        self.post_json(
            &auth,
            &format!("{APPOINTMENTS_PATH}/{appointment_id}/cancel"),
            idempotency_key,
            request,
            StatusCode::OK,
        )
        .await
    }

    /// Record or correct attendance for the exact appointment revision observed.
    pub async fn record_attendance(
        &self,
        auth: SchedulingAuth<'_>,
        appointment_id: &str,
        idempotency_key: &str,
        request: &RecordAttendanceRequest,
    ) -> Result<SchedulingComplete<AttendanceDocument>, SchedulingClientError> {
        validate_identifier(appointment_id, "the appointment identifier is invalid")?;
        self.mutation_json(
            Method::PUT,
            &auth,
            &format!("{APPOINTMENTS_PATH}/{appointment_id}/attendance"),
            idempotency_key,
            request,
            StatusCode::OK,
        )
        .await
    }

    pub async fn appointment_history(
        &self,
        auth: SchedulingAuth<'_>,
        appointment_id: &str,
        cursor: Option<&str>,
    ) -> Result<
        SchedulingComplete<PageDocument<AppointmentHistoryEntryDocument>>,
        SchedulingClientError,
    > {
        validate_identifier(appointment_id, "the appointment identifier is invalid")?;
        validate_cursor(cursor)?;
        self.get_json(
            &auth,
            &format!("{APPOINTMENTS_PATH}/{appointment_id}/history"),
            &cursor_query(cursor),
        )
        .await
    }

    pub async fn list_resources(
        &self,
        auth: SchedulingAuth<'_>,
        cursor: Option<&str>,
    ) -> Result<SchedulingComplete<PageDocument<ResourceDocument>>, SchedulingClientError> {
        validate_cursor(cursor)?;
        self.get_json(&auth, RESOURCES_PATH, &cursor_query(cursor))
            .await
    }

    pub async fn list_locations(
        &self,
        auth: SchedulingAuth<'_>,
        cursor: Option<&str>,
    ) -> Result<SchedulingComplete<PageDocument<LocationDocument>>, SchedulingClientError> {
        validate_cursor(cursor)?;
        self.get_json(&auth, LOCATIONS_PATH, &cursor_query(cursor))
            .await
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        auth: &SchedulingAuth<'_>,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<SchedulingComplete<T>, SchedulingClientError> {
        let request = self.authorized(
            self.http.get(self.url_from_constant(path)?).query(query),
            auth,
        );
        self.send_json(request, StatusCode::OK).await
    }

    async fn post_json<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        auth: &SchedulingAuth<'_>,
        path: &str,
        idempotency_key: &str,
        body: &B,
        expected_status: StatusCode,
    ) -> Result<SchedulingComplete<T>, SchedulingClientError> {
        self.mutation_json(
            Method::POST,
            auth,
            path,
            idempotency_key,
            body,
            expected_status,
        )
        .await
    }

    async fn mutation_json<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        method: Method,
        auth: &SchedulingAuth<'_>,
        path: &str,
        idempotency_key: &str,
        body: &B,
        expected_status: StatusCode,
    ) -> Result<SchedulingComplete<T>, SchedulingClientError> {
        validate_idempotency_key(idempotency_key)?;
        let request = self
            .authorized(
                self.http
                    .request(method, self.url_from_constant(path)?)
                    .json(body),
                auth,
            )
            .header(
                HeaderName::from_static(IDEMPOTENCY_KEY_HEADER),
                HeaderValue::from_str(idempotency_key).map_err(|_| {
                    SchedulingClientError::invalid_request("the idempotency key is invalid")
                })?,
            );
        self.send_keyed_json(request, expected_status).await
    }

    /// Send one idempotency-keyed command, resending the identical request
    /// under the same key while its outcome stays unknown, at most the
    /// configured number of times.
    async fn send_keyed_json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        expected_status: StatusCode,
    ) -> Result<SchedulingComplete<T>, SchedulingClientError> {
        let request = &request;
        retry_keyed_mutation(self.maximum_mutation_retries, || async move {
            let Some(attempt) = request.try_clone() else {
                return KeyedMutationAttempt::Settled(Err(SchedulingClientError::invalid_request(
                    "the request could not be prepared for sending",
                )));
            };
            let response = match self.send(attempt).await {
                Ok(response) => response,
                Err(error) => return keyed_attempt(Err(error), None, RetryAfter::Absent),
            };
            let status = response.status();
            let retry_after = RetryAfter::from_headers(response.headers());
            keyed_attempt(
                self.json_answer(response, expected_status).await,
                Some(status),
                retry_after,
            )
        })
        .await
    }

    fn authorized(&self, request: RequestBuilder, auth: &SchedulingAuth<'_>) -> RequestBuilder {
        request
            .header(AUTHORIZATION, auth.token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE)
    }

    fn url_from_constant(&self, path: &str) -> Result<Url, SchedulingClientError> {
        let segments = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
        append_path_segments(self.base_url.as_url(), &segments)
            .map_err(|_| SchedulingClientError::invalid_request("a route identifier is invalid"))
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        expected_status: StatusCode,
    ) -> Result<SchedulingComplete<T>, SchedulingClientError> {
        let response = self.send(request).await?;
        self.json_answer(response, expected_status).await
    }

    async fn json_answer<T: DeserializeOwned>(
        &self,
        response: Response,
        expected_status: StatusCode,
    ) -> Result<SchedulingComplete<T>, SchedulingClientError> {
        let status = response.status();
        if status != expected_status {
            return Err(self.problem_or_status(response).await);
        }
        let trace_id = response_trace(status, response.headers())?;
        if !exact_media_type(response.headers(), JSON_MEDIA_TYPE) {
            return Err(protocol(
                status,
                SchedulingProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        let body = read_bounded(response, self.maximum_response_bytes)
            .await
            .map_err(|error| SchedulingClientError::Transport {
                kind: read_failure_kind(&error),
            })?;
        let value = serde_json::from_slice(&body).map_err(|_| {
            protocol(
                status,
                SchedulingProtocolFailure::Body,
                Some(trace_id.clone()),
            )
        })?;
        Ok(SchedulingComplete { value, trace_id })
    }

    async fn send_empty(
        &self,
        request: RequestBuilder,
        expected_status: StatusCode,
    ) -> Result<SchedulingComplete<()>, SchedulingClientError> {
        let response = self.send(request).await?;
        let status = response.status();
        if status != expected_status {
            return Err(self.problem_or_status(response).await);
        }
        let trace_id = response_trace(status, response.headers())?;
        let body =
            read_bounded(response, 1)
                .await
                .map_err(|error| SchedulingClientError::Transport {
                    kind: read_failure_kind(&error),
                })?;
        if !body.is_empty() {
            return Err(protocol(
                status,
                SchedulingProtocolFailure::Body,
                Some(trace_id),
            ));
        }
        Ok(SchedulingComplete {
            value: (),
            trace_id,
        })
    }

    async fn send(&self, mut request: RequestBuilder) -> Result<Response, SchedulingClientError> {
        if let Some(trace) = &self.trace {
            let mut headers = reqwest::header::HeaderMap::new();
            trace.apply(&mut headers);
            request = request.headers(headers);
        }
        let response = request
            .send()
            .await
            .map_err(|error| SchedulingClientError::Transport {
                kind: send_failure_kind(&error),
            })?;
        validate_response_headers(response.headers(), self.peer_policy).map_err(
            |error| match error {
                ResponseHeaderError::DevelopmentPeer => SchedulingClientError::DevelopmentPeer,
                _ => protocol(
                    response.status(),
                    SchedulingProtocolFailure::HeaderBounds,
                    None,
                ),
            },
        )?;
        Ok(response)
    }

    async fn problem_or_status(&self, response: Response) -> SchedulingClientError {
        let status = response.status();
        let trace = response_trace(status, response.headers()).ok();
        if !exact_media_type(response.headers(), PROBLEM_MEDIA_TYPE) {
            return protocol(status, SchedulingProtocolFailure::Status, trace);
        }
        let body = match read_bounded(response, MAXIMUM_PROBLEM_BYTES).await {
            Ok(value) => value,
            Err(error) => {
                return SchedulingClientError::Transport {
                    kind: read_failure_kind(&error),
                };
            }
        };
        let document = match ProblemDocument::parse_exact(&body, MAXIMUM_PROBLEM_BYTES as usize) {
            Ok(value) => value,
            Err(_) => return protocol(status, SchedulingProtocolFailure::Problem, trace),
        };
        domain_problem(status, trace.as_deref(), &document)
    }
}

/// Decide between a typed domain problem and a protocol failure.
///
/// A domain problem requires every one of these to hold: the document's
/// status equals the response status, the code is in the closed vocabulary
/// and pins that same status, the response trace header matches the
/// document's trace identifier, and the type URI equals the pinned
/// definition. Any mismatch, and any code outside the closed vocabulary (a
/// platform-owned transport problem carrying a different type base, for
/// example), is the edge talking: a protocol failure, never a domain
/// problem.
///
/// The title and the remediation detail are deliberately not compared. They
/// are human-readable members of the answer, and the caller reads its own
/// pinned copies through `code.title()` and `code.detail()`. Holding the
/// deployment to this build's wording would make an editorial change to a
/// title, or a deployment one release ahead, an unrecoverable protocol
/// failure over a refusal the code already named exactly.
pub(crate) fn domain_problem(
    status: StatusCode,
    header_trace: Option<&str>,
    document: &ProblemDocument,
) -> SchedulingClientError {
    let trace_id = header_trace.map(str::to_owned);
    let Some(code) = ProblemCode::from_code(&document.code) else {
        return protocol(status, SchedulingProtocolFailure::Problem, trace_id);
    };
    if document.status != status.as_u16()
        || code.http_status() != status.as_u16()
        || header_trace != Some(document.trace_id.as_str())
        || document.type_uri != type_uri(code.code())
    {
        return protocol(status, SchedulingProtocolFailure::Problem, trace_id);
    }
    SchedulingClientError::Problem {
        status: status.as_u16(),
        code,
        trace_id,
    }
}

/// Classify one attempt of a keyed command for the shared retry loop, with
/// the shared rule. Any unknown outcome on a 5xx answer is resent, whatever
/// stage of decoding it reached.
fn keyed_attempt<T>(
    result: Result<T, SchedulingClientError>,
    status: Option<StatusCode>,
    retry_after: RetryAfter,
) -> KeyedMutationAttempt<T, SchedulingClientError> {
    classify_keyed_attempt(
        result,
        status,
        retry_after,
        SchedulingClientError::is_outcome_unknown,
        SchedulingClientError::resend_may_settle,
    )
}

fn response_trace(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Result<String, SchedulingClientError> {
    response_trace_id(headers)
        .map(|value| value.as_str().to_owned())
        .map_err(|_| protocol(status, SchedulingProtocolFailure::TraceContext, None))
}

fn exact_media_type(headers: &reqwest::header::HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    matches!(
        (values.next(), values.next()),
        (Some(value), None) if value.as_bytes() == expected.as_bytes()
    )
}

fn protocol(
    status: StatusCode,
    failure: SchedulingProtocolFailure,
    trace_id: Option<String>,
) -> SchedulingClientError {
    SchedulingClientError::Protocol {
        status: status.as_u16(),
        failure,
        trace_id,
    }
}

fn cursor_query(cursor: Option<&str>) -> Vec<(&'static str, &str)> {
    cursor
        .map(|value| vec![(CURSOR_QUERY_PARAMETER, value)])
        .unwrap_or_default()
}

fn rfc3339(instant: DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn validate_idempotency_key(idempotency_key: &str) -> Result<(), SchedulingClientError> {
    if idempotency_key.is_empty()
        || idempotency_key.len() > MAXIMUM_IDEMPOTENCY_KEY_BYTES
        || !idempotency_key.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(SchedulingClientError::invalid_request(
            "the idempotency key is invalid",
        ));
    }
    Ok(())
}

fn validate_cursor(cursor: Option<&str>) -> Result<(), SchedulingClientError> {
    if cursor.is_some_and(|value| value.is_empty() || value.len() > MAXIMUM_CURSOR_BYTES) {
        return Err(SchedulingClientError::invalid_request(
            "the cursor is invalid",
        ));
    }
    Ok(())
}

/// A route identifier is an opaque string a minted document carried, so it is
/// validated as a whole before it becomes a path segment: anything that would
/// split into several segments, or leave the segment alphabet the runtime's
/// own identifiers live in, is a caller defect, never a silent detour to a
/// different route.
fn validate_identifier(
    identifier: &str,
    reason: &'static str,
) -> Result<(), SchedulingClientError> {
    if identifier.is_empty()
        || identifier.len() > MAXIMUM_IDENTIFIER_BYTES
        || !identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(SchedulingClientError::invalid_request(reason));
    }
    Ok(())
}

/// The offering selector both availability routes carry. It travels as a
/// query parameter rather than a path segment, so an out-of-grammar value
/// cannot reach a different route; what it would otherwise buy is a round
/// trip spent sending a URL the runtime's own grammar already refuses. An
/// offering is authored in a policy rather than minted into a document, so
/// the grammar it is held to here is the one the runtime publishes offerings
/// under, not the wider alphabet an opaque route identifier travels in.
fn validate_offering(offering: &str) -> Result<(), SchedulingClientError> {
    if valid_identifier(offering) {
        return Ok(());
    }
    Err(SchedulingClientError::invalid_request(
        "the offering selector is invalid",
    ))
}

fn validate_availability(
    offering: &str,
    _start: Option<DateTime<Utc>>,
    _end: Option<DateTime<Utc>>,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<(), SchedulingClientError> {
    validate_offering(offering)?;
    validate_cursor(cursor)?;
    validate_limit(limit)
}

fn validate_availability_selection(
    selection: &AvailabilitySelection,
) -> Result<(), SchedulingClientError> {
    if selection
        .duration_minutes
        .is_some_and(|duration| !(1..=MAXIMUM_BOOKING_DURATION_MINUTES).contains(&duration))
    {
        return Err(SchedulingClientError::invalid_request(
            "the requested duration is outside the accepted range",
        ));
    }
    if selection
        .resource
        .as_deref()
        .is_some_and(|resource| !valid_identifier(resource))
    {
        return Err(SchedulingClientError::invalid_request(
            "the resource selector is invalid",
        ));
    }
    Ok(())
}

fn validate_limit(limit: Option<u32>) -> Result<(), SchedulingClientError> {
    if limit == Some(0) {
        return Err(SchedulingClientError::invalid_request(
            "the page size is outside the accepted range",
        ));
    }
    Ok(())
}

fn validate_external_reference(reference: &ExternalReference) -> Result<(), SchedulingClientError> {
    if valid_identifier(&reference.product)
        && valid_identifier(&reference.record_type)
        && valid_reference(&reference.identifier)
    {
        return Ok(());
    }
    Err(SchedulingClientError::invalid_request(
        "the external reference is invalid",
    ))
}

fn validate_operational_selection(
    selection: &OperationalAppointmentQuery,
) -> Result<(), SchedulingClientError> {
    for identifier in [
        Some(selection.service.as_str()),
        Some(selection.location.as_str()),
        selection.offering.as_deref(),
        selection.resource.as_deref(),
        selection.access_profile.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !valid_identifier(identifier) {
            return Err(SchedulingClientError::invalid_request(
                "an operational selector is invalid",
            ));
        }
    }
    if selection.end <= selection.start {
        return Err(SchedulingClientError::invalid_request(
            "the operational interval is invalid",
        ));
    }
    if let Some(reference) = selection.external_reference.as_ref() {
        validate_external_reference(reference)?;
    }
    validate_cursor(selection.cursor.as_deref())?;
    if selection.limit == Some(0)
        || selection
            .limit
            .is_some_and(|limit| limit > u32::MAX as usize)
    {
        return Err(SchedulingClientError::invalid_request(
            "the page size is outside the accepted range",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    #[test]
    fn idempotency_keys_are_bounded_before_io() {
        assert!(validate_idempotency_key("hold-7").is_ok());
        assert!(validate_idempotency_key(&"x".repeat(MAXIMUM_IDEMPOTENCY_KEY_BYTES)).is_ok());
        assert!(validate_idempotency_key("").is_err());
        assert!(validate_idempotency_key(&"x".repeat(MAXIMUM_IDEMPOTENCY_KEY_BYTES + 1)).is_err());
        assert!(validate_idempotency_key("line\nbreak").is_err());
    }

    #[test]
    fn cursors_are_bounded_before_io() {
        assert!(validate_cursor(None).is_ok());
        assert!(validate_cursor(Some("opaque-cursor")).is_ok());
        assert!(validate_cursor(Some("")).is_err());
        assert!(validate_cursor(Some(&"x".repeat(MAXIMUM_CURSOR_BYTES + 1))).is_err());
    }

    #[test]
    fn route_identifiers_stay_one_path_segment() {
        let reason = "the appointment identifier is invalid";
        let uuid = "0199d0e0-8f2a-7c3b-9d4e-5f6a7b8c9d0e";
        assert!(validate_identifier(uuid, reason).is_ok());
        assert!(validate_identifier("appt-1", reason).is_ok());
        assert!(validate_identifier("claim_appt.1", reason).is_ok());
        for foreign in [
            "",
            "appt/1",
            "appt?x",
            "appt#y",
            "appt%2F1",
            "space id",
            "../appt",
            &"x".repeat(MAXIMUM_IDENTIFIER_BYTES + 1),
        ] {
            assert!(
                validate_identifier(foreign, reason).is_err(),
                "{foreign:?} must be refused"
            );
        }
    }

    #[test]
    fn availability_selectors_are_validated_before_io() {
        let start = Utc.with_ymd_and_hms(2026, 10, 5, 2, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 10, 5, 2, 30, 0).unwrap();
        assert!(validate_availability(
            "registry-update-30",
            Some(start),
            Some(end),
            None,
            Some(25)
        )
        .is_ok());
        assert!(validate_availability("", None, None, None, None).is_err());
        assert!(validate_availability("registry-update-30", None, None, Some(""), None).is_err());
        assert!(validate_availability("registry-update-30", None, None, None, Some(0)).is_err());
    }

    /// Both availability entry points refuse an out-of-grammar selector
    /// before any I/O, against the grammar the runtime publishes offerings
    /// under rather than the looser one a route segment carries: a selector
    /// the runtime would refuse on arrival is refused here instead.
    #[test]
    fn offering_selectors_are_bounded_before_io() {
        assert!(validate_offering("registry-update-30").is_ok());
        assert!(validate_offering("registry_update").is_ok());
        for foreign in [
            "",
            "registry/update",
            "registry update",
            "registry?update",
            // Each of these is a legal opaque route segment and no
            // identifier the policy grammar admits.
            "Registry_Update",
            "registry.update",
            "30-minute-update",
            &"x".repeat(65),
            &"x".repeat(MAXIMUM_IDENTIFIER_BYTES + 1),
        ] {
            assert!(
                validate_offering(foreign).is_err(),
                "{foreign:?} must be refused"
            );
            assert!(
                validate_availability(foreign, None, None, None, None).is_err(),
                "{foreign:?} must be refused by availability"
            );
        }
    }

    #[test]
    fn availability_ranges_preserve_runtime_normalization() {
        let start = Utc.with_ymd_and_hms(2026, 10, 5, 2, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 10, 5, 2, 30, 0).unwrap();
        assert!(
            validate_availability("registry-update-30", Some(start), Some(start), None, None)
                .is_ok()
        );
        assert!(
            validate_availability("registry-update-30", Some(end), Some(start), None, None).is_ok()
        );
    }

    /// Times render exactly as the runtime answers them: UTC instants with
    /// no sub-second part carry the `Z` designator, and a sub-second part
    /// keeps its precision instead of being truncated.
    #[test]
    fn query_instants_render_as_whole_second_rfc3339() {
        let whole = Utc.with_ymd_and_hms(2026, 10, 5, 2, 0, 0).unwrap();
        assert_eq!(rfc3339(whole), "2026-10-05T02:00:00Z");
        let precise = Utc.with_ymd_and_hms(2026, 10, 5, 2, 0, 0).unwrap()
            + chrono::Duration::milliseconds(250);
        assert_eq!(rfc3339(precise), "2026-10-05T02:00:00.250Z");
    }
}

#[cfg(test)]
mod peer_posture_tests {
    use super::*;
    use axum::http::header::{HeaderMap, HeaderValue};
    use axum::{routing::any, Router};

    #[tokio::test]
    async fn response_posture_follows_the_peer_policy() {
        for posture in [None, Some("production"), Some("development")] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert(
                "traceparent",
                HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            );
            if let Some(posture) = posture {
                headers.insert("registry-posture", HeaderValue::from_static(posture));
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url =
                url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let server = tokio::spawn(async move {
                let router = Router::new().fallback(any(move || async move { (headers, r#"{}"#) }));
                axum::serve(listener, router).await.unwrap();
            });
            for policy in [
                PeerPolicy::RefuseDevelopmentPeer,
                PeerPolicy::AcceptDevelopmentPeer,
            ] {
                let client =
                    SchedulingClient::new(SchedulingClientConfig::new(url.clone(), policy))
                        .unwrap();
                let response = client.send(client.http.get(url.clone())).await;
                if posture == Some("development") && policy == PeerPolicy::RefuseDevelopmentPeer {
                    assert!(matches!(
                        response,
                        Err(SchedulingClientError::DevelopmentPeer)
                    ));
                } else {
                    response.expect("peer response accepted");
                }
            }
            server.abort();
        }
    }
}
