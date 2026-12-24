// SPDX-License-Identifier: Apache-2.0
//! Stored records: writes, reads, history, imports, data exchange and statistics.
//!
//! Each file stays at its own path and is a module of this one program, so its
//! tests run beside the others instead of waiting for the previous program to
//! end. Every test creates its own database and roles. A test that reads a
//! process-wide counter, installs a log subscriber or changes the environment
//! belongs in a program of its own.

// Files load the shared fixtures they need, so any of them can move to a
// program of its own unchanged.
#![allow(clippy::duplicate_mod)]

#[path = "../postgres_access_log.rs"]
mod postgres_access_log;
#[path = "../postgres_batch.rs"]
mod postgres_batch;
#[path = "../postgres_client_capabilities.rs"]
mod postgres_client_capabilities;
#[path = "../postgres_client_relationships.rs"]
mod postgres_client_relationships;
#[path = "../postgres_connection_diagnostics.rs"]
mod postgres_connection_diagnostics;
#[path = "../postgres_consent_access.rs"]
mod postgres_consent_access;
#[path = "../postgres_constraint_races.rs"]
mod postgres_constraint_races;
#[path = "../postgres_data_export.rs"]
mod postgres_data_export;
#[path = "../postgres_data_facility.rs"]
mod postgres_data_facility;
#[path = "../postgres_derived_values.rs"]
mod postgres_derived_values;
#[path = "../postgres_event_record_examples.rs"]
mod postgres_event_record_examples;
#[path = "../postgres_event_record_reader.rs"]
mod postgres_event_record_reader;
#[path = "../postgres_generated_identifier_batch_import.rs"]
mod postgres_generated_identifier_batch_import;
#[path = "../postgres_generated_identifiers.rs"]
mod postgres_generated_identifiers;
#[path = "../postgres_historical.rs"]
mod postgres_historical;
#[path = "../postgres_import_authority.rs"]
mod postgres_import_authority;
#[path = "../postgres_ingestion_contract.rs"]
mod postgres_ingestion_contract;
#[path = "../postgres_ingestion_receipts.rs"]
mod postgres_ingestion_receipts;
#[path = "../postgres_ingestion_runs.rs"]
mod postgres_ingestion_runs;
#[path = "../postgres_kernel.rs"]
mod postgres_kernel;
#[path = "../postgres_mutation_logical_names.rs"]
mod postgres_mutation_logical_names;
#[path = "../postgres_partial_unique.rs"]
mod postgres_partial_unique;
#[path = "../postgres_read.rs"]
mod postgres_read;
#[path = "../postgres_read_cancellation.rs"]
mod postgres_read_cancellation;
#[path = "../postgres_read_dependencies.rs"]
mod postgres_read_dependencies;
#[path = "../postgres_record_profile_conformance.rs"]
mod postgres_record_profile_conformance;
#[path = "../postgres_record_timer_clock.rs"]
mod postgres_record_timer_clock;
#[path = "../postgres_record_timer_retention.rs"]
mod postgres_record_timer_retention;
#[path = "../postgres_reference_integrity.rs"]
mod postgres_reference_integrity;
#[path = "../postgres_required_filters.rs"]
mod postgres_required_filters;
#[path = "../postgres_revision_http.rs"]
mod postgres_revision_http;
#[path = "../postgres_spatial_read.rs"]
mod postgres_spatial_read;
#[path = "../postgres_spatial_storage.rs"]
mod postgres_spatial_storage;
#[path = "../postgres_statistics.rs"]
mod postgres_statistics;
#[path = "../postgres_statistics_byte_limits.rs"]
mod postgres_statistics_byte_limits;
#[path = "../postgres_statistics_exact.rs"]
mod postgres_statistics_exact;
#[path = "../postgres_statistics_first_period.rs"]
mod postgres_statistics_first_period;
#[path = "../postgres_statistics_geography.rs"]
mod postgres_statistics_geography;
#[path = "../postgres_statistics_history.rs"]
mod postgres_statistics_history;
#[path = "../postgres_statistics_measures.rs"]
mod postgres_statistics_measures;
#[path = "../postgres_statistics_protected_sums.rs"]
mod postgres_statistics_protected_sums;
#[path = "../postgres_statistics_series.rs"]
mod postgres_statistics_series;
#[path = "../postgres_statistics_stock.rs"]
mod postgres_statistics_stock;
#[path = "../postgres_temporal_corrections.rs"]
mod postgres_temporal_corrections;
#[path = "../postgres_tombstone_revision.rs"]
mod postgres_tombstone_revision;
#[path = "../postgres_workspace_metadata.rs"]
mod postgres_workspace_metadata;
