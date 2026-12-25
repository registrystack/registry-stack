// SPDX-License-Identifier: Apache-2.0
//! Packages: activation, migration, indexes, hierarchies and fixture journeys.
//!
//! Each file stays at its own path and is a module of this one program, so its
//! tests run beside the others instead of waiting for the previous program to
//! end. Every test creates its own database and roles. A test that reads a
//! process-wide counter, installs a log subscriber or changes the environment
//! belongs in a program of its own.

// Files load the shared fixtures they need, so any of them can move to a
// program of its own unchanged.
#![allow(clippy::duplicate_mod)]

#[path = "../mandate_checks.rs"]
mod mandate_checks;
#[path = "../postgres_compiled_schema.rs"]
mod postgres_compiled_schema;
#[path = "../postgres_consent_examples.rs"]
mod postgres_consent_examples;
#[path = "../postgres_evidence_source_patterns.rs"]
mod postgres_evidence_source_patterns;
#[path = "../postgres_fixture_journeys.rs"]
mod postgres_fixture_journeys;
#[path = "../postgres_generated_identifier_migration.rs"]
mod postgres_generated_identifier_migration;
#[path = "../postgres_hierarchy.rs"]
mod postgres_hierarchy;
#[path = "../postgres_history_migration.rs"]
mod postgres_history_migration;
#[path = "../postgres_index_preparation.rs"]
mod postgres_index_preparation;
#[path = "../postgres_list_page_plans.rs"]
mod postgres_list_page_plans;
#[path = "../postgres_logical_sql_names.rs"]
mod postgres_logical_sql_names;
#[path = "../postgres_migration.rs"]
mod postgres_migration;
#[path = "../postgres_package.rs"]
mod postgres_package;
#[path = "../postgres_pilot_acceptance.rs"]
mod postgres_pilot_acceptance;
#[path = "../postgres_predicate_conformance.rs"]
mod postgres_predicate_conformance;
#[path = "../postgres_reference_indexes.rs"]
mod postgres_reference_indexes;
#[path = "../postgres_registry_extensibility.rs"]
mod postgres_registry_extensibility;
#[path = "../postgres_restored_definitions.rs"]
mod postgres_restored_definitions;
#[path = "../postgres_spatial_migration.rs"]
mod postgres_spatial_migration;
#[path = "../postgres_within.rs"]
mod postgres_within;
