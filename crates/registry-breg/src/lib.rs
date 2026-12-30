// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

pub mod access;
pub mod access_comparison;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub mod access_preview;
pub(crate) mod acting_for;
#[cfg(feature = "runtime")]
pub mod activation_notice;
pub mod authority;
#[cfg(feature = "runtime")]
mod subject_access_log;
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use subject_access_log::{
    expire_subject_access_log_for_test, run_subject_access_log_retention_for_test,
};

#[cfg(feature = "runtime")]
pub(crate) mod action_continuation;
#[cfg(feature = "runtime")]
pub mod action_evidence;
#[cfg(feature = "runtime")]
pub mod action_evidence_client;
#[cfg(feature = "runtime")]
pub mod action_evidence_config;
pub mod action_evidence_contracts;
#[cfg(test)]
#[path = "tests/action_evidence_fixture.rs"]
pub(crate) mod action_evidence_fixture;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub mod action_evidence_maintenance;
#[cfg(feature = "runtime")]
pub mod action_evidence_retention;
pub mod action_evidence_validation;
pub mod action_handler;
pub(crate) mod action_outcome;
#[cfg(feature = "runtime")]
pub mod api;
pub mod artifacts;
pub mod attachment;
#[cfg(feature = "runtime")]
pub mod attachment_storage;
#[cfg(feature = "runtime")]
pub mod attachment_store;
#[cfg(feature = "runtime")]
pub mod attachment_verification;
#[cfg(feature = "runtime")]
pub mod attachment_verification_worker;
#[cfg(feature = "runtime")]
pub mod audit;
#[cfg(feature = "runtime")]
pub mod auth;
pub(crate) mod authoring_integrity;
mod batch_result;
#[cfg(feature = "runtime")]
pub mod cli;
#[cfg(feature = "runtime")]
pub(crate) mod commit_evidence;
#[cfg(any(feature = "runtime", test))]
pub(crate) mod commit_guard;
pub mod compiler;
pub mod consent;
pub mod contract;
#[cfg(feature = "runtime")]
pub mod correlation;
#[cfg(feature = "runtime")]
pub mod cursor;
pub mod data;
pub mod declared_assets;
pub mod derived_sql;
pub mod diagnostics;
pub mod disclosure;
#[cfg(feature = "runtime")]
pub mod event_destination;
pub(crate) mod event_record;
pub mod evidence_source;
#[cfg(feature = "tooling")]
pub mod example_references;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub mod external_projection_maintenance;
#[cfg(feature = "runtime")]
pub(crate) mod external_refresh_config;
#[cfg(feature = "runtime")]
pub mod external_source;
pub(crate) mod external_view_artifacts;
pub mod external_views;
#[cfg(feature = "runtime")]
pub mod field_encryption;
#[cfg(feature = "runtime")]
pub mod field_encryption_backfill;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub mod fixtures;
pub mod generated_ddl;
#[cfg(feature = "runtime")]
pub(crate) mod generated_identifiers;
pub mod hierarchy;
#[cfg(feature = "runtime")]
pub(crate) mod history_commit;
#[cfg(feature = "runtime")]
pub mod history_context;
#[cfg(feature = "runtime")]
pub mod history_erasure;
#[cfg(feature = "runtime")]
pub mod history_maintenance;
#[cfg(feature = "runtime")]
pub(crate) mod history_migration;
#[cfg(feature = "runtime")]
pub mod history_rebaseline;
pub(crate) mod history_reference;
pub mod history_schema;
#[cfg(feature = "runtime")]
pub(crate) mod history_store;
#[cfg(feature = "runtime")]
pub mod hooks;
#[cfg(feature = "runtime")]
pub mod idempotency;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub mod idempotency_retention;
pub mod immediate_actions;
#[cfg(feature = "runtime")]
pub mod import_authority;
pub(crate) mod ingestion_artifacts;
#[cfg(feature = "runtime")]
mod ingestion_store;
#[cfg(feature = "runtime")]
mod input_patterns;
#[cfg(feature = "runtime")]
pub mod instance_claim;
pub mod lifecycle;
pub mod literal_text;
pub mod logical_names;
pub mod manifest_adapter;
pub mod member_coverage;
pub(crate) mod membership;
#[cfg(feature = "runtime")]
pub mod metrics;
#[cfg(feature = "runtime")]
pub mod migration;
#[cfg(feature = "runtime")]
pub mod migration_plan;
#[cfg(feature = "runtime")]
pub mod migration_reconcile;
pub mod model;
#[cfg(feature = "runtime")]
pub mod mutation;
pub mod odrl_export;
#[cfg(feature = "runtime")]
pub mod open_work_report;
#[cfg(feature = "runtime")]
pub mod outbox;
#[cfg(feature = "runtime")]
pub mod package;
pub mod physical_names;
pub mod plan;
#[cfg(feature = "runtime")]
pub mod postgres;
pub mod predicate;
pub mod problem;
pub mod problem_location;
#[cfg(feature = "runtime")]
pub mod proposal_events;
pub mod proposal_hooks;
#[cfg(feature = "runtime")]
mod proposal_messages;
#[cfg(feature = "runtime")]
mod proposal_prepare;
#[cfg(feature = "runtime")]
pub mod proposal_retention;
#[cfg(feature = "runtime")]
mod proposal_store;
pub(crate) mod proposal_subject;
pub mod proposal_workflow;
pub mod query;
#[cfg(feature = "runtime")]
pub(crate) mod query_binding;
#[cfg(feature = "runtime")]
pub(crate) mod record_contract;
pub mod record_profile;
mod record_rule_coverage;
pub mod release_hooks;
#[cfg(all(feature = "runtime", feature = "tooling"))]
mod release_steps;
pub mod review_integration;
#[cfg(feature = "runtime")]
pub mod review_recovery;
#[cfg(feature = "runtime")]
pub mod review_store;
#[cfg(feature = "runtime")]
pub mod revision;
mod rhai_literal_lint;
pub mod rhai_planner;
#[cfg(feature = "runtime")]
pub mod runtime_config;
#[cfg(feature = "schema")]
pub mod schema;
pub(crate) mod sealed_predicates;
#[cfg(all(test, feature = "runtime", feature = "tooling"))]
#[path = "../tests/support/sealed_release.rs"]
mod sealed_release;
#[cfg(feature = "runtime")]
pub mod startup;
pub(crate) mod statistical_artifacts;
pub mod statistics;
#[cfg(feature = "runtime")]
pub(crate) mod statistics_store;
#[cfg(feature = "runtime")]
pub(crate) mod stored_bytes;
#[cfg(feature = "runtime")]
pub mod task_grant;
#[cfg(feature = "runtime")]
pub mod timer_activation_preview;
#[cfg(feature = "runtime")]
pub mod timer_operator;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub mod tooling;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub mod unattended;
pub mod unique_set;
#[cfg(feature = "runtime")]
pub(crate) mod unread_field;

#[cfg(feature = "runtime")]
pub use action_continuation::ACTION_CONTINUATIONS_TABLE;
pub use artifacts::{GeneratedArtifact, GeneratedArtifacts};
#[cfg(feature = "runtime")]
pub use cli::command;
pub use compiler::{compile_project, compile_project_with_assets, CompileProfile};
pub use contract::{
    parse_module_json, parse_module_yaml, parse_project_json, parse_project_yaml, RegistryModule,
    RegistryProject,
};
pub use diagnostics::{CompileFailure, Diagnostic, DiagnosticSeverity, RelatedDiagnostic};
pub use model::CompiledRegistry;

#[cfg(all(test, feature = "runtime"))]
mod token_characterisation;
