// SPDX-License-Identifier: Apache-2.0
//! Compiler and contract tests that need no database, server or process state.
//!
//! Each file stays at its own path and is a module of this one program, so the
//! library is linked once instead of once per file. A test that changes the
//! environment, the working directory or a process-wide counter belongs in a
//! program of its own.

// Files load the shared fixtures they need, so any of them can move to a
// program of its own unchanged.
#![allow(clippy::duplicate_mod)]

#[path = "../access_configuration.rs"]
mod access_configuration;
#[path = "../access_explanation.rs"]
mod access_explanation;
#[path = "../access_profiles_map.rs"]
mod access_profiles_map;
#[path = "../access_sentinels.rs"]
mod access_sentinels;
#[path = "../action_evidence_handler.rs"]
mod action_evidence_handler;
#[path = "../action_handler_declaration.rs"]
mod action_handler_declaration;
#[path = "../action_input_patterns.rs"]
mod action_input_patterns;
#[path = "../actions_functions_map.rs"]
mod actions_functions_map;
#[path = "../attachment_promotion_compiler.rs"]
mod attachment_promotion_compiler;
#[path = "../authored_labels.rs"]
mod authored_labels;
#[path = "../compiled_ddl_pins.rs"]
mod compiled_ddl_pins;
#[path = "../compiled_handler_wire.rs"]
mod compiled_handler_wire;
#[path = "../compiler_contract.rs"]
mod compiler_contract;
#[path = "../compiler_statistics.rs"]
mod compiler_statistics;
#[path = "../compiler_webhook.rs"]
mod compiler_webhook;
#[path = "../consent_access.rs"]
mod consent_access;
#[path = "../data_operations.rs"]
mod data_operations;
#[path = "../disclosure_compile.rs"]
mod disclosure_compile;
#[path = "../disclosure_exposure.rs"]
mod disclosure_exposure;
#[path = "../event_record_compiler.rs"]
mod event_record_compiler;
#[path = "../explicit_row_authority.rs"]
mod explicit_row_authority;
#[path = "../external_views.rs"]
mod external_views;
#[path = "../external_views_example.rs"]
mod external_views_example;
#[path = "../field_encryption_contract.rs"]
mod field_encryption_contract;
#[path = "../field_rules_compile.rs"]
mod field_rules_compile;
#[path = "../generated_identifier_compiler.rs"]
mod generated_identifier_compiler;
#[path = "../hook_declaration.rs"]
mod hook_declaration;
#[path = "../immediate_action_compiler.rs"]
mod immediate_action_compiler;
#[path = "../immediate_action_handler.rs"]
mod immediate_action_handler;
#[path = "../immediate_action_requirements.rs"]
mod immediate_action_requirements;
#[path = "../import_grant_admission.rs"]
mod import_grant_admission;
#[path = "../import_grant_compiler.rs"]
mod import_grant_compiler;
#[path = "../install_script.rs"]
mod install_script;
#[path = "../membership_access.rs"]
mod membership_access;
#[path = "../migration_review_permission_order.rs"]
mod migration_review_permission_order;
#[path = "../module_provenance.rs"]
mod module_provenance;
#[path = "../native_inspection_inventory.rs"]
mod native_inspection_inventory;
#[path = "../native_patterns.rs"]
mod native_patterns;
#[path = "../native_plan_security.rs"]
mod native_plan_security;
#[path = "../odrl_export.rs"]
mod odrl_export;
#[path = "../ordered_plan_contract.rs"]
mod ordered_plan_contract;
#[path = "../permission_groups.rs"]
mod permission_groups;
#[path = "../project_collections_map.rs"]
mod project_collections_map;
#[path = "../proposal_asks.rs"]
mod proposal_asks;
#[path = "../proposal_default_grants.rs"]
mod proposal_default_grants;
#[path = "../proposal_generated_identifier_policies.rs"]
mod proposal_generated_identifier_policies;
#[path = "../proposal_messages_compiler.rs"]
mod proposal_messages_compiler;
#[path = "../proposal_party_compiler.rs"]
mod proposal_party_compiler;
#[path = "../proposal_slot_rules.rs"]
mod proposal_slot_rules;
#[path = "../proposal_status_contract.rs"]
mod proposal_status_contract;
#[path = "../record_types_map.rs"]
mod record_types_map;
#[path = "../reference_authority_authoring.rs"]
mod reference_authority_authoring;
#[path = "../reference_indexes.rs"]
mod reference_indexes;
#[path = "../registry_timezone.rs"]
mod registry_timezone;
#[path = "../release_hooks.rs"]
mod release_hooks;
#[path = "../required_filters_compile.rs"]
mod required_filters_compile;
#[path = "../row_boundary_sets.rs"]
mod row_boundary_sets;
#[path = "../script_baseline.rs"]
mod script_baseline;
#[path = "../standing_agent_ceiling.rs"]
mod standing_agent_ceiling;
#[path = "../statistics.rs"]
mod statistics;
#[path = "../task_grant_row_findings.rs"]
mod task_grant_row_findings;
#[path = "../temporal_last_day.rs"]
mod temporal_last_day;
#[path = "../temporal_reads.rs"]
mod temporal_reads;
#[path = "../timer_authoring.rs"]
mod timer_authoring;
