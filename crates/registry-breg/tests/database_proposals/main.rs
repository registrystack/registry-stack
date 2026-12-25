// SPDX-License-Identifier: Apache-2.0
//! Proposals and actions: review, authority, attachments and recovery.
//!
//! Each file stays at its own path and is a module of this one program, so its
//! tests run beside the others instead of waiting for the previous program to
//! end. Every test creates its own database and roles. A test that reads a
//! process-wide counter, installs a log subscriber or changes the environment
//! belongs in a program of its own.

// Files load the shared fixtures they need, so any of them can move to a
// program of its own unchanged.
#![allow(clippy::duplicate_mod)]

#[path = "../postgres_acting_for_examples.rs"]
mod postgres_acting_for_examples;
#[path = "../postgres_action_availability.rs"]
mod postgres_action_availability;
#[path = "../postgres_action_continuation.rs"]
mod postgres_action_continuation;
#[path = "../postgres_action_task_grants.rs"]
mod postgres_action_task_grants;
#[path = "../postgres_facility_proposal.rs"]
mod postgres_facility_proposal;
#[path = "../postgres_field_rules.rs"]
mod postgres_field_rules;
#[path = "../postgres_generated_console.rs"]
mod postgres_generated_console;
#[path = "../postgres_immediate_action_examples.rs"]
mod postgres_immediate_action_examples;
#[path = "../postgres_immediate_action_generated_identifiers.rs"]
mod postgres_immediate_action_generated_identifiers;
#[path = "../postgres_immediate_action_requirements.rs"]
mod postgres_immediate_action_requirements;
#[path = "../postgres_multi_reference_action_authority.rs"]
mod postgres_multi_reference_action_authority;
#[path = "../postgres_proposal_carry_ledger.rs"]
mod postgres_proposal_carry_ledger;
#[path = "../postgres_proposal_generated_identifiers.rs"]
mod postgres_proposal_generated_identifiers;
#[path = "../postgres_proposal_guard_failure.rs"]
mod postgres_proposal_guard_failure;
#[path = "../postgres_proposal_hooks.rs"]
mod postgres_proposal_hooks;
#[path = "../postgres_proposal_human_recovery.rs"]
mod postgres_proposal_human_recovery;
#[path = "../postgres_proposal_recovery_permissions.rs"]
mod postgres_proposal_recovery_permissions;
#[path = "../postgres_proposal_s3.rs"]
mod postgres_proposal_s3;
#[path = "../postgres_proposal_shape_activation.rs"]
mod postgres_proposal_shape_activation;
#[path = "../postgres_proposal_subject.rs"]
mod postgres_proposal_subject;
#[path = "../postgres_proposal_task_authority.rs"]
mod postgres_proposal_task_authority;
#[path = "../postgres_record_attachments.rs"]
mod postgres_record_attachments;
#[path = "../postgres_reviewed_change_example.rs"]
mod postgres_reviewed_change_example;
