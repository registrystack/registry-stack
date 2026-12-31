#!/usr/bin/env bash
set -euo pipefail

# Each installed-host test needs an empty ledger and exclusive use of it.
image='docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675'
password="$(openssl rand -hex 24)"
container="$(POSTGRES_PASSWORD="$password" docker run --detach --rm \
	--env POSTGRES_PASSWORD --publish 127.0.0.1::5432 "$image")"
trap 'docker stop "$container" >/dev/null' EXIT
endpoint="$(docker port "$container" 5432/tcp)"
[[ "$endpoint" =~ ^127\.0\.0\.1:[0-9]+$ ]]

# The temporary server during image initialization only accepts sockets.
deadline=$((SECONDS + 60))
until docker exec "$container" pg_isready -h 127.0.0.1 -U postgres >/dev/null; do
	if ((SECONDS >= deadline)); then
		printf 'Flow PostgreSQL fixture did not become ready\n' >&2
		exit 1
	fi
	sleep 1
done

run_case() {
	local database="$1" test_path="$2"
	docker exec "$container" createdb -U postgres "$database"
	if [[ "$database" == repeatable ]]; then
		docker exec "$container" psql -U postgres -v ON_ERROR_STOP=1 \
			-c "ALTER DATABASE repeatable SET default_transaction_isolation = 'repeatable read'"
	fi
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/$database" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		-p registry-flow-host --features schema --lib "$test_path" -- --ignored --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
}

run_case endpoint bootstrap::carry::changed_endpoint_must_not_strand_a_prior_run
run_case projection bootstrap::carry::changed_projection_must_not_strand_a_prior_run
run_case original bootstrap::carry::open_runs_require_the_original_installation
run_case token bootstrap::account::tests::the_earlier_token_is_needed_until_the_move_to_a_client_is_applied
run_case clients bootstrap::account::tests::an_earlier_client_is_read_from_its_own_secret_providers
run_case copied bootstrap::carry::an_open_run_goes_on_with_an_identical_copy_in_another_folder
run_case repeatable bootstrap::carry::activation_rechecks_admission_under_repeatable_read

# Production uses two ordinary logins. A superuser fixture would hide missing
# grants and would not exercise the refusal to serve with migration authority.
owner_password="$(openssl rand -hex 24)"
worker_password="$(openssl rand -hex 24)"
FLOW_OWNER="$owner_password" FLOW_WORKER="$worker_password" \
	docker exec -i --env FLOW_OWNER --env FLOW_WORKER "$container" \
	psql -X -U postgres -v ON_ERROR_STOP=1 <<'SQL'
\getenv owner_password FLOW_OWNER
\getenv worker_password FLOW_WORKER
CREATE ROLE flow_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE flow_worker LOGIN PASSWORD :'worker_password';
CREATE DATABASE installed;
CREATE DATABASE posture;
CREATE DATABASE production;
CREATE DATABASE restored;
GRANT CONNECT ON DATABASE installed, posture, production, restored TO flow_owner, flow_worker;
GRANT CREATE ON DATABASE installed, posture, production, restored TO flow_owner;
SQL

FLOW_TEST_MIGRATION_URL="postgresql://flow_owner:$owner_password@$endpoint/installed" \
	FLOW_TEST_DATABASE_URL="postgresql://flow_worker:$worker_password@$endpoint/installed" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	-p registry-flow-host --features schema --lib bootstrap::carry::installed_activation_uses_separate_authority_and_keeps_its_posture -- --ignored --exact |
	awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
FLOW_TEST_MIGRATION_URL="postgresql://flow_owner:$owner_password@$endpoint/posture" \
	FLOW_TEST_DATABASE_URL="postgresql://flow_worker:$worker_password@$endpoint/posture" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test postgres_posture migration_pins_production_before_activation_and_limits_both_drivers -- --ignored --exact |
	awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
# Use the server's own dump and restore tools even on runners with older clients.
FLOW_TEST_PG_CONTAINER="$container" \
	FLOW_TEST_RESTORE_URL="postgresql://flow_worker:$worker_password@$endpoint/restored" \
	FLOW_TEST_MIGRATION_URL="postgresql://flow_owner:$owner_password@$endpoint/production" \
	FLOW_TEST_DATABASE_URL="postgresql://flow_worker:$worker_password@$endpoint/production" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test http_runtime production_quote_serves_and_recovers_without_migration_authority -- --ignored --exact |
	awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'

# The runtime tests restart the worker and expect an empty run history.
docker exec "$container" createdb -U postgres http_runtime
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/http_runtime" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test http_runtime
docker exec "$container" createdb -U postgres notification
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/notification" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test notification
docker exec "$container" createdb -U postgres postgres_recovery
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/postgres_recovery" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test postgres_recovery

# Each delivery test creates its own schema, including the backing owner stores.
docker exec "$container" createdb -U postgres delivery
FLOW_DELIVERY_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/delivery" \
	cargo test --locked -p registry-flow-delivery --features postgres-test \
	--test owner_delivery --test postgres_handoff

# A damaged ledger or unfinished operation in one case must never be visible
# to another. Each exact filter must run one test, even after a rename.
ledger_tests=(
	occurrence_tests::absent_owner::a_branch_goes_on_while_the_owner_of_another_is_away
	occurrence_tests::absent_owner::a_call_that_never_left_stays_here_after_its_run_ends
	occurrence_tests::absent_owner::a_caller_cannot_choose_the_route_of_a_request
	occurrence_tests::absent_owner::a_change_that_waits_for_an_owner_that_does_not_fit_can_be_cancelled
	occurrence_tests::absent_owner::a_change_waits_for_a_register_that_is_away
	occurrence_tests::absent_owner::a_change_waits_for_a_token_and_is_then_sent_once
	occurrence_tests::absent_owner::a_change_waits_for_an_owner_that_does_not_fit_and_then_goes_once
	occurrence_tests::absent_owner::a_question_keeps_its_own_time_while_the_office_is_away
	occurrence_tests::absent_owner::a_request_prepared_again_drops_its_first_route
	occurrence_tests::absent_owner::a_request_that_never_left_goes_to_the_present_address
	occurrence_tests::absent_owner::a_sent_change_waits_until_its_owner_may_be_asked
	occurrence_tests::absent_owner::a_stopped_change_is_closed_once_its_owner_may_be_asked
	occurrence_tests::absent_owner::a_stopped_question_that_may_have_been_taken_asks_its_office
	occurrence_tests::absent_owner::a_stopped_run_asks_an_absent_owner_again_without_spinning
	occurrence_tests::absent_owner::accepted_work_without_an_answer_is_held_after_one_last_question
	occurrence_tests::absent_owner::an_absent_office_cannot_extend_the_time_of_a_question
	occurrence_tests::absent_owner::an_answer_given_while_the_host_was_stopped_is_still_found
	occurrence_tests::absent_owner::an_open_question_is_read_while_nothing_new_may_go_to_its_office
	occurrence_tests::absent_owner::many_runs_outlast_a_long_absence_and_nobody_releases_them
	occurrence_tests::absent_owner::nothing_leaves_without_its_audit_entry
	occurrence_tests::absent_owner::the_recovery_time_begins_when_something_may_have_left
	occurrence_tests::dates::office_waits_for_the_confirmed_date_across_restart
	occurrence_tests::dates::office_waits_for_the_literal_date_across_restart
	occurrence_tests::dates::restore_the_original_package_after_the_date_cost_change
	occurrence_tests::deadline::a_decision_at_the_deadline_wins_over_the_timer
	occurrence_tests::deadline::an_open_change_takes_the_authors_path_once_at_the_deadline
	occurrence_tests::deadline::an_unreachable_register_is_never_no_answer
	occurrence_tests::deadline::stopping_a_wait_never_takes_the_deadline_path
	occurrence_tests::delivery::a_busy_receiver_gets_the_same_message_after_the_wait_it_asked_for
	occurrence_tests::delivery::a_cancel_after_the_order_to_send_again_wins
	occurrence_tests::delivery::a_cancel_that_learns_of_a_delivery_after_the_access_ended_ends_the_run
	occurrence_tests::delivery::a_cancel_works_at_once_in_a_long_pause
	occurrence_tests::delivery::a_close_without_an_answer_asks_for_one_day_and_then_a_person_ends_it
	occurrence_tests::delivery::a_denied_answer_is_no_proof_that_nothing_arrived
	occurrence_tests::delivery::a_document_is_made_again_without_a_statement
	occurrence_tests::delivery::a_failed_letter_takes_the_path_that_the_author_drew_for_it
	occurrence_tests::delivery::a_first_refusal_leaves_the_work_to_the_present_account
	occurrence_tests::delivery::a_first_refusal_was_not_sent_and_cancelling_asks_nobody
	occurrence_tests::delivery::a_held_message_writes_one_line_without_its_address_or_a_value
	occurrence_tests::delivery::a_key_that_is_unknown_after_five_hours_asks_a_person_once
	occurrence_tests::delivery::a_later_refusal_leaves_the_first_try_open_and_cancelling_closes_the_key
	occurrence_tests::delivery::a_later_try_that_never_left_does_not_hide_the_first_one
	occurrence_tests::delivery::a_lost_answer_waits_for_the_account_that_sent_the_message
	occurrence_tests::delivery::a_message_names_the_limit_that_it_waits_for_and_logs_a_long_wait_once
	occurrence_tests::delivery::a_message_outlasts_a_receiver_that_is_away_for_three_hours
	occurrence_tests::delivery::a_message_that_arrived_after_its_access_ended_waits_for_a_cancel
	occurrence_tests::delivery::a_message_that_may_have_arrived_goes_again_only_after_a_person_said_so
	occurrence_tests::delivery::a_message_that_never_left_goes_with_its_only_attempt
	occurrence_tests::delivery::a_message_that_no_account_sent_can_be_stopped_without_asking
	occurrence_tests::delivery::a_message_that_nobody_took_can_be_stopped_after_its_recovery_time
	occurrence_tests::delivery::a_message_that_was_only_refused_goes_again_without_a_statement
	occurrence_tests::delivery::a_message_waits_a_whole_day_for_a_receiver_that_asked_for_it
	occurrence_tests::delivery::a_message_whose_time_ends_under_another_account_says_so
	occurrence_tests::delivery::a_receipt_is_found_after_five_hours_without_a_person
	occurrence_tests::delivery::a_refusal_after_a_busy_answer_was_not_sent_either
	occurrence_tests::delivery::a_refused_first_try_can_be_sent_after_its_cause_was_corrected
	occurrence_tests::delivery::a_refused_first_try_can_be_sent_after_its_recovery_time
	occurrence_tests::delivery::a_refused_lookup_does_not_hand_the_message_to_another_account
	occurrence_tests::delivery::a_refused_message_takes_the_path_that_the_author_drew_for_it
	occurrence_tests::delivery::a_refused_repeat_does_not_hand_the_message_to_another_account
	occurrence_tests::delivery::a_stop_records_a_message_that_was_accepted_before_it
	occurrence_tests::delivery::a_stopped_document_that_may_have_been_taken_asks_its_owner
	occurrence_tests::delivery::a_stopped_message_that_may_have_been_taken_asks_its_owner
	occurrence_tests::delivery::a_stopped_message_that_never_left_is_never_sent
	occurrence_tests::delivery::a_stopped_message_to_a_busy_receiver_is_never_sent_again
	occurrence_tests::delivery::a_stopped_message_waits_for_the_account_that_sent_it
	occurrence_tests::delivery::a_try_that_a_dead_worker_handed_over_stays_the_first_one
	occurrence_tests::delivery::a_wait_that_the_receiver_asked_for_is_not_taken_from_the_recovery_time
	occurrence_tests::delivery::an_account_changed_before_a_repeat_sends_nothing
	occurrence_tests::delivery::an_account_changed_before_the_first_send_does_the_work_itself
	occurrence_tests::delivery::an_order_during_an_ordinary_retry_does_not_stop_it
	occurrence_tests::delivery::an_order_to_check_does_not_end_the_search_for_a_receipt
	occurrence_tests::delivery::an_order_to_send_again_ends_with_the_answer_of_an_owner_that_knows_the_message
	occurrence_tests::delivery::an_order_to_send_again_is_not_kept_for_an_owner_that_gives_no_answer
	occurrence_tests::delivery::an_unclear_answer_never_takes_the_path_of_a_refusal
	occurrence_tests::delivery::cancelling_a_letter_closes_its_key_although_its_owner_has_none
	occurrence_tests::delivery::cancelling_after_a_busy_receiver_closes_the_key
	occurrence_tests::delivery::nothing_is_sent_again_after_the_deadline_of_the_run
	occurrence_tests::delivery::only_a_dispatch_that_took_nothing_gives_its_attempt_back
	occurrence_tests::delivery::only_an_answer_without_a_receipt_permits_the_same_letter_again
	occurrence_tests::delivery::the_address_of_a_cancelled_message_stays_private
	occurrence_tests::delivery::the_address_of_a_refused_message_stays_private
	occurrence_tests::delivery::the_address_of_an_accepted_message_stays_private
	occurrence_tests::delivery::the_deadline_of_the_process_ends_a_run_that_waits_after_a_refusal
	occurrence_tests::delivery::the_offer_to_send_again_ends_with_the_deadline_of_the_run
	occurrence_tests::delivery::the_owner_is_asked_again_after_a_later_try_that_it_did_not_take
	occurrence_tests::delivery::the_search_for_a_receipt_ends_with_the_time_that_the_owner_keeps_it
	occurrence_tests::delivery::the_status_names_only_the_limit_that_still_holds_the_message
	occurrence_tests::delivery::the_status_warns_when_the_owner_may_have_forgotten_the_key
	occurrence_tests::external::an_order_to_check_does_not_stop_a_retry_that_goes_on_by_itself
	occurrence_tests::external::an_uncertain_call_to_a_partner_that_cannot_be_asked_is_parked
	occurrence_tests::external::explicit_unavailable_lookup_parks_while_verified_pending_stays_scheduled
	occurrence_tests::external::independent_evidence_reads_keep_their_original_retry_budget
	occurrence_tests::external::interrupted_and_unavailable_reads_can_each_retry_their_original_request
	occurrence_tests::external::late_booking_proof_clears_only_the_matching_expiry_and_never_resends
	occurrence_tests::external::read_failure_route_requires_exact_budget_and_transient_unavailability
	occurrence_tests::external::restored_first_dispatch_settles_only_its_own_recheck_after_takeover
	occurrence_tests::external::stopped_manual_booking_without_a_close_operation_parks
	occurrence_tests::external::supervisor_distinguishes_scheduled_lookups_from_parked_uncertainty
	occurrence_tests::fair_lookup::a_denied_recheck_neither_repeats_nor_advances_a_healthy_sibling
	occurrence_tests::fair_lookup::held_arm_preserves_due_lookup_with_and_without_duplicate_hints
	occurrence_tests::fair_lookup::interrupted_recheck_keeps_the_sibling_fenced_until_pending_is_recorded
	occurrence_tests::fair_lookup::reconcile_checks_every_held_question_once_then_waits_for_the_last_answer
	occurrence_tests::fair_lookup::stored_completion_can_unblock_a_successor_once_without_a_second_lookup
	occurrence_tests::holds::a_cancel_closes_the_key_whatever_held_the_step
	occurrence_tests::holds::a_check_that_asks_nobody_says_so
	occurrence_tests::holds::a_close_waits_for_an_owner_that_is_away
	occurrence_tests::holds::a_damaged_run_can_be_ended_and_is_erased
	occurrence_tests::holds::a_person_can_end_every_step_that_its_owner_cannot_close
	occurrence_tests::holds::a_read_gets_its_attempts_again_when_a_person_asks
	occurrence_tests::holds::a_read_gets_its_time_again_when_a_person_asks
	occurrence_tests::holds::a_read_that_was_denied_goes_again_after_its_time
	occurrence_tests::holds::a_refusal_of_the_owner_is_named_and_nothing_goes_again
	occurrence_tests::holds::an_answer_that_is_wrong_stays_refused
	occurrence_tests::holds::an_answer_with_an_unknown_signing_key_can_be_asked_for_again
	occurrence_tests::holds::every_held_letter_can_be_ended_and_is_erased
	occurrence_tests::holds::every_held_message_can_be_ended_and_is_erased
	occurrence_tests::holds::every_held_question_can_be_ended_and_is_erased
	occurrence_tests::holds::every_held_write_at_a_partner_can_be_ended_and_is_erased
	occurrence_tests::holds::two_answers_that_contradict_each_other_can_be_ended_and_are_erased
	occurrence_tests::holds::two_lost_questions_do_not_stop_each_other
	occurrence_tests::holds::unverified_register_actions_keep_their_exclusive_keys
	occurrence_tests::independent::a_case_without_the_sign_in_issuer_can_be_cancelled
	occurrence_tests::independent::a_denied_close_waits_for_reconciliation_without_spinning
	occurrence_tests::independent::a_sign_in_issuer_named_before_the_first_answer_waits_for_a_person
	occurrence_tests::independent::busy_lookup_keeps_its_recheck_across_a_lease_loss
	occurrence_tests::independent::cancellation_of_an_interrupted_generation_cannot_leave_an_inert_wait
	occurrence_tests::independent::expired_frozen_return_stops_before_handoff_and_remains_cancellable
	occurrence_tests::independent::inventory_isolates_a_missing_completion_instead_of_reporting_database_outage
	occurrence_tests::independent::inventory_refuses_a_review_misclassified_as_an_abandonable_read
	occurrence_tests::independent::inventory_rejects_missing_acceptance_and_changed_procedure_without_touching_the_owner
	occurrence_tests::independent::late_terminal_result_conflicting_with_closure_is_not_silently_discarded
	occurrence_tests::independent::legacy_reconcile_requires_the_current_command_receipt_and_runs_once
	occurrence_tests::independent::lost_lease_does_not_discard_positive_acceptance_in_favour_of_absence
	occurrence_tests::independent::lost_notification_acceptance_preserves_send_deadline_and_waits_for_delivery_after_restart
	occurrence_tests::independent::naming_the_sign_in_issuer_lets_the_same_step_go_on
	occurrence_tests::independent::notification_recheck_requires_evidence_of_a_misclassified_send_deadline
	occurrence_tests::independent::overlapping_commands_do_not_resurrect_a_consumed_recheck
	occurrence_tests::independent::restored_lookup_authority_and_verified_completion_release_the_resolved_hold
	occurrence_tests::independent::same_recheck_survives_lease_takeover_without_clearing_a_new_denial
	occurrence_tests::independent::stopped_notification_settles_historical_send_expiry_by_original_key
	occurrence_tests::independent::stopping_after_a_definitive_non_send_requires_no_owner_settlement
	occurrence_tests::independent::stopping_between_business_end_and_finalize_cannot_mix_dispositions
	occurrence_tests::independent::withdrawing_after_lost_create_settles_by_the_original_key_before_acceptance
	occurrence_tests::independent::wrong_interpreter_cannot_send_and_reconciliation_uses_the_pinned_generation
	occurrence_tests::independent_pending_and_frozen_proofs
	occurrence_tests::late_read_cannot_continue_the_stopped_procedure
	occurrence_tests::lookup::denied_lookup_never_waits_for_the_history_table
	occurrence_tests::lookup::legacy_lookup_counts_only_visible_rows
	occurrence_tests::lookup::legacy_lookup_includes_metadata_in_the_byte_limit
	occurrence_tests::lookup::lookup_pages_use_the_last_visible_pair
	occurrence_tests::lookup::lookup_seeks_into_large_histories
	occurrence_tests::not_dispatched::a_call_that_never_leaves_outlasts_its_recovery_time
	occurrence_tests::not_dispatched::a_lost_answer_after_a_call_that_never_left_sends_nothing_twice
	occurrence_tests::not_dispatched::a_procedure_of_the_first_interpreter_keeps_its_attempts_too
	occurrence_tests::not_dispatched::a_register_action_that_never_left_is_tried_again_with_its_only_attempt
	occurrence_tests::not_dispatched::an_answer_that_is_not_the_office_never_sends_a_question_again
	occurrence_tests::not_dispatched::an_office_question_leaves_only_as_often_as_its_contract_allows
	occurrence_tests::not_dispatched::an_office_question_that_its_office_does_not_know_is_sent_again
	occurrence_tests::not_dispatched::an_office_question_that_may_have_arrived_goes_again_only_after_a_person_said_so
	occurrence_tests::not_dispatched::an_office_question_that_never_left_is_asked_again_with_its_only_attempt
	occurrence_tests::not_dispatched::an_order_to_check_again_still_leads_to_the_next_send
	occurrence_tests::one_owner_wake_rechecks_a_wait_once_without_dispatch
	occurrence_tests::person::a_context_of_another_call_refuses_every_start
	occurrence_tests::person::a_context_starts_one_case
	occurrence_tests::person::a_failed_start_leaves_its_context_unused
	occurrence_tests::person::a_flow_that_needs_nobody_starts_without_keeping_an_unproven_person
	occurrence_tests::person::a_flow_that_needs_the_person_says_at_once_why_it_cannot_start
	occurrence_tests::person::a_start_keeps_the_person_of_its_own_call_until_the_data_is_erased
	occurrence_tests::recheck::a_close_whose_reply_was_lost_is_repeated_with_the_same_key
	occurrence_tests::recheck::a_decision_that_came_first_counts_and_both_are_recorded
	occurrence_tests::recheck::a_long_wait_keeps_the_pace_that_the_author_set
	occurrence_tests::recheck::a_revoked_access_ends_no_wait_even_if_the_record_was_withdrawn
	occurrence_tests::recheck::a_stopped_run_takes_no_event
	occurrence_tests::recheck::a_withdrawn_record_closes_the_case_and_takes_its_path_once
	occurrence_tests::recheck::many_looks_use_up_no_attempt_and_leave_the_deadline_of_the_run
	occurrence_tests::recheck::no_clear_answer_leaves_the_case_open_and_says_why
	occurrence_tests::reconciliation_is_separate_from_dispatch_and_closure
	occurrence_tests::revision::a_cancel_that_covers_changes_counts_at_the_first_try_while_fifty_questions_are_answered
	occurrence_tests::revision::a_first_send_after_the_status_refuses_every_order_but_a_stop
	occurrence_tests::revision::a_hold_after_the_status_refuses_an_order
	occurrence_tests::revision::a_person_decides_about_open_requests_after_checks_without_news
	occurrence_tests::revision::a_repeated_send_after_the_status_refuses_every_order_but_a_stop
	occurrence_tests::revision::a_send_that_somebody_else_ordered_refuses_an_order_from_before_it
	occurrence_tests::revision::a_stop_counts_after_a_restart_between_two_checks
	occurrence_tests::revision::a_stop_counts_after_checks_without_news_and_nothing_is_sent_after_it
	occurrence_tests::revision::a_stop_in_the_same_moment_as_a_first_send_leaves_nothing_to_send
	occurrence_tests::revision::a_withdrawal_after_the_end_of_the_flow_is_refused_and_says_so
	occurrence_tests::revision::a_withdrawal_that_covers_changes_counts_at_the_first_try_in_a_busy_run
	occurrence_tests::revision::a_withdrawal_that_covers_changes_does_not_pass_the_hold_of_an_upgrade
	occurrence_tests::revision::an_answer_after_the_status_refuses_every_order_also_after_quiet_checks
	occurrence_tests::revision::of_two_people_in_the_same_moment_one_counts_and_a_repeat_counts_once
	occurrence_tests::revision::only_a_stop_of_somebody_who_has_read_the_run_covers_changes
	occurrence_tests::revocation_after_preparation_suppresses_the_unsent_request
	occurrence_tests::status::correlation_survives_settlement_and_erasure_without_leaking_a_private_key
	occurrence_tests::status::erased_return_directs_the_supervisor_to_casework
	occurrence_tests::status::lookup_and_command_replay_do_not_disclose_internal_occurrence_addresses
	occurrence_tests::status::read_all_counts_distinct_occurrences_without_private_fields
	occurrence_tests::storing::a_cancel_that_the_store_cannot_take_yet_asks_again_later
	occurrence_tests::storing::a_cancel_while_a_document_is_checked_can_find_that_nothing_is_kept
	occurrence_tests::storing::a_cancel_while_a_document_is_checked_records_the_one_that_was_kept
	occurrence_tests::storing::a_document_that_is_still_checked_after_its_upload_is_asked_for_again
	occurrence_tests::storing::a_run_needs_a_person_only_where_the_applicant_gets_access
	occurrence_tests::storing::after_a_cancel_the_operator_sees_the_access_that_stands
	occurrence_tests::storing::after_a_cancel_the_operator_sees_the_document_that_nobody_can_open
	occurrence_tests::storing::an_unknown_sign_in_issuer_is_named_and_can_be_corrected
	occurrence_tests::v2_ignores_unrelated_completion_field
	occurrence_tests::v2_refuses_conflicting_bound_completion_field
	occurrence_tests::waiting_child_is_private_and_due_time_survives_redelivery
	worker::execution::proposal::tests::early_delivery_requires_the_original_receipt_in_the_ledger
	worker::execution::returns::tests::migrate_verified_returns_and_fence_expired_or_competing_claims
)
for i in "${!ledger_tests[@]}"; do
	test_path="${ledger_tests[$i]}"
	docker exec "$container" createdb -U postgres "ledger_$i"
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/ledger_$i" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		--features postgres-test --lib "$test_path" -- --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
done

for target in postgres_upgrade postgres_replay; do
	docker exec "$container" createdb -U postgres "$target"
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/$target" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		--features postgres-test --test "$target"
done

# Two separate callers share a procedure. The upgrade uses a third ledger.
for database in assessment library handover; do
	docker exec "$container" createdb -U postgres "$database"
done
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/assessment" \
	FLOW_TEST_SECOND_DATABASE_URL="postgresql://postgres:$password@$endpoint/library" \
	FLOW_TEST_THIRD_DATABASE_URL="postgresql://postgres:$password@$endpoint/handover" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test hosted_procedures

# The CI caller checks the private captures against the independent reader.
docker exec "$container" createdb -U postgres replay_current
if [[ -z "${FLOW_TEST_REPLAY_DIR:-}" ]]; then
	FLOW_TEST_REPLAY_DIR="$(mktemp -d)"
	trap 'docker stop "$container" >/dev/null; rm -rf -- "$FLOW_TEST_REPLAY_DIR"' EXIT
fi
export FLOW_TEST_REPLAY_DIR
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/replay_current" \
	FLOW_TEST_WRITER_REVISION="$(git rev-parse HEAD)" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --lib engine::replay_capture::current_writer -- --ignored --exact |
	awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
