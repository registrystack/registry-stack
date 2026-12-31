#!/usr/bin/env bash
set -euo pipefail

# Each installed-host test needs an empty ledger and exclusive use of it.
image='docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675'
password="$(openssl rand -hex 24)"
container="$(POSTGRES_PASSWORD="$password" docker run --detach --rm \
	--env POSTGRES_PASSWORD --publish 127.0.0.1::5432 "$image" -c max_connections=300)"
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
run_case repeatable bootstrap::carry::activation_rechecks_admission_under_repeatable_read

# The gateway of Docker's bridge is a private address of this host. A partner
# with a disposable certificate listens there, as a run calls it.
partner="$(mktemp -d)"
trap 'docker stop "$container" >/dev/null; rm -rf -- "$partner"' EXIT
address="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1 \
	-subj /CN=flow-test-ca -keyout "$partner/ca.key" -out "$partner/ca.pem"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
	-subj /CN=flow-test-partner -keyout "$partner/server.key" -out "$partner/server.csr"
printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:%s\n' "$address" >"$partner/extensions"
openssl x509 -req -in "$partner/server.csr" -CA "$partner/ca.pem" -CAkey "$partner/ca.key" \
	-CAcreateserial -days 1 -extfile "$partner/extensions" -out "$partner/server.pem"
partner_tests=(
	bootstrap::carry::connections::a_carried_call_that_never_connects_in_time_counts_as_not_sent
	bootstrap::carry::connections::a_carried_read_uses_the_active_answer_size_and_time_limit
	bootstrap::carry::connections::a_carried_write_trusts_only_the_active_certificates
	bootstrap::carry::connections::carried_and_new_requests_share_the_active_request_limit
	bootstrap::carry::direct_http::an_acceptance_from_a_partner_slightly_ahead_is_kept_and_polled
	bootstrap::carry::direct_http::an_acceptance_from_a_partner_too_far_ahead_is_unclear_until_a_lookup_confirms_it
	bootstrap::carry::size_limits::a_read_answer_over_the_limit_is_unclear_unless_the_package_set_the_limit
	external::tests::network::a_call_that_waits_for_its_credential_until_the_limit_was_not_sent
	external::tests::network::a_credential_that_exceeds_the_approved_request_size_is_not_sent
)
export FLOW_TEST_EXTERNAL_IP="$address" FLOW_TEST_EXTERNAL_TLS="$partner"
for test_path in "${partner_tests[@]}"; do
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		-p registry-flow-host --features schema --lib "$test_path" -- --ignored --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
done
run_case size_limits bootstrap::carry::size_limits::a_sent_write_goes_on_once_a_lowered_size_limit_is_raised_again
run_case manual_write bootstrap::carry::size_limits::a_manual_write_with_an_answer_over_the_limit_waits_for_a_person
run_case approved_limit bootstrap::carry::size_limits::a_request_over_the_approved_limit_is_never_handed_over_and_can_be_cancelled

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
CREATE DATABASE calendar;
CREATE DATABASE production;
CREATE DATABASE restored;
GRANT CONNECT ON DATABASE installed, posture, calendar, production, restored TO flow_owner, flow_worker;
GRANT CREATE ON DATABASE installed, posture, calendar, production, restored TO flow_owner;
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
FLOW_TEST_MIGRATION_URL="postgresql://flow_owner:$owner_password@$endpoint/calendar" \
	FLOW_TEST_DATABASE_URL="postgresql://flow_worker:$worker_password@$endpoint/calendar" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --lib schedule::postgres::the_production_worker_settles_a_due_date -- --ignored --exact |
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
	occurrence_tests::absent_owner::a_change_waits_for_a_register_that_is_away
	occurrence_tests::absent_owner::a_question_keeps_its_own_time_while_the_office_is_away
	occurrence_tests::absent_owner::a_stopped_run_asks_an_absent_owner_again_without_spinning
	occurrence_tests::absent_owner::accepted_work_without_an_answer_is_held_after_one_last_question
	occurrence_tests::absent_owner::an_absent_office_cannot_extend_the_time_of_a_question
	occurrence_tests::absent_owner::an_answer_given_while_the_host_was_stopped_is_still_found
	occurrence_tests::absent_owner::many_runs_outlast_a_long_absence_and_nobody_releases_them
	occurrence_tests::absent_owner::nothing_leaves_without_its_audit_entry
	occurrence_tests::absent_owner::the_recovery_time_begins_when_something_may_have_left
	occurrence_tests::dates::office_waits_for_the_confirmed_date_across_restart
	occurrence_tests::dates::office_waits_for_the_literal_date_across_restart
	occurrence_tests::dates::restore_the_original_package_after_the_date_cost_change
	occurrence_tests::delivery::a_busy_receiver_gets_the_same_message_after_the_wait_it_asked_for
	occurrence_tests::delivery::a_cancel_after_the_order_to_send_again_wins
	occurrence_tests::delivery::a_denied_answer_is_no_proof_that_nothing_arrived
	occurrence_tests::delivery::a_document_is_made_again_without_a_statement
	occurrence_tests::delivery::a_first_refusal_was_not_sent_and_cancelling_asks_nobody
	occurrence_tests::delivery::a_later_refusal_leaves_the_first_try_open_and_cancelling_closes_the_key
	occurrence_tests::delivery::a_later_try_that_never_left_does_not_hide_the_first_one
	occurrence_tests::delivery::a_message_outlasts_a_receiver_that_is_away_for_three_hours
	occurrence_tests::delivery::a_message_that_may_have_arrived_goes_again_only_after_a_person_said_so
	occurrence_tests::delivery::a_message_that_never_left_goes_with_its_only_attempt
	occurrence_tests::delivery::a_message_that_nobody_took_can_be_stopped_after_its_recovery_time
	occurrence_tests::delivery::a_message_that_was_only_refused_goes_again_without_a_statement
	occurrence_tests::delivery::a_message_waits_a_whole_day_for_a_receiver_that_asked_for_it
	occurrence_tests::delivery::a_refusal_after_a_busy_answer_was_not_sent_either
	occurrence_tests::delivery::a_refused_first_try_can_be_sent_after_its_cause_was_corrected
	occurrence_tests::delivery::a_refused_first_try_can_be_sent_after_its_recovery_time
	occurrence_tests::delivery::a_stop_records_a_message_that_was_accepted_before_it
	occurrence_tests::delivery::a_stopped_message_that_never_left_is_never_sent
	occurrence_tests::delivery::a_stopped_message_to_a_busy_receiver_is_never_sent_again
	occurrence_tests::delivery::a_try_that_a_dead_worker_handed_over_stays_the_first_one
	occurrence_tests::delivery::a_wait_that_the_receiver_asked_for_is_not_taken_from_the_recovery_time
	occurrence_tests::delivery::an_order_during_an_ordinary_retry_does_not_stop_it
	occurrence_tests::delivery::an_order_to_send_again_ends_with_the_answer_of_an_owner_that_knows_the_message
	occurrence_tests::delivery::an_order_to_send_again_is_not_kept_for_an_owner_that_gives_no_answer
	occurrence_tests::delivery::cancelling_a_letter_closes_its_key_although_its_owner_has_none
	occurrence_tests::delivery::cancelling_after_a_busy_receiver_closes_the_key
	occurrence_tests::delivery::nothing_is_sent_again_after_the_deadline_of_the_run
	occurrence_tests::delivery::only_a_dispatch_that_took_nothing_gives_its_attempt_back
	occurrence_tests::delivery::only_an_answer_without_a_receipt_permits_the_same_letter_again
	occurrence_tests::delivery::the_deadline_of_the_process_ends_a_run_that_waits_after_a_refusal
	occurrence_tests::delivery::the_owner_is_asked_again_after_a_later_try_that_it_did_not_take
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
	occurrence_tests::late_start::a_lost_reply_is_looked_up_and_never_sent_again_after_a_long_pause
	occurrence_tests::late_start::a_read_without_an_answer_is_tried_again_after_a_long_pause
	occurrence_tests::late_start::an_accepted_question_is_asked_for_its_answer_after_a_long_pause
	occurrence_tests::late_start::waiting_runs_go_on_when_the_worker_was_away_longer_than_permitted
	occurrence_tests::lookup::denied_lookup_never_waits_for_the_history_table
	occurrence_tests::lookup::legacy_lookup_counts_only_visible_rows
	occurrence_tests::lookup::legacy_lookup_includes_metadata_in_the_byte_limit
	occurrence_tests::lookup::lookup_pages_use_the_last_visible_pair
	occurrence_tests::lookup::lookup_seeks_into_large_histories
	occurrence_tests::not_dispatched::a_call_that_never_leaves_ends_with_the_recovery_time
	occurrence_tests::not_dispatched::a_lost_answer_after_a_call_that_never_left_sends_nothing_twice
	occurrence_tests::not_dispatched::a_procedure_of_the_first_interpreter_keeps_its_attempts_too
	occurrence_tests::not_dispatched::a_register_action_that_never_left_is_tried_again_with_its_only_attempt
	occurrence_tests::not_dispatched::an_office_question_that_never_left_is_asked_again_with_its_only_attempt
	occurrence_tests::one_owner_wake_rechecks_a_wait_once_without_dispatch
	occurrence_tests::reconciliation_is_separate_from_dispatch_and_closure
	occurrence_tests::revocation_after_preparation_suppresses_the_unsent_request
	occurrence_tests::not_dispatched::a_call_that_never_leaves_outlasts_its_recovery_time
	occurrence_tests::not_dispatched::a_lost_answer_after_a_call_that_never_left_sends_nothing_twice
	occurrence_tests::not_dispatched::a_procedure_of_the_first_interpreter_keeps_its_attempts_too
	occurrence_tests::not_dispatched::a_register_action_that_never_left_is_tried_again_with_its_only_attempt
	occurrence_tests::not_dispatched::an_office_question_that_may_have_arrived_goes_again_only_after_a_person_said_so
	occurrence_tests::not_dispatched::an_office_question_that_never_left_is_asked_again_with_its_only_attempt
	occurrence_tests::person::a_context_of_another_call_refuses_every_start
	occurrence_tests::person::a_context_starts_one_case
	occurrence_tests::person::a_failed_start_leaves_its_context_unused
	occurrence_tests::person::a_flow_that_needs_nobody_starts_without_keeping_an_unproven_person
	occurrence_tests::person::a_flow_that_needs_the_person_says_at_once_why_it_cannot_start
	occurrence_tests::person::a_start_keeps_the_person_of_its_own_call_until_the_data_is_erased
	occurrence_tests::status::correlation_survives_settlement_and_erasure_without_leaking_a_private_key
	occurrence_tests::status::erased_return_directs_the_supervisor_to_casework
	occurrence_tests::status::lookup_and_command_replay_do_not_disclose_internal_occurrence_addresses
	occurrence_tests::status::read_all_counts_distinct_occurrences_without_private_fields
	occurrence_tests::v2_ignores_unrelated_completion_field
	occurrence_tests::v2_refuses_conflicting_bound_completion_field
	occurrence_tests::waiting_child_is_private_and_due_time_survives_redelivery
	schedule::postgres::later_zone_data_continues_the_schedule_and_keeps_decided_starts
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

# These cases spend most of their time waiting, so several run side by side.
long_tests=(
	occurrence_tests::database_faults::a_statement_limit_while_recording_does_not_block_the_run
	occurrence_tests::database_faults::an_answer_without_a_database_fault_continues_the_run
	occurrence_tests::database_faults::lost_sessions_during_an_answer_do_not_block_the_run
	occurrence_tests::database_faults::lost_unused_sessions_block_no_run
	occurrence_tests::database_faults::sessions_lost_at_any_moment_block_no_run
	occurrence_tests::database_faults::sessions_lost_in_an_activity_statement_block_no_run
	occurrence_tests::database_faults::sessions_lost_in_an_engine_commit_block_no_run
	occurrence_tests::long_wait::a_hint_during_a_running_check_makes_the_next_check_due
	occurrence_tests::long_wait::a_history_stays_bounded_over_many_checks
	occurrence_tests::long_wait::a_history_that_cannot_be_erased_keeps_no_other_from_erasure
	occurrence_tests::long_wait::a_lost_change_of_history_continues_the_run
	occurrence_tests::long_wait::a_lost_reply_crosses_the_change_of_history
	occurrence_tests::long_wait::a_pass_that_erased_no_history_gives_the_next_run_its_turn
	occurrence_tests::long_wait::a_restart_and_a_flood_of_hints_cross_the_change_of_history
	occurrence_tests::long_wait::a_run_ends_at_every_place_around_the_change_of_history
	occurrence_tests::long_wait::a_run_that_another_process_erased_is_no_longer_counted
	occurrence_tests::long_wait::a_stop_during_a_wait_leaves_time_for_the_answer
	occurrence_tests::long_wait::a_sweep_over_two_hundred_long_histories_takes_less_than_a_second
	occurrence_tests::long_wait::a_wait_that_ends_during_a_stop_ends_with_the_next_start
	occurrence_tests::long_wait::a_wait_that_goes_on_after_a_stop_ends_at_its_time
	occurrence_tests::long_wait::an_appointment_crosses_the_change_and_retention_removes_every_history
	occurrence_tests::long_wait::ended_runs_that_the_engine_calls_running_keep_no_other_history_from_erasure
	occurrence_tests::planned_stop::a_send_cut_by_a_longer_stop_is_looked_up_and_never_repeated
	occurrence_tests::planned_stop::a_send_cut_by_a_permitted_stop_is_looked_up_and_never_repeated
	occurrence_tests::planned_stop::an_answer_window_that_ends_in_a_longer_stop_needs_one_reconcile
	occurrence_tests::planned_stop::an_answer_window_that_ends_in_a_permitted_stop_needs_one_reconcile
	occurrence_tests::planned_stop::an_unknown_send_after_its_recovery_time_waits_for_an_operator
	occurrence_tests::planned_stop::an_unknown_send_is_looked_up_after_a_longer_stop
	occurrence_tests::planned_stop::an_unknown_send_is_looked_up_after_a_permitted_stop
	occurrence_tests::planned_stop::waiting_runs_go_on_after_a_permitted_stop
	occurrence_tests::planned_stop::waiting_runs_go_on_after_a_stop_longer_than_permitted
	occurrence_tests::replaced_execution::a_cancel_does_not_wait_for_the_pause_of_a_replacement
	occurrence_tests::replaced_execution::a_cancelled_run_ends_with_the_activity_that_a_stop_left_behind
	occurrence_tests::replaced_execution::a_request_that_a_replaced_execution_did_not_send_waits_for_its_lease
	occurrence_tests::replaced_execution::a_run_that_is_replaced_often_slows_down_says_so_and_leaves_little_behind
	occurrence_tests::replaced_execution::a_run_that_is_replaced_slowly_all_day_says_so_without_a_pause
	occurrence_tests::replaced_execution::a_run_without_an_appointment_is_taken_up_unless_it_waits_for_its_operator
	occurrence_tests::replaced_execution::a_stalled_run_continues_in_a_new_execution
	occurrence_tests::replaced_execution::a_stalled_run_that_may_not_be_replaced_is_reported_and_keeps_waiting
	occurrence_tests::replaced_execution::a_step_that_cannot_finish_leaves_the_other_runs_their_turn
	occurrence_tests::replaced_execution::a_stop_during_a_lost_connection_ends_in_time_and_repeats_no_send
	occurrence_tests::replaced_execution::an_earlier_execution_that_stays_running_holds_up_no_replacement
	occurrence_tests::replaced_execution::an_ended_execution_is_replaced_three_times_without_progress
	occurrence_tests::replaced_execution::an_unsent_question_stays_unsent_with_the_activity_that_a_stop_left_behind
	occurrence_tests::replaced_execution::runs_that_cannot_be_read_do_not_keep_the_next_sweep_from_the_others
	occurrence_tests::replaced_execution::the_answer_to_a_replaced_execution_ends_a_cancelled_run
	occurrence_tests::replaced_execution::the_successor_of_a_cancelled_run_closes_its_accepted_question
	occurrence_tests::replaced_execution::the_successor_of_a_cancelled_run_closes_its_uncertain_question
	occurrence_tests::replaced_execution::the_successor_of_a_cancelled_run_never_sends_its_unsent_question
	occurrence_tests::replaced_execution::the_successor_of_an_expired_run_never_sends_its_unsent_question
)
run_long() {
	local database="long_$1" test_path="$2"
	docker exec "$container" createdb -U postgres "$database"
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/$database" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		--features postgres-test --lib "$test_path" -- --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
}
# Four at a time, because some count the steps of a run and more load adds one.
# Each takes a place and gives it back when it ends, and each is waited for by
# its process, so none that has already ended is missed. The database stays
# until the last one has ended, so one failure does not cause others.
mkfifo "$partner/places"
exec 9<>"$partner/places"
printf '%4s' '' >&9
running=()
for i in "${!long_tests[@]}"; do
	(
		read -r -N 1 -u 9
		trap 'printf . >&9' EXIT
		run_long "$i" "${long_tests[$i]}"
	) &
	running+=("$!")
done
failed=0
for pid in "${running[@]}"; do wait "$pid" || failed=1; done
exec 9>&-
((failed == 0))

for target in postgres_upgrade postgres_replay; do
	docker exec "$container" createdb -U postgres "$target"
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/$target" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		--features postgres-test --test "$target"
done

# Each case locks tables or refuses connections of its own database.
for test_path in \
	a_ledger_of_an_earlier_interpreter_is_refused_unchanged \
	a_waiting_sweep_delays_neither_a_request_nor_the_stop \
	the_worker_goes_on_by_itself_after_the_database_was_away; do
	database="outage_${test_path:0:12}"
	docker exec "$container" createdb -U postgres "$database"
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/$database" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		--features postgres-test --test service_outage "$test_path" -- --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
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
	trap 'docker stop "$container" >/dev/null; rm -rf -- "$partner" "$FLOW_TEST_REPLAY_DIR"' EXIT
fi
export FLOW_TEST_REPLAY_DIR
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/replay_current" \
	FLOW_TEST_WRITER_REVISION="$(git rev-parse HEAD)" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --lib engine::replay_capture::current_writer -- --ignored --exact |
	awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
