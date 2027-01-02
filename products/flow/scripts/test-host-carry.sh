#!/usr/bin/env bash
set -euo pipefail

# CI runs the two parts in two jobs side by side: `carry` ends with the delivery
# tests and `ledger` runs the rest. Without an argument one run does both.
part="${1:-both}"
if [[ ! "$part" =~ ^(both|carry|ledger)$ ]]; then
	printf 'usage: %s [carry|ledger]\n' "$0" >&2
	exit 2
fi

if [[ "$part" != ledger ]]; then
	# Exercise the starter packages with the real checker, service writer and host.
	target_dir="$(cargo metadata --locked --no-deps --format-version 1 | jq -r '.target_directory')"
	cargo build --locked -p registry-flowctl --bin flow
	# The identity generator uses bregctl to keep the signing keys.
	cargo build --locked -p registry-bregctl --bin bregctl -p registry-session --bin registry-session
	cargo build --locked --manifest-path crates/registry-flow/Cargo.toml \
		-p registry-flow-host --bin flow-host --target-dir "$target_dir"
	RSTACK_FLOW_BIN="$target_dir/debug/flow" RSTACK_FLOW_HOST_BIN="$target_dir/debug/flow-host" \
		RSTACK_BREGCTL_BIN="$target_dir/debug/bregctl" RSTACK_SESSION_BIN="$target_dir/debug/registry-session" \
		cargo test --locked -p registry-rstack --test flow_starters -- --ignored --nocapture |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
fi

# Each installed-host test needs an empty ledger and exclusive use of it.
image='docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675'
password="$(openssl rand -hex 24)"
container="$(POSTGRES_PASSWORD="$password" docker run --detach --rm \
	--env POSTGRES_PASSWORD --publish 127.0.0.1::5432 "$image" -c max_connections=300)"
trap 'docker stop "$container" >/dev/null' EXIT
partner="$(mktemp -d)"
trap 'docker stop "$container" >/dev/null; rm -rf -- "$partner"' EXIT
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

if [[ "$part" != ledger ]]; then
	run_case endpoint bootstrap::carry::changed_endpoint_must_not_strand_a_prior_run
	run_case projection bootstrap::carry::changed_projection_must_not_strand_a_prior_run
	run_case original bootstrap::carry::open_runs_require_the_original_installation
	run_case token bootstrap::account::tests::the_earlier_token_is_needed_until_the_move_to_a_client_is_applied
	run_case clients bootstrap::account::tests::an_earlier_client_is_read_from_its_own_secret_providers
	run_case copied bootstrap::carry::an_open_run_goes_on_with_an_identical_copy_in_another_folder
	run_case repeatable bootstrap::carry::activation_rechecks_admission_under_repeatable_read

	# The gateway of Docker's bridge is a private address of this host. A partner
	# with a disposable certificate listens there, as a run calls it.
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
		external::tests::network::a_partner_that_hangs_up_during_the_tls_start_is_asked_again
		external::tests::network::an_oversized_answer_to_a_write_or_its_lookup_leaves_the_outcome_unknown
		external::tests::network::untrusted_certificate_never_releases_credentials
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
	run_case refused_sign_in bootstrap::carry::refused_sign_in::a_message_waits_while_notifications_refuses_the_sign_in
	run_case evidence_round bootstrap::carry::key_change::an_evidence_round_uses_the_filing_read_before_the_merge
	run_case later_key bootstrap::carry::key_change::an_open_run_ends_with_an_answer_signed_by_the_later_key
	run_case revoked_key bootstrap::carry::key_change::an_open_run_is_held_when_the_later_key_is_revoked
	run_case revoked_later bootstrap::carry::key_change::an_open_run_is_held_when_the_next_installation_revokes_the_later_key
	run_case dropped_key bootstrap::carry::key_change::an_open_run_is_held_when_the_next_installation_drops_the_later_key
	run_case restored_key bootstrap::carry::key_change::a_restored_ledger_trusts_no_key_that_it_has_not_activated

	# The host says why it cannot use its database, and names no part of the address.
	docker exec "$container" createdb -U postgres refused_start
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/refused_start" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		-p registry-flow-host --test package_fit a_database_that_refuses_the_start_is_named_with_the_reason -- --ignored --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'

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
fi
if [[ "$part" == carry ]]; then exit; fi

# A damaged ledger or unfinished operation in one case must never be visible
# to another. Each exact filter must run one test, even after a rename.
ledger_tests=(
	occurrence_tests::absent_owner::a_branch_goes_on_while_the_owner_of_another_is_away
	occurrence_tests::absent_owner::a_call_that_never_left_stays_here_after_its_run_ends
	occurrence_tests::absent_owner::a_caller_cannot_choose_the_route_of_a_request
	occurrence_tests::absent_owner::a_cancel_after_weeks_repeats_a_close_without_an_answer
	occurrence_tests::absent_owner::a_cancel_after_weeks_waits_until_the_office_may_be_asked
	occurrence_tests::absent_owner::a_change_that_waits_for_an_owner_that_does_not_fit_can_be_cancelled
	occurrence_tests::absent_owner::a_change_waits_for_a_register_that_is_away
	occurrence_tests::absent_owner::a_change_waits_for_a_token_and_is_then_sent_once
	occurrence_tests::absent_owner::a_change_waits_for_an_owner_that_does_not_fit_and_then_goes_once
	occurrence_tests::absent_owner::a_question_keeps_its_own_time_while_the_office_is_away
	occurrence_tests::absent_owner::a_question_outlasts_an_absence_of_its_office
	occurrence_tests::absent_owner::a_request_prepared_again_drops_its_first_route
	occurrence_tests::absent_owner::a_request_that_never_left_goes_to_the_present_address
	occurrence_tests::absent_owner::a_review_whose_receipt_is_found_late_still_waits_for_its_answer
	occurrence_tests::absent_owner::a_sent_change_waits_until_its_owner_may_be_asked
	occurrence_tests::absent_owner::a_stopped_change_is_closed_once_its_owner_may_be_asked
	occurrence_tests::absent_owner::a_stopped_question_that_may_have_been_taken_asks_its_office
	occurrence_tests::absent_owner::a_stopped_run_asks_an_absent_owner_again_without_spinning
	occurrence_tests::absent_owner::a_wake_after_an_absence_advances_the_accepted_question
	occurrence_tests::absent_owner::accepted_work_is_asked_about_until_its_answer_comes
	occurrence_tests::absent_owner::an_answer_given_while_the_host_was_stopped_is_still_found
	occurrence_tests::absent_owner::an_office_can_have_more_time_than_it_keeps_receipts
	occurrence_tests::absent_owner::an_open_question_is_read_while_nothing_new_may_go_to_its_office
	occurrence_tests::absent_owner::an_operator_can_cancel_while_flow_looks_for_a_receipt
	occurrence_tests::absent_owner::nothing_leaves_without_its_audit_entry
	occurrence_tests::absent_owner::review_rounds::a_duplicate_answer_cannot_hold_the_second_round
	occurrence_tests::absent_owner::review_rounds::a_late_approval_cannot_decide_the_second_round
	occurrence_tests::absent_owner::review_rounds::an_approval_before_expiry_still_conflicts_with_a_claim_of_expiry
	occurrence_tests::absent_owner::review_rounds::the_run_deadline_closes_only_the_second_review
	occurrence_tests::absent_owner::review_rounds::withdrawal_closes_only_the_second_review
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
	occurrence_tests::delivery::a_good_answer_to_a_later_look_resolves_the_one_that_flow_could_not_use
	occurrence_tests::delivery::a_held_message_writes_one_line_without_its_address_or_a_value
	occurrence_tests::delivery::a_key_that_is_unknown_after_five_hours_asks_a_person_once
	occurrence_tests::delivery::a_later_look_that_finds_nothing_offers_no_second_message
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
	occurrence_tests::delivery::a_message_whose_receipt_is_found_late_still_waits_for_its_report
	occurrence_tests::delivery::a_message_whose_time_ends_under_another_account_says_so
	occurrence_tests::delivery::a_receipt_is_found_after_five_hours_without_a_person
	occurrence_tests::delivery::a_receiver_that_forgot_a_message_it_took_stops_the_run
	occurrence_tests::delivery::a_refusal_after_a_busy_answer_was_not_sent_either
	occurrence_tests::delivery::a_refused_first_try_can_be_sent_after_its_cause_was_corrected
	occurrence_tests::delivery::a_refused_first_try_can_be_sent_after_its_recovery_time
	occurrence_tests::delivery::a_refused_lookup_does_not_hand_the_message_to_another_account
	occurrence_tests::delivery::a_refused_message_takes_the_path_that_the_author_drew_for_it
	occurrence_tests::delivery::a_refused_repeat_does_not_hand_the_message_to_another_account
	occurrence_tests::delivery::a_report_that_comes_after_five_hours_needs_no_person
	occurrence_tests::delivery::a_report_that_never_comes_asks_a_person_after_one_day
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
	occurrence_tests::delivery::work_that_any_owner_took_has_the_time_that_the_contract_gives_the_answer
	occurrence_tests::external::an_order_to_check_does_not_stop_a_retry_that_goes_on_by_itself
	occurrence_tests::external::an_uncertain_call_to_a_partner_that_cannot_be_asked_is_parked
	occurrence_tests::external::explicit_unavailable_lookup_parks_while_verified_pending_stays_scheduled
	occurrence_tests::external::independent_evidence_reads_keep_their_original_retry_budget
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
	occurrence_tests::holds::a_read_gets_no_round_after_the_deadline_of_the_run
	occurrence_tests::holds::a_read_that_was_denied_goes_again_after_its_time
	occurrence_tests::holds::a_read_whose_time_ends_right_after_the_order_is_still_asked
	occurrence_tests::holds::a_refusal_of_the_owner_is_named_and_nothing_goes_again
	occurrence_tests::holds::a_register_action_goes_on_once_a_later_receipt_fits
	occurrence_tests::holds::a_review_goes_on_once_a_later_receipt_fits
	occurrence_tests::holds::a_write_with_spent_tries_is_only_asked_about
	occurrence_tests::holds::an_answer_after_a_reconcile_ends_every_hold_of_its_step
	occurrence_tests::holds::an_answer_that_is_wrong_stays_refused
	occurrence_tests::holds::an_answer_with_an_unknown_signing_key_can_be_asked_for_again
	occurrence_tests::holds::an_order_to_check_a_damaged_run_is_refused_with_its_reason
	occurrence_tests::holds::an_order_to_check_a_run_that_only_waits_is_refused_and_changes_nothing
	occurrence_tests::holds::an_order_to_check_answers_over_http_what_it_does
	occurrence_tests::holds::each_order_gives_a_spent_read_one_more_round
	occurrence_tests::holds::every_held_letter_can_be_ended_and_is_erased
	occurrence_tests::holds::every_held_message_can_be_ended_and_is_erased
	occurrence_tests::holds::every_held_question_can_be_ended_and_is_erased
	occurrence_tests::holds::every_held_write_at_a_partner_can_be_ended_and_is_erased
	occurrence_tests::holds::the_status_of_a_held_letter_offers_a_check_exactly_when_it_helps
	occurrence_tests::holds::the_status_of_a_held_message_offers_a_check_exactly_when_it_helps
	occurrence_tests::holds::the_status_of_a_held_partner_offers_a_check_exactly_when_it_helps
	occurrence_tests::holds::the_status_of_a_held_question_offers_a_check_exactly_when_it_helps
	occurrence_tests::holds::two_answers_that_contradict_each_other_can_be_ended_and_are_erased
	occurrence_tests::holds::two_lost_questions_do_not_stop_each_other
	occurrence_tests::holds::two_orders_at_once_give_one_round
	occurrence_tests::holds::two_spent_reads_both_go_again
	occurrence_tests::holds::unverified_register_actions_keep_their_exclusive_keys
	occurrence_tests::independent::a_case_without_the_sign_in_issuer_can_be_cancelled
	occurrence_tests::independent::a_correction_goes_on_after_the_office_gave_its_proof
	occurrence_tests::independent::a_denied_close_waits_for_reconciliation_without_spinning
	occurrence_tests::independent::a_missing_return_proof_never_hides_an_earlier_request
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
	occurrence_tests::not_dispatched::a_call_that_never_leaves_outlasts_its_recovery_time
	occurrence_tests::not_dispatched::a_late_lookup_waits_from_now_and_recovers_the_original_answer
	occurrence_tests::not_dispatched::a_lost_answer_after_a_call_that_never_left_sends_nothing_twice
	occurrence_tests::not_dispatched::a_lost_answer_before_an_unsent_attempt_still_needs_a_lookup
	occurrence_tests::not_dispatched::a_register_action_that_never_left_is_tried_again_with_its_only_attempt
	occurrence_tests::not_dispatched::an_answer_that_is_not_the_office_never_sends_a_question_again
	occurrence_tests::not_dispatched::an_office_question_leaves_only_as_often_as_its_contract_allows
	occurrence_tests::not_dispatched::an_office_question_outlasts_more_refused_tries_than_its_contract_allows
	occurrence_tests::not_dispatched::an_office_question_that_its_office_does_not_know_is_sent_again
	occurrence_tests::not_dispatched::an_office_question_that_may_have_arrived_goes_again_only_after_a_person_said_so
	occurrence_tests::not_dispatched::an_office_question_that_never_left_is_asked_again_with_its_only_attempt
	occurrence_tests::not_dispatched::an_order_to_check_again_still_leads_to_the_next_send
	occurrence_tests::not_dispatched::an_unsent_try_does_not_settle_a_question_with_a_lost_answer
	occurrence_tests::one_owner_wake_rechecks_a_wait_once_without_dispatch
	occurrence_tests::page::a_flow_for_systems_looks_absent_to_a_page
	occurrence_tests::page::a_flow_that_gives_something_keeps_both_issuers_of_an_outside_sign_in
	occurrence_tests::page::a_flow_that_gives_something_keeps_the_person_of_the_page
	occurrence_tests::page::a_flow_that_gives_something_refuses_inconsistent_issuer_claims
	occurrence_tests::page::a_long_list_continues_without_a_gap_and_only_for_its_person
	occurrence_tests::page::a_page_proof_from_another_client_is_refused
	occurrence_tests::page::a_person_acting_for_a_party_cannot_start_from_a_page
	occurrence_tests::page::a_person_reads_only_their_own_cases
	occurrence_tests::page::a_proof_of_another_call_names_nobody_on_any_route
	occurrence_tests::page::a_resident_cannot_start_a_flow_for_officers
	occurrence_tests::page::an_input_field_is_named_only_to_a_person_who_may_start
	occurrence_tests::page::an_own_case_stays_listed_after_its_content_is_erased
	occurrence_tests::page::every_other_route_refuses_a_page
	occurrence_tests::page::everybody_who_signs_in_starts_an_open_flow
	occurrence_tests::page::one_proof_starts_one_case_and_a_repeat_finds_it
	occurrence_tests::page::the_page_client_brings_a_proof_on_every_call
	occurrence_tests::page::two_people_with_one_key_get_two_cases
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
	occurrence_tests::record_changed::a_changed_record_takes_the_drawn_path_and_can_be_written_in_another_round
	occurrence_tests::record_changed::a_changed_record_without_a_drawn_path_stops_the_run_and_says_why
	occurrence_tests::record_changed::a_confirmed_conflict_leaves_the_record_free_for_another_round
	occurrence_tests::record_changed::a_confirmed_refusal_leaves_the_record_free_for_a_corrected_filing
	occurrence_tests::record_changed::a_refusal_without_a_confirmation_keeps_the_business_key
	occurrence_tests::record_changed::a_stop_gives_the_business_key_back_once_the_register_closed_the_request
	occurrence_tests::record_changed::a_write_found_after_a_lost_reply_keeps_the_business_key
	occurrence_tests::record_changed::rounds::a_confirmed_refusal_releases_the_key_for_the_next_round
	occurrence_tests::record_changed::rounds::a_different_key_can_be_written_in_the_next_round
	occurrence_tests::record_changed::rounds::a_lost_reply_keeps_the_first_round_until_lookup
	occurrence_tests::record_changed::rounds::a_written_key_cannot_be_spent_in_another_round
	occurrence_tests::record_changed::rounds::an_unconfirmed_refusal_cannot_start_another_round
	occurrence_tests::record_changed::rounds::only_the_operator_sees_which_round_needs_reconciliation
	occurrence_tests::revision::a_first_send_after_the_status_refuses_every_order_but_a_stop
	occurrence_tests::revision::a_hold_after_the_status_refuses_an_order
	occurrence_tests::revision::a_person_decides_about_open_requests_after_checks_without_news
	occurrence_tests::revision::a_repeated_send_after_the_status_refuses_every_order_but_a_stop
	occurrence_tests::revision::a_send_that_somebody_else_ordered_refuses_an_order_from_before_it
	occurrence_tests::revision::a_stop_counts_after_a_restart_between_two_checks
	occurrence_tests::revision::a_stop_counts_after_checks_without_news_and_nothing_is_sent_after_it
	occurrence_tests::revision::a_stop_in_the_same_moment_as_a_first_send_leaves_nothing_to_send
	occurrence_tests::revision::a_withdrawal_after_the_end_of_the_flow_is_refused_and_says_so
	occurrence_tests::revision::a_withdrawal_that_covers_changes_does_not_pass_the_hold_of_an_upgrade
	occurrence_tests::revision::an_answer_after_the_status_refuses_every_order_also_after_quiet_checks
	occurrence_tests::revision::of_two_people_in_the_same_moment_one_counts_and_a_repeat_counts_once
	occurrence_tests::revision::only_a_stop_of_somebody_who_has_read_the_run_covers_changes
	occurrence_tests::revocation_after_preparation_suppresses_the_unsent_request
	occurrence_tests::slow_owner::a_busy_connection_backs_off_without_changing_the_withdrawal_revision
	occurrence_tests::slow_owner::a_busy_step_keeps_its_attempt_and_runs_once_when_the_connection_is_free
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
	schedule::postgres::later_zone_data_continues_the_schedule_and_keeps_decided_starts
	worker::execution::proposal::tests::early_delivery_requires_the_original_receipt_in_the_ledger
	worker::execution::returns::tests::migrate_verified_returns_and_fence_expired_or_competing_claims
)

# These cases spend most of their time waiting, so several run side by side.
long_tests=(
	occurrence_tests::database_faults::a_statement_limit_while_recording_does_not_block_the_run
	occurrence_tests::database_faults::an_answer_without_a_database_fault_continues_the_run
	occurrence_tests::database_faults::lost_sessions_during_an_answer_do_not_block_the_run
	occurrence_tests::database_faults::lost_unused_sessions_block_no_run
	occurrence_tests::database_faults::sessions_lost_at_any_moment_block_no_run
	occurrence_tests::database_faults::sessions_lost_in_an_activity_statement_block_no_run
	occurrence_tests::database_faults::sessions_lost_in_an_engine_commit_block_no_run
	occurrence_tests::long_wait::a_fault_that_sounds_like_a_missing_history_erases_nothing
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
	occurrence_tests::long_wait::a_wait_that_ends_during_a_stop_ends_with_the_next_start
	occurrence_tests::long_wait::a_wait_that_goes_on_after_a_stop_ends_at_its_time
	occurrence_tests::long_wait::an_appointment_crosses_the_change_and_retention_removes_every_history
	occurrence_tests::long_wait::ended_runs_that_the_engine_calls_running_keep_no_other_history_from_erasure
	occurrence_tests::planned_stop::a_send_cut_by_a_longer_stop_is_looked_up_and_never_repeated
	occurrence_tests::planned_stop::a_send_cut_by_a_permitted_stop_is_looked_up_and_never_repeated
	occurrence_tests::planned_stop::an_answer_given_before_its_window_ended_in_a_longer_stop_is_found
	occurrence_tests::planned_stop::an_answer_given_before_its_window_ended_in_a_permitted_stop_is_found
	occurrence_tests::planned_stop::an_open_question_is_asked_again_after_a_longer_stop
	occurrence_tests::planned_stop::an_open_question_is_asked_again_after_a_permitted_stop
	occurrence_tests::planned_stop::an_unknown_send_after_its_recovery_time_waits_for_an_operator
	occurrence_tests::planned_stop::an_unknown_send_is_looked_up_after_a_longer_stop
	occurrence_tests::planned_stop::an_unknown_send_is_looked_up_after_a_permitted_stop
	occurrence_tests::planned_stop::waiting_runs_go_on_after_a_permitted_stop
	occurrence_tests::planned_stop::waiting_runs_go_on_after_a_stop_longer_than_permitted
	occurrence_tests::replaced_execution::a_cancel_does_not_wait_for_the_pause_of_a_replacement
	occurrence_tests::replaced_execution::a_cancelled_run_ends_with_the_activity_that_a_stop_left_behind
	occurrence_tests::replaced_execution::a_lease_that_comes_back_never_permits_a_second_send
	occurrence_tests::replaced_execution::a_request_that_a_replaced_execution_did_not_send_leaves_no_lease
	occurrence_tests::replaced_execution::a_request_that_a_replaced_execution_did_not_send_wakes_the_successor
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
run_ledger() {
	local database="$1" test_path="$2"
	docker exec "$container" createdb -U postgres "$database"
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/$database" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		--features postgres-test --lib "$test_path" -- --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed++} END {exit passed != 1}'
}
# Keep the long waits in their own group. Some count the steps of a run and
# more load adds one. Take a place before forking and wait for every child,
# including any that failed while the parent started the other cases.
run_group() {
	local prefix="$1" index=0 pid failed=0 test_path
	local -a running=()
	shift
	for test_path in "$@"; do
		read -r -N 1 -u 9
		(
			trap 'printf . >&9' EXIT
			run_ledger "${prefix}_$index" "$test_path"
		) &
		running+=("$!")
		index=$((index + 1))
	done
	for pid in "${running[@]}"; do wait "$pid" || failed=1; done
	return "$failed"
}
mkfifo "$partner/places"
exec 9<>"$partner/places"
printf '%4s' '' >&9
run_group ledger "${ledger_tests[@]}"
# This case measures a one-second bound. Give it the server to itself.
run_ledger sweep occurrence_tests::long_wait::a_sweep_over_two_hundred_long_histories_takes_less_than_a_second
# The busy office counts lookups while it dispatches fifty questions. Under
# load a repeat lookup can arrive before the last question goes out.
run_ledger busy_cancel occurrence_tests::revision::a_cancel_that_covers_changes_counts_at_the_first_try_while_fifty_questions_are_answered
run_ledger busy_withdraw occurrence_tests::revision::a_withdrawal_that_covers_changes_counts_at_the_first_try_in_a_busy_run
# One checks the age of each unanswered request after five seconds. The
# other counts calls on the very next step, with retries only 250 ms apart.
run_ledger absence occurrence_tests::absent_owner::many_runs_outlast_a_long_absence_and_nobody_releases_them
run_ledger read_retry occurrence_tests::external::interrupted_and_unavailable_reads_can_each_retry_their_original_request
# All 200 runs must reach the silent owner's wait within the same time window.
run_ledger silent occurrence_tests::slow_owner::a_silent_connection_leaves_a_worker_for_another_owner
run_group long "${long_tests[@]}"
exec 9>&-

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
	an_ended_run_of_the_retired_format_is_readable_until_payload_erasure \
	an_open_run_of_the_retired_format_requires_the_build_that_started_it \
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
