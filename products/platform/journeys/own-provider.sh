#!/usr/bin/env bash
# The own-provider acceptance journey: each product from its starter to a first
# authenticated call against an identity provider and a PostgreSQL server the
# reader already runs. Here those are a stock Keycloak with the realm in
# keycloak/realm.json and a stock PostgreSQL with no TLS and no init SQL.
#
# Steps, as the pass rule counts them: prepare, issuer, database.provision,
# database.connect, start, ready, token, call, hook, stop. A cell is one
# product and stops at its first failing step. See README.md for the options,
# the two modes and the exit codes.
#
# What this script starts: two containers on the default bridge, named by
# lib.sh, with ports published on 127.0.0.1 only.
#   kc  Keycloak, the image products.yaml names (ownProviderIssuer), started
#       with `start-dev --import-realm` on keycloak/realm.json
#   pg  postgres:18.7 by digest, started only when a selected product keeps a
#       database
# Products run as host processes from --bin-dir. With JOURNEY_PORT_BASE the
# containers take the first ports and each product listens on base+4 (API) and
# base+5 (metrics), one product at a time.
#
# The reader's identity provider. realm.json holds, for every product that
# verifies a token, one confidential caller client with a service account, one
# API client whose client id is the product's audience, and the client role
# that makes Keycloak's stock audience resolution put that audience in `aud`.
# It holds no protocol mappers and no client scopes: an import that lists
# client scopes drops Keycloak's default ones. Each product's scope is created
# through the admin API at setup and made a default scope of its caller. Each
# product counts three identity-provider changes: its caller client, its
# audience and its scope.
# BReg's disposable fixture binds exact scopes to two callers and sets its
# authored principal, purpose and jurisdiction with built-in static mappers.
# An editor token issued without the optional mapper scope must be refused.
#
# What the harness does that the reader does not type, and so is not counted:
# - the secret folder of every product is the run's secrets/ folder, so each
#   secret:file reference is renamed with the product id as a prefix, and a
#   secret root that init already placed beside the project is moved there
# - the secret files the runtime file names: random keys, the two PostgreSQL
#   URLs with their role passwords and the administrator URL. lib.sh counts
#   only files under work/, so these files are not counted; the step that
#   introduces them declares the secret-file concept
# - free ports, when JOURNEY_PORT_BASE is not set
#
# Assists (lib-assists.sh, --assist) are called with these arguments:
#   sql PRODUCT ADMIN_URL_FILE MIGRATION_URL_FILE RUNTIME_URL_FILE
#       at database.provision: make the database, the two roles and the grants
#       the two URLs name. The journey then goes on to database.connect.
#   certificate PRODUCT RUNTIME_FILE
#       at database.provision, database.connect or start, where the product
#       refuses PostgreSQL without TLS: give the pg container a certificate
#       and the runtime file its CA. The journey then runs the step again.
#   mapper PRODUCT CLIENT TOKEN_VARIABLE CLAIM...
#       at call: add the mappers for the claims the token lacks and set a
#       fresh token, registered as a secret, in TOKEN_VARIABLE. The journey
#       then makes the call again.
# keycloak_admin_login and keycloak_admin below are there for the assists.
#
# Run directory: everything lib.sh writes (run.json, cells.tsv, summary.json,
# <product>/cell.json and step output, containers.txt, processes.txt,
# containers/, work/, secrets/ and, with --keep, the kept marker). On top of
# it: work/<product>/<product>/ is the project, work/<product>/package/ its
# package and own-provider.json the issuer, realm, ports and container roles of
# the run. With --keep the containers, secrets/ and the files this script
# wrote there stay for `promote --from`, and so do the development keys
# evidencectl init writes into work/evidence/evidence/.generated/secrets/.
# Without --keep cleanup deletes those keys with the rest of the secrets.
#
# Run it from anywhere:
#   products/platform/journeys/own-provider.sh --bin-dir DIR [--product ID]...
#     [--issuer keycloak|thunderid] [--out DIR] [--expected FILE [--strict]]
#     [--keep] [--assist LIST]

set -euo pipefail

# shellcheck disable=SC1091 # lib.sh is checked on its own
source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"

# Choose the journey identity and default ratchet table before journey_init
# loads the table. Keeping own-provider (Keycloak) and own-provider-thunderid
# (ThunderID) distinct prevents strict runs from crossing provider tables.
EXPLICIT_EMPTY_ISSUER=0
select_journey_init_args() {
	local selected=''
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--) break ;;
		--issuer)
			if [[ $# -ge 2 ]]; then
				selected=$2
				[[ -n "$selected" ]] || EXPLICIT_EMPTY_ISSUER=1
				shift 2
			else
				shift
			fi
			;;
		--issuer=*)
			selected=${1#--issuer=}
			[[ -n "$selected" ]] || EXPLICIT_EMPTY_ISSUER=1
			shift
			;;
		*) shift ;;
		esac
	done
	if [[ "$selected" == thunderid ]]; then
		INIT_JOURNEY_NAME=own-provider-thunderid
		INIT_DEFAULT_EXPECTED=$JOURNEY_LIB_DIR/expected-failures-thunderid.yaml
	else
		INIT_JOURNEY_NAME=own-provider
		INIT_DEFAULT_EXPECTED=$JOURNEY_LIB_DIR/expected-failures.yaml
	fi
}

INIT_JOURNEY_NAME=own-provider
INIT_DEFAULT_EXPECTED=$JOURNEY_LIB_DIR/expected-failures.yaml
select_journey_init_args "$@"
journey_init "$INIT_JOURNEY_NAME" --default-expected "$INIT_DEFAULT_EXPECTED" \
	--value-option issuer --value-option scheduling-runtime -- "$@"

REALM=registry-journey
POSTGRES_IMAGE=postgres:18.7@sha256:2ea8630df176ad090ec92136dee850397c5af8781e4bcf2e4162593691c61bbc
PROJECTS_DIR=$JOURNEY_LIB_DIR/projects
SECRETS=$JOURNEY_OUT/secrets
# The stage words of the ratchet table (authenticationStages), a subset of the
# `Stage` words a token characterisation result value may name.
STAGES=' header algorithm token-type key signature issuer audience time client scope profile unavailable '
# Every product a token reaches. The realm names a caller client for each, so
# every one of their client secrets is generated even when fewer are selected.
TOKEN_PRODUCTS='breg casework messaging scheduling documents coordinator adapter evidence render'

# ---------------------------------------------------------------------------
# The issuer the run uses

journey_option_value issuer ISSUER_KIND
[[ $EXPLICIT_EMPTY_ISSUER -eq 0 ]] ||
	journey_usage_error "--issuer requires a value: keycloak or thunderid"
ISSUER_KIND=${ISSUER_KIND:-keycloak}
case "$ISSUER_KIND" in
keycloak | thunderid) ;;
*)
	journey_usage_error "--issuer $ISSUER_KIND: choose keycloak or thunderid"
	;;
esac

journey_option_value scheduling-runtime SCHEDULING_RUNTIME
SCHEDULING_RUNTIME=${SCHEDULING_RUNTIME:-standalone}
case "$SCHEDULING_RUNTIME" in
standalone) ;;
managed)
	[[ "$ISSUER_KIND" == thunderid && $JOURNEY_KEEP -eq 0 && "${JOURNEY_PRODUCTS[*]}" == scheduling ]] ||
		journey_usage_error "--scheduling-runtime managed requires --issuer thunderid --product scheduling and no --keep"
	;;
*) journey_usage_error "--scheduling-runtime $SCHEDULING_RUNTIME: choose standalone or managed" ;;
esac

KEYCLOAK_IMAGE=''
THUNDERID_IMAGE=''
JOURNEY_ISSUER_BIN=''

if [[ "$ISSUER_KIND" == keycloak ]]; then
	# products.yaml names the provider and its image at the top level, which
	# journey_product_field does not read, so it is read here with the same core
	# Perl YAML reader lib.sh uses.
	ISSUER_LINE=$(perl -MCPAN::Meta::YAML -e '
		my $docs = CPAN::Meta::YAML->read($ARGV[0]) or die CPAN::Meta::YAML->errstr . "\n";
		my $issuer = $docs->[0]{ownProviderIssuer} or die "$ARGV[0] has no ownProviderIssuer\n";
		print "$issuer->{name}\t$issuer->{image}\n";' "$JOURNEY_TABLES_DIR/products.yaml") ||
		journey_usage_error "cannot read ownProviderIssuer from $JOURNEY_TABLES_DIR/products.yaml"
	[[ "${ISSUER_LINE%%$'\t'*}" == "$ISSUER_KIND" ]] ||
		journey_usage_error "products.yaml names the provider ${ISSUER_LINE%%$'\t'*}, not $ISSUER_KIND"
	KEYCLOAK_IMAGE=${ISSUER_LINE#*$'\t'}
else
	THUNDERID_PIN=$JOURNEY_ROOT/crates/registry-thunderid-tooling/thunderid-version.json
	[[ -f "$THUNDERID_PIN" ]] ||
		journey_harness_failure "cannot find the pinned ThunderID image at $THUNDERID_PIN"
	THUNDERID_IMAGE=$(jq -er '.image' "$THUNDERID_PIN") ||
		journey_harness_failure "cannot read .image from $THUNDERID_PIN"
	[[ "$THUNDERID_IMAGE" == *"@sha256:"* ]] ||
		journey_harness_failure "the pinned ThunderID image in $THUNDERID_PIN must carry a sha256 digest"
fi

journey_require_docker
journey_set_address_class loopback

# ---------------------------------------------------------------------------
# Small helpers

# field PRODUCT FIELD: a products.yaml field on stdout.
field() {
	local value
	journey_product_field "$1" "$2" value
	printf '%s' "$value"
}

upper() {
	printf '%s' "$1" | tr '[:lower:]-' '[:upper:]_'
}

# free_port VAR: a loopback port nothing listens on now.
free_port() {
	local _kc_port
	_kc_port=$(perl -MIO::Socket::INET -e '
		my $socket = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 0, Proto => "tcp", Listen => 1)
		  or die "cannot bind a loopback port: $!\n";
		print $socket->sockport, "\n";') || journey_harness_failure "cannot find a free loopback port"
	printf -v "$1" '%s' "$_kc_port"
}

# port_is_free PORT
port_is_free() {
	perl -MIO::Socket::INET -e '
		IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $ARGV[0], Proto => "tcp", Listen => 1, ReuseAddr => 1)
		  or exit 1;' "$1"
}

# tcp_open PORT: something accepts a connection on 127.0.0.1:PORT.
tcp_open() {
	perl -MIO::Socket::INET -e '
		IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $ARGV[0], Proto => "tcp", Timeout => 2)
		  or exit 1;' "$1"
}

# copy_file SOURCE TARGET: what `cp` does for one text file, in bash.
copy_file() {
	local text
	text=$(<"$1")
	printf '%s\n' "$text" >"$2"
}

# copy_files DIRECTORY SOURCE...: `cp SOURCE... DIRECTORY` for text files.
copy_files() {
	local directory=$1 source
	shift
	mkdir -p -- "$directory"
	for source in "$@"; do
		copy_file "$source" "$directory/${source##*/}"
	done
}

# fill_template FILE NAME=VALUE...: FILE without its comment lines, with each
# @NAME@ replaced. A placeholder left unfilled is a journey script error.
fill_template() {
	perl -e '
		my ($path, @pairs) = @ARGV;
		my %value = map { my ($k, $v) = split /=/, $_, 2; ($k, $v) } @pairs;
		open my $in, "<", $path or die "cannot read $path: $!\n";
		while (my $line = <$in>) {
			next if $line =~ /^\s*#/;
			$line =~ s/\@([A-Z]+)\@/exists $value{$1} ? $value{$1} : die "$path: no value for \@$1\@\n"/ge;
			print $line;
		}' "$@" || journey_harness_failure "journey script error: cannot fill the template $1"
}

# edit FILE SEARCH REPLACE [CONCEPTS]: an edit the reader makes by hand.
edit() {
	if [[ -n "${4:-}" ]]; then
		journey_edit_file "$1" "$2" "$3" --concepts "$4"
	else
		journey_edit_file "$1" "$2" "$3"
	fi
}

# harness_edit FILE SEARCH REPLACE: an edit the harness makes for its own
# layout and does not count. SEARCH must occur exactly once.
harness_edit() {
	perl -e '
		my ($path, $search, $replace) = @ARGV;
		open my $in, "<:raw", $path or die "cannot read $path: $!\n";
		local $/; my $text = <$in>; close $in;
		my $count = () = $text =~ /\Q$search\E/g;
		die "the text to replace occurs $count times in $path; it must occur once\n" if $count != 1;
		substr($text, index($text, $search), length $search) = $replace;
		open my $out, ">:raw", $path or die "cannot write $path: $!\n";
		print {$out} $text; close $out or die "cannot write $path: $!\n";' "$@" ||
		journey_harness_failure "journey script error: cannot edit $1"
}

# prefix_secret_references PRODUCT FILE: rename every secret:file reference
# outside a comment to PRODUCT-NAME, so ten products share one secret folder.
prefix_secret_references() {
	perl -i -pe '
		BEGIN { $product = shift @ARGV }
		next if /^\s*#/;
		s{secret:file/(?!\Q$product\E-)}{secret:file/$product-}g;' "$1" "$2" ||
		journey_harness_failure "cannot rename the secret references in $2"
}

# secret_references FILE: the secret:file names FILE uses outside comments.
secret_references() {
	perl -ne 'next if /^\s*#/; print "$1\n" while m{secret:file/([A-Za-z0-9._-]+)}g' "$1" | sort -u
}

# ---------------------------------------------------------------------------
# Secret files this script writes itself

# lib.sh generates random secrets and deletes what it generated. A PostgreSQL
# URL is not random text, so this script writes those files into secrets/ and
# deletes them in its own cleanup hook, before lib.sh removes the folder. With
# --keep they stay, and the run that takes this one over adopts them.
OWN_SECRET_FILES=()

# write_own_secret NAME VALUE_VARIABLE: write the value of a shell variable
# into secrets/NAME with mode 0600. The value is read by name.
write_own_secret() {
	local name=$1 variable=$2 path
	path=$SECRETS/$name
	[[ ! -e "$path" ]] || journey_harness_failure "journey script error: secret file $name already exists"
	(
		umask 077
		printf '%s' "${!variable}" >"$path"
	) || journey_harness_failure "cannot write secret file $name"
	OWN_SECRET_FILES+=("$path")
}

remove_own_secret_files() {
	local path status=0
	[[ $JOURNEY_KEEP -eq 0 ]] || return 0
	for path in ${OWN_SECRET_FILES[@]+"${OWN_SECRET_FILES[@]}"}; do
		if [[ -e "$path" ]] && ! rm -- "$path"; then
			printf 'cannot delete %s\n' "$path" >&2
			status=1
		fi
	done
	return "$status"
}
journey_at_cleanup remove_own_secret_files

# Key folders a product's own init writes inside the reader's project
# (evidencectl init --profile local generates its development keys into
# .generated/secrets/). lib.sh's secret scan skips work/, so cleanup deletes
# the files of each folder named here and the folder itself, as it does the
# run's secrets/. With --keep they stay.
PRODUCT_KEY_DIRS=()

remove_product_key_dirs() {
	local directory path status=0
	[[ $JOURNEY_KEEP -eq 0 ]] || return 0
	for directory in ${PRODUCT_KEY_DIRS[@]+"${PRODUCT_KEY_DIRS[@]}"}; do
		[[ -d "$directory" ]] || continue
		for path in "$directory"/* "$directory"/.[!.]*; do
			[[ -e "$path" || -L "$path" ]] || continue
			if [[ -d "$path" && ! -L "$path" ]]; then
				printf 'cannot delete %s: a folder inside a product key folder\n' "$path" >&2
				status=1
			elif ! rm -- "$path"; then
				printf 'cannot delete %s\n' "$path" >&2
				status=1
			fi
		done
		if ! rmdir -- "$directory"; then
			printf 'cannot delete %s\n' "$directory" >&2
			status=1
		fi
	done
	return "$status"
}
journey_at_cleanup remove_product_key_dirs

# Read-only sealed package directories (such as Evidence's installed bundle)
# must be made writable again on cleanup so operators can remove the run dir.
SEALED_DIRS=()

unseal_registered_dirs() {
	local directory status=0
	for directory in ${SEALED_DIRS[@]+"${SEALED_DIRS[@]}"}; do
		[[ -d "$directory" ]] || continue
		python3 -c '
import os, sys
root = sys.argv[1]
for current, dirs, files in os.walk(root):
    os.chmod(current, 0o755)
    for name in files:
        os.chmod(os.path.join(current, name), 0o644)
' "$directory" || status=1
	done
	return "$status"
}
journey_at_cleanup unseal_registered_dirs

# ThunderID session directories started by journey-issuer. Each directory holds
# client private keys and container metadata under work/.thunderid/ (mode 0700).
THUNDERID_SESSIONS=()
THUNDERID_STOPPED_SESSIONS=()

session_already_stopped() {
	local target=$1 stopped
	for stopped in ${THUNDERID_STOPPED_SESSIONS[@]+"${THUNDERID_STOPPED_SESSIONS[@]}"}; do
		[[ "$stopped" != "$target" ]] || return 0
	done
	return 1
}

stop_thunderid_session() {
	local root=$1 status=0
	[[ -n "$root" ]] || return 0
	session_already_stopped "$root" && return 0
	if [[ -f "$root/fixture.json" && -n "$JOURNEY_ISSUER_BIN" ]]; then
		if ! "$JOURNEY_ISSUER_BIN" stop "$root"; then
			printf 'cannot stop ThunderID session in %s\n' "$root" >&2
			status=1
		fi
	fi
	THUNDERID_STOPPED_SESSIONS+=("$root")
	if [[ $JOURNEY_KEEP -eq 0 && -d "$root" ]]; then
		python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$root" || status=1
	fi
	return "$status"
}

stop_thunderid_sessions() {
	local index root status=0
	[[ $JOURNEY_KEEP -eq 0 ]] || return 0
	for ((index = ${#THUNDERID_SESSIONS[@]} - 1; index >= 0; index--)); do
		root=${THUNDERID_SESSIONS[$index]}
		stop_thunderid_session "$root" || status=1
	done
	return "$status"
}
journey_at_cleanup stop_thunderid_sessions

COMPOSED_MANAGED_RUN=''
COMPOSED_MANAGED_ROOT=$SECRETS/scheduling-managed

stop_composed_managed_scheduling() {
	local state=$COMPOSED_MANAGED_ROOT/state run_id=$COMPOSED_MANAGED_RUN run
	[[ ! -L "$COMPOSED_MANAGED_ROOT" && ! -L "$state" ]] || return 1
	if [[ -z "$run_id" ]]; then
		# A launcher can create state before its startup report returns.
		# This private directory belongs to this fixture alone.
		for run in "$state/"*; do
			[[ "${run##*/}" =~ ^[0-9a-f]{32}$ ]] || continue
			[[ -d "$run" && ! -L "$run" && -z "$run_id" ]] || return 1
			run_id=${run##*/}
		done
	fi
	[[ -n "$run_id" ]] || return 0
	run=$state/$run_id
	if [[ -L "$run" ]] ||
		! RSTACK_DEV_STATE_DIR="$state" RSTACK_SCHEDULING_BIN="$SERVER_BIN" RSTACK_SCHEDULINGCTL_BIN="$TOOL_BIN" \
			"$COMPOSED_RSTACK_BIN" --install-root "$COMPOSED_MANAGED_ROOT/install" --format json dev stop "$run_id" >/dev/null ||
		[[ -e "$run" || -L "$run" ]]; then
		printf 'Managed Scheduling did not stop. Recovery state retained at %s.\n' "$run" >&2
		return 1
	fi
	COMPOSED_MANAGED_RUN=''
}

cleanup_composed_managed_scheduling() {
	if ! stop_composed_managed_scheduling; then
		journey__cleanup_problem "managed Scheduling recovery state retained at $COMPOSED_MANAGED_ROOT"
		return 1
	fi
	[[ ! -d "$COMPOSED_MANAGED_ROOT" ]] ||
		python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$COMPOSED_MANAGED_ROOT"
}
journey_at_cleanup cleanup_composed_managed_scheduling

start_composed_managed_scheduling() {
	local _cms_project=$1 _cms_report=$2 _cms_url=''
	# rstack start can spend up to 60 seconds stopping its supervisor after TERM.
	local JOURNEY_KILL_GRACE=$((JOURNEY_KILL_GRACE < 65 ? 65 : JOURNEY_KILL_GRACE))
	IFS= read -r _cms_url <"$ADMIN_URL_FILE" || [[ -n "$_cms_url" ]] ||
		journey_harness_failure "cannot read the disposable PostgreSQL admin URL"
	# env execs rstack in the same PID watched by journey_step.
	RSTACK_DEV_DATABASE_URL="$_cms_url?sslmode=disable" RSTACK_DEV_STATE_DIR="$COMPOSED_MANAGED_ROOT/state" \
		RSTACK_SCHEDULING_BIN="$SERVER_BIN" RSTACK_SCHEDULINGCTL_BIN="$TOOL_BIN" \
		journey_step hook --timeout 120 --typed "rstack dev start $_cms_project" -- \
		env -u RSTACK_DEV_DATABASE_CA "$COMPOSED_RSTACK_BIN" --install-root "$COMPOSED_MANAGED_ROOT/install" \
		--format json dev start "$_cms_project" ||
		journey_harness_failure "managed Scheduling did not start; see $JOURNEY_STEP_STDERR"
	COMPOSED_MANAGED_RUN=$(jq -er '.run_id | strings | select(test("^[0-9a-f]{32}$"))' "$JOURNEY_STEP_STDOUT") ||
		journey_harness_failure "managed Scheduling start report has no run ID"
	copy_file "$JOURNEY_STEP_STDOUT" "$_cms_report"
}

composed_scheduling_url() {
	jq -er '.products.scheduling | select(test("^http://127[.]0[.]0[.]1:[0-9]+$"))' "$1"
}

assert_composed_scheduling_authority_refused() {
	local origin=$1 request=$2 key=$3
	journey_http hook --expect-status 401 --bearer exchanged_token \
		--header 'Content-Type: application/json' --header "Idempotency-Key: $key" \
		--data-file "$request" POST "$origin/v1/holds" ||
		journey_harness_failure "managed Scheduling did not refuse the exchanged bearer with HTTP 401"
	jq -e '.code == "authentication.refused" and .failedCheck == "token-assertion-issuer"' "$JOURNEY_STEP_STDOUT" >/dev/null ||
		journey_harness_failure "managed Scheduling did not refuse at token-assertion-issuer"
}

# read_secret NAME VAR: the value of a generated secret into VAR.
read_secret() {
	local _kc_path
	journey_secret_path "$1" _kc_path
	IFS= read -r "$2" <"$_kc_path" || [[ -n "${!2}" ]] || journey_harness_failure "cannot read secret $1"
}

# ---------------------------------------------------------------------------
# The reader's identity provider and PostgreSQL server

KC_PORT=''
KC_URL=''
KC_ISSUER=''
ACTIVE_ISSUER=''
TID_ROOT=''
TID_REGISTRATION=''
TID_PORT=''
TID_ISSUER=''
TID_TOKEN_SEQ=0
WRONG_AUDIENCE_URI='urn:example:wrong-audience'
# shellcheck disable=SC2034 # read by name through journey_http --bearer
WRONG_AUDIENCE_TOKEN=''
PG_PORT=''
ADMIN_URL_FILE=''
KC_ADMIN_TOKEN=''
KC_STATUS=''
KC_BODY=''
CASEWORK_SUBJECT=''
DOCUMENTS_SUBJECT=''
COORDINATOR_SUBJECT=''
BREG_HOOK_PORT=''
BREG_SCOPE_UNLINKS=0
BREG_KEYCLOAK_CLAIM_SCOPE='breg-fixture-claims'
BREG_EDITOR_SUBJECT=''
BREG_FOREIGN_SUBJECT=''
ADAPTER_SOURCE_PORT=''
REACHED_AUTH_PRODUCTS=()
THUNDERID_SESSION_IDS=()

# keycloak_admin_login: an administrator token of the master realm into
# KC_ADMIN_TOKEN, registered as a secret. The password reaches curl as a file.
keycloak_admin_login() {
	local password_file response token
	journey_secret_path keycloak-admin password_file
	response=$(curl --silent --show-error --max-time 30 \
		--data grant_type=password --data client_id=admin-cli --data username=admin \
		--data-urlencode "password@$password_file" \
		"$KC_URL/realms/master/protocol/openid-connect/token") ||
		journey_harness_failure "the Keycloak administrator login did not answer"
	token=$(printf '%s' "$response" | jq -r '.access_token // empty') ||
		journey_harness_failure "the Keycloak administrator login answered something that is not JSON"
	if [[ -z "$token" ]]; then
		journey_harness_failure "the Keycloak administrator login was refused: $(printf '%s' "$response" | jq -c '{error, error_description}')"
	fi
	KC_ADMIN_TOKEN=$token
	journey_secret_register keycloak-admin-token KC_ADMIN_TOKEN
}

# keycloak_admin METHOD PATH [JSON]: one admin API request on the journey's
# realm. Sets KC_STATUS and KC_BODY. The token reaches curl through a file
# descriptor.
keycloak_admin() {
	local method=$1 path=$2 body=${3:-} response
	local -a data=()
	if [[ -n "$body" ]]; then
		data=(--header 'Content-Type: application/json' --data-binary "$body")
	fi
	response=$(curl --silent --show-error --max-time 30 -X "$method" \
		-H "@"<(printf 'Authorization: Bearer %s\n' "$KC_ADMIN_TOKEN") \
		${data[@]+"${data[@]}"} --write-out '\n%{http_code}' \
		"$KC_URL/admin/realms/$REALM$path") ||
		journey_harness_failure "the Keycloak admin API did not answer $method $path"
	KC_STATUS=${response##*$'\n'}
	KC_BODY=${response%$'\n'*}
}

# keycloak_client_uuid CLIENT_ID VAR. Its locals start with _kc_ so that a
# caller's VAR is never one of them.
keycloak_client_uuid() {
	local _kc_encoded _kc_uuid
	_kc_encoded=$(jq -rn --arg value "$1" '$value | @uri')
	keycloak_admin GET "/clients?clientId=$_kc_encoded"
	[[ "$KC_STATUS" == 200 ]] || journey_harness_failure "Keycloak cannot list client $1 (HTTP $KC_STATUS)"
	_kc_uuid=$(printf '%s' "$KC_BODY" | jq -r --arg id "$1" 'first(.[] | select(.clientId == $id) | .id) // empty')
	[[ -n "$_kc_uuid" ]] || journey_harness_failure "the realm has no client $1; see keycloak/realm.json"
	printf -v "$2" '%s' "$_kc_uuid"
}

# keycloak_default_scope CLIENT_ID SCOPE: create SCOPE, included in the
# token's scope claim, and make it a default scope of CLIENT_ID.
keycloak_default_scope() {
	local client=$1 scope=$2 uuid scope_id body
	body=$(jq -cn --arg name "$scope" \
		'{name: $name, protocol: "openid-connect", attributes: {"include.in.token.scope": "true", "display.on.consent.screen": "false"}}')
	keycloak_admin POST /client-scopes "$body"
	[[ "$KC_STATUS" == 201 || "$KC_STATUS" == 409 ]] ||
		journey_harness_failure "Keycloak refused to create client scope $scope (HTTP $KC_STATUS)"
	keycloak_admin GET /client-scopes
	[[ "$KC_STATUS" == 200 ]] || journey_harness_failure "Keycloak cannot list client scopes (HTTP $KC_STATUS)"
	scope_id=$(printf '%s' "$KC_BODY" | jq -r --arg name "$scope" 'first(.[] | select(.name == $name) | .id) // empty')
	[[ -n "$scope_id" ]] || journey_harness_failure "Keycloak lists no client scope $scope after creating it"
	keycloak_client_uuid "$client" uuid
	keycloak_admin PUT "/clients/$uuid/default-client-scopes/$scope_id"
	[[ "$KC_STATUS" == 204 ]] ||
		journey_harness_failure "Keycloak refused to add scope $scope to client $client (HTTP $KC_STATUS)"
}

# Keep the built-in scopes that do not appear in the access token's scope
# claim. The BReg schema test compares the caller's entire issued scope set.
breg_keycloak_exact_scope() {
	local client=$1 uuid defaults scopes scope_id
	keycloak_client_uuid "$client" uuid
	keycloak_admin GET "/clients/$uuid/default-client-scopes"
	[[ "$KC_STATUS" == 200 ]] || journey_harness_failure "Keycloak cannot list the default scopes of $client"
	defaults=$KC_BODY
	# Keycloak omits attributes from the per-client scope listing.
	keycloak_admin GET /client-scopes
	[[ "$KC_STATUS" == 200 ]] || journey_harness_failure "Keycloak cannot read scope attributes"
	scopes=$(jq -r --argjson defaults "$defaults" --arg scope "$SCOPE" '
		.[] | .id as $id | select(any($defaults[]; .id == $id))
		| select(.name != $scope and .attributes["include.in.token.scope"] != "false") | .id' <<<"$KC_BODY") ||
		journey_harness_failure "Keycloak returned an invalid default scope inventory"
	while IFS= read -r scope_id; do
		[[ -n "$scope_id" ]] || continue
		keycloak_admin DELETE "/clients/$uuid/default-client-scopes/$scope_id"
		[[ "$KC_STATUS" == 204 ]] || journey_harness_failure "Keycloak refused to unlink a default scope from $client"
		BREG_SCOPE_UNLINKS=$((BREG_SCOPE_UNLINKS + 1))
	done <<<"$scopes"
}

breg_keycloak_mappers() {
	jq -cn --arg principal "$1" --arg jurisdiction "$2" '
		{registry_principal: $principal, registry_purpose: "directory-administration", jurisdiction: $jurisdiction}
		| to_entries | map({name: .key, protocol: "openid-connect", protocolMapper: "oidc-hardcoded-claim-mapper",
		config: {"claim.name": .key, "claim.value": .value, "jsonType.label": "String", "access.token.claim": "true",
			"id.token.claim": "false", "userinfo.token.claim": "false", "introspection.token.claim": "false"}})'
}

breg_keycloak_add_mappers() {
	local uuid mappers mapper
	keycloak_client_uuid "$1" uuid
	mappers=$(breg_keycloak_mappers "$2" "$3" | jq -c '.[]') || journey_harness_failure "cannot assemble BReg's static mappers"
	while IFS= read -r mapper; do
		keycloak_admin POST "/clients/$uuid/protocol-mappers/models" "$mapper"
		[[ "$KC_STATUS" == 201 ]] || journey_harness_failure "Keycloak refused a static BReg mapper (HTTP $KC_STATUS)"
	done <<<"$mappers"
}

# Keep the editor's static mappers on its own optional client scope. Keycloak
# can then issue a fresh unmapped token to the same client and service account.
breg_keycloak_editor_scope() {
	local uuid scope_id body
	body=$(breg_keycloak_mappers synthetic-directory-editor zone-a | jq -c --arg name "$BREG_KEYCLOAK_CLAIM_SCOPE" '
		{name: $name, protocol: "openid-connect", attributes: {"include.in.token.scope": "false"}, protocolMappers: .}') ||
		journey_harness_failure "cannot assemble the BReg editor's optional claim scope"
	keycloak_admin POST /client-scopes "$body"
	[[ "$KC_STATUS" == 201 ]] || journey_harness_failure "Keycloak refused the BReg editor's claim scope (HTTP $KC_STATUS)"
	keycloak_admin GET /client-scopes
	[[ "$KC_STATUS" == 200 ]] || journey_harness_failure "Keycloak cannot list its client scopes"
	scope_id=$(jq -er --arg name "$BREG_KEYCLOAK_CLAIM_SCOPE" '.[] | select(.name == $name) | .id' <<<"$KC_BODY") ||
		journey_harness_failure "Keycloak did not list the BReg editor's claim scope"
	keycloak_client_uuid "$CLIENT" uuid
	keycloak_admin PUT "/clients/$uuid/optional-client-scopes/$scope_id"
	[[ "$KC_STATUS" == 204 ]] || journey_harness_failure "Keycloak refused to bind the editor's optional scope (HTTP $KC_STATUS)"
}

# keycloak_service_account_subject CLIENT_ID VAR: the `sub` of the client's
# service account, which a Coordinator policy names.
keycloak_service_account_subject() {
	local _kc_client _kc_subject
	keycloak_client_uuid "$1" _kc_client
	keycloak_admin GET "/clients/$_kc_client/service-account-user"
	[[ "$KC_STATUS" == 200 ]] || journey_harness_failure "Keycloak has no service account for $1 (HTTP $KC_STATUS)"
	_kc_subject=$(printf '%s' "$KC_BODY" | jq -r '.id // empty')
	[[ -n "$_kc_subject" ]] || journey_harness_failure "the service account of $1 has no id"
	printf -v "$2" '%s' "$_kc_subject"
}

start_keycloak() {
	local product env_name
	local -a secret_envs=()
	journey_secret_new keycloak-admin 24
	for product in $TOKEN_PRODUCTS; do
		journey_secret_new "client-$product" 24
		env_name="JOURNEY_CLIENT_SECRET_$(upper "$product")"
		secret_envs+=(--secret-env "$env_name=client-$product")
	done
	journey_secret_new client-documents-wrong-kind 24
	secret_envs+=(--secret-env JOURNEY_CLIENT_SECRET_DOCUMENTS_WRONG_KIND=client-documents-wrong-kind)
	journey_secret_new client-breg-foreign 24
	secret_envs+=(--secret-env JOURNEY_CLIENT_SECRET_BREG_FOREIGN=client-breg-foreign)
	journey_container_run kc --port 8080 \
		--env=KC_BOOTSTRAP_ADMIN_USERNAME=admin \
		--secret-env KC_BOOTSTRAP_ADMIN_PASSWORD=keycloak-admin "${secret_envs[@]}" \
		-v "$JOURNEY_LIB_DIR/keycloak:/opt/keycloak/data/import:ro" -- \
		"$KEYCLOAK_IMAGE" start-dev --import-realm
	journey_container_port kc 8080 KC_PORT
	KC_URL=http://127.0.0.1:$KC_PORT
	KC_ISSUER=$KC_URL/realms/$REALM
	ACTIVE_ISSUER=$KC_ISSUER
	journey_container_wait kc 240 -- curl --silent --fail --output /dev/null \
		"$KC_ISSUER/.well-known/openid-configuration"
}

start_postgres() {
	# shellcheck disable=SC2034 # url is read by name in write_own_secret
	local password url
	journey_secret_new postgres-password 24
	journey_container_run pg --port 5432 --secret-env POSTGRES_PASSWORD=postgres-password -- "$POSTGRES_IMAGE"
	journey_container_port pg 5432 PG_PORT
	journey_container_wait pg 90 -- tcp_open "$PG_PORT"
	read_secret postgres-password password
	url="postgresql://postgres:$password@127.0.0.1:$PG_PORT/postgres"
	write_own_secret postgres-admin-url url
	ADMIN_URL_FILE=$SECRETS/postgres-admin-url
}

# verify_thunderid_discovery_and_jwks ISSUER_URL: prove the live ThunderID
# session publishes valid OIDC discovery metadata and an RS256 JWKS key.
verify_thunderid_discovery_and_jwks() {
	local issuer=$1 discovery jwks
	discovery=$(curl --silent --show-error --fail --max-time 30 \
		"$issuer/.well-known/openid-configuration") ||
		journey_harness_failure "ThunderID discovery at $issuer/.well-known/openid-configuration did not answer"
	printf '%s' "$discovery" | jq -e --arg issuer "$issuer" \
		'.issuer == $issuer and .token_endpoint == ($issuer + "/oauth2/token") and .jwks_uri == ($issuer + "/oauth2/jwks")' \
		>/dev/null ||
		journey_harness_failure "ThunderID discovery at $issuer returned unexpected metadata"
	jwks=$(curl --silent --show-error --fail --max-time 30 \
		"$issuer/oauth2/jwks") ||
		journey_harness_failure "ThunderID JWKS at $issuer/oauth2/jwks did not answer"
	printf '%s' "$jwks" | jq -e '[.keys[]? | select((.alg // "") == "RS256" or (.kty // "") == "RSA")] | length > 0' \
		>/dev/null ||
		journey_harness_failure "ThunderID JWKS at $issuer/oauth2/jwks published no RSA/RS256 key"
}

# write_thunderid_chunk_registration OUTPUT PRODUCT...: build a narrow
# journey-issuer registration covering PRODUCT... (at most 7 products) plus one
# wrong-audience resource (at most 8 resources total, matching ThunderID's
# bounded session limit).
write_thunderid_chunk_registration() {
	local output=$1
	shift
	python3 - "$output" "$WRONG_AUDIENCE_URI" "$@" <<'PY'
import json
import os
import sys
from pathlib import Path

output = Path(sys.argv[1])
wrong_audience = sys.argv[2]
products = sys.argv[3:]

if len(products) > 7:
    raise SystemExit(f"ThunderID chunk exceeds 7 products (+1 wrong-audience <= 8): {products}")

product_specs = {
    "breg": {
        "audience": "urn:breg:local-directory",
        "scopes": ["registry:directory:write"],
        "clients": [
            {
                "id": "directory-client",
                "scopes": ["registry:directory:write"],
                "claims": {
                    "registry_actor_kind": "service",
                    "registry_principal": "synthetic-directory-editor",
                    "registry_purpose": "directory-administration",
                    "jurisdiction": "zone-a",
                },
            },
            {
                "id": "foreign-directory-client",
                "scopes": ["registry:directory:write"],
                "claims": {
                    "registry_actor_kind": "service",
                    "registry_principal": "synthetic-foreign-editor",
                    "registry_purpose": "directory-administration",
                    "jurisdiction": "zone-b",
                },
            },
        ],
    },
    "casework": {
        "audience": "urn:example:casework",
        "scopes": ["casework:request", "casework:staff"],
        "clients": [
            {
                "id": "casework-client",
                "scopes": ["casework:request", "casework:staff"],
                "claims": {"registry_actor_kind": "service"},
            }
        ],
    },
    "messaging": {
        "audience": "urn:example:messaging",
        "scopes": ["messaging:send"],
        "clients": [
            {
                "id": "case-system",
                "scopes": ["messaging:send"],
                "claims": {"registry_actor_kind": "service"},
            }
        ],
    },
    "scheduling": {
        "audience": "urn:example:scheduling",
        "scopes": ["scheduling:read"],
        "clients": [
            {
                "id": "scheduling-booking-agent",
                "scopes": ["scheduling:read"],
                "claims": {"registry_actor_kind": "service"},
            }
        ],
    },
    "documents": {
        "audience": "urn:example:documents",
        "scopes": ["documents:custody", "documents:staff"],
        "clients": [
            {
                "id": "civil-registry-app",
                "scopes": ["documents:custody"],
                "claims": {"registry_actor_kind": "service"},
            },
            {
                "id": "case-portal",
                "scopes": ["documents:staff"],
                "claims": {"registry_actor_kind": "service"},
            },
        ],
    },
    "coordinator": {
        "audience": "urn:example:coordinator",
        "scopes": ["coordinator:start"],
        "clients": [
            {
                "id": "coordinator-producer",
                "scopes": ["coordinator:start"],
                "claims": {"registry_actor_kind": "service"},
            }
        ],
    },
    "adapter": {
        "audience": "urn:example:adapter",
        "scopes": ["records:write"],
        "clients": [
            {
                "id": "registry-adapter-example-client",
                "scopes": ["records:write"],
                "claims": {"registry_actor_kind": "service"},
            }
        ],
    },
    "evidence": {
        "audience": "urn:example:audience:local-evidence",
        "scopes": ["evidence:request"],
        "clients": [
            {
                "id": "evidence-client",
                "scopes": ["evidence:request"],
                "claims": {
                    "registry_actor_kind": "service",
                    "evidence_audience": "urn:example:audience:local-evidence",
                    "evidence_tags": ["local-service"],
                },
            }
        ],
    },
    "render": {
        "audience": "urn:example:render",
        "scopes": ["render:render"],
        "clients": [
            {
                "id": "portal",
                "scopes": ["render:render"],
                "claims": {"registry_actor_kind": "service"},
            }
        ],
    },
}

clients = [
    {
        "id": "wrong-audience-client",
        "scopes": ["wrong:scope"],
        "claims": {"registry_actor_kind": "service"},
    }
]
resources = []
client_resources = {}

for product in products:
    spec = product_specs[product]
    resources.append({"audience": spec["audience"], "scopes": spec["scopes"]})
    for client in spec["clients"]:
        clients.append(client)
        client_resources[client["id"]] = spec["audience"]

registration = {
    "clients": clients,
    "issuer": {
        "resources": resources,
        "clientResources": client_resources,
    },
}
output.parent.mkdir(parents=True, exist_ok=True)
fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    json.dump(registration, handle, indent=2)
    handle.write("\n")
os.chmod(output, 0o600)
PY
}

# start_thunderid_session TAG REGISTRATION DEFAULT_RESOURCE: start one pinned
# ThunderID session via journey-issuer, verify its discovery + RS256 JWKS, and
# set TID_ROOT, TID_REGISTRATION, TID_PORT, TID_ISSUER and ACTIVE_ISSUER.
start_thunderid_session() {
	local tag=$1 registration=$2 default_resource=$3 session_id port root
	mkdir -p -- "$JOURNEY_OUT/work/.thunderid"
	chmod 0700 -- "$JOURNEY_OUT/work/.thunderid"
	free_port port
	session_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
	root=$JOURNEY_OUT/work/.thunderid/${tag}-${session_id}
	THUNDERID_SESSIONS+=("$root")
	THUNDERID_SESSION_IDS+=("journey-issuer-$session_id")
	"$JOURNEY_ISSUER_BIN" start "$root" "$registration" "$session_id" "$port" "$default_resource" ||
		journey_harness_failure "journey-issuer failed to start ThunderID session $tag on port $port"
	TID_ROOT=$root
	TID_REGISTRATION=$registration
	TID_PORT=$port
	TID_ISSUER=http://127.0.0.1:$port
	ACTIVE_ISSUER=$TID_ISSUER
	verify_thunderid_discovery_and_jwks "$TID_ISSUER"
}

# thunderid_fetch_token ROOT REGISTRATION CLIENT VARIABLE [RESOURCE]: mint one
# real token through journey-issuer into VARIABLE, register it as a secret, and
# delete the temporary header file immediately.
thunderid_fetch_token() {
	local _tid_root=$1 _tid_reg=$2 _tid_client=$3 _tid_var=$4 _tid_resource=${5:-}
	local _tid_file _tid_line _tid_token
	TID_TOKEN_SEQ=$((TID_TOKEN_SEQ + 1))
	_tid_file=$SECRETS/.tid-token-$TID_TOKEN_SEQ
	if [[ -n "$_tid_resource" ]]; then
		"$JOURNEY_ISSUER_BIN" token "$_tid_root" "$_tid_reg" "$_tid_client" "$_tid_file" "$_tid_resource" ||
			journey_harness_failure "ThunderID refused token for $_tid_client ($_tid_resource)"
	else
		"$JOURNEY_ISSUER_BIN" token "$_tid_root" "$_tid_reg" "$_tid_client" "$_tid_file" ||
			journey_harness_failure "ThunderID refused token for $_tid_client"
	fi
	IFS= read -r _tid_line <"$_tid_file" ||
		journey_harness_failure "cannot read ThunderID header file for $_tid_client"
	rm -- "$_tid_file" ||
		journey_harness_failure "cannot remove temporary ThunderID header file $_tid_file"
	_tid_token=${_tid_line#Authorization: Bearer }
	[[ "$_tid_token" != "$_tid_line" && -n "$_tid_token" ]] ||
		journey_harness_failure "ThunderID header file for $_tid_client carried no Bearer token"
	printf -v "$_tid_var" '%s' "$_tid_token"
	journey_secret_register "tid-token-$TID_TOKEN_SEQ" "$_tid_var"
}

# token_verify_header TOKEN_VARIABLE ALG TYP: assert the JWT header's alg and typ.
token_verify_header() {
	local variable=$1
	shift
	printf '%s' "${!variable}" | perl -MMIME::Base64 -MJSON::PP -e '
		local $/; my $token = <STDIN>;
		my $header_b64 = (split /\./, $token)[0] // "";
		$header_b64 =~ tr{-_}{+/};
		$header_b64 .= "=" x ((4 - length($header_b64) % 4) % 4);
		my $header = decode_json(decode_base64($header_b64));
		my ($alg, $typ) = @ARGV;
		exit 1 unless ($header->{alg} // "") eq $alg;
		exit 1 unless ($header->{typ} // "") eq $typ;
		exit 0;' "$@"
}

# token_has_scalar_audience TOKEN_VARIABLE AUDIENCE: assert aud is a JSON string
# scalar equal to AUDIENCE. Rejects arrays (including single-element arrays),
# numbers, booleans, objects, and null.
token_has_scalar_audience() {
	local variable=$1 audience=$2
	printf '%s' "${!variable}" | perl -MMIME::Base64 -e '
		local $/; my $token = <STDIN>;
		my $payload = (split /\./, $token)[1] // "";
		$payload =~ tr{-_}{+/};
		$payload .= "=" x ((4 - length($payload) % 4) % 4);
		print decode_base64($payload);' |
		jq -e --arg audience "$audience" '(.aud | type) == "string" and .aud == $audience' >/dev/null
}

# token_subject TOKEN_VARIABLE OUT_VARIABLE: read the JWT sub claim without logging.
token_subject() {
	local _ts_token_var=$1 _ts_out_var=$2 _ts_sub
	_ts_sub=$(printf '%s' "${!_ts_token_var}" | perl -MMIME::Base64 -MJSON::PP -e '
		local $/; my $token = <STDIN>;
		my $payload = (split /\./, $token)[1] // "";
		$payload =~ tr{-_}{+/};
		$payload .= "=" x ((4 - length($payload) % 4) % 4);
		my $claims = decode_json(decode_base64($payload));
		print $claims->{sub} // "";') ||
		journey_harness_failure "cannot read sub from token"
	[[ -n "$_ts_sub" ]] || journey_harness_failure "token has no sub claim"
	printf -v "$_ts_out_var" '%s' "$_ts_sub"
}

# ---------------------------------------------------------------------------
# Recipes: what each product's reader uses

# recipe PRODUCT: sets TOOL (the product's tool), SERVER (its runtime binary),
# CLIENT, AUDIENCE and SCOPE (the reader's provider), READY_PATH, CALL_METHOD
# and CALL_PATH (the first authenticated request) and CLAIMS (claims beyond the
# OIDC core the product reads from a service token).
recipe() {
	local product=$1
	SERVER=$(field "$product" binary)
	CLAIMS=''
	READY_PATH=/ready
	CALL_METHOD=GET
	case "$product" in
	breg)
		TOOL=bregctl CLIENT=directory-client AUDIENCE=urn:breg:local-directory SCOPE=registry:directory:write
		CALL_PATH=/v1/records/contacts CLAIMS='registry_principal registry_purpose'
		;;
	casework)
		TOOL=caseworkctl CLIENT=casework-client AUDIENCE=urn:example:casework SCOPE=casework:request
		CALL_PATH='/v1/review-policies?accessProfile=requester'
		;;
	messaging)
		TOOL=messagingctl CLIENT=case-system AUDIENCE=urn:example:messaging SCOPE=messaging:send
		CALL_METHOD=POST CALL_PATH=/v1/messages
		;;
	scheduling)
		TOOL=schedulingctl CLIENT=scheduling-booking-agent AUDIENCE=urn:example:scheduling SCOPE=scheduling:read
		CALL_PATH=/v1/locations CLAIMS=registry_actor_kind
		;;
	documents)
		TOOL=documentsctl CLIENT=civil-registry-app AUDIENCE=urn:example:documents SCOPE=documents:custody
		CALL_PATH=/v1/document-policies
		;;
	coordinator)
		TOOL=coordinatorctl CLIENT=coordinator-producer AUDIENCE=urn:example:coordinator SCOPE=coordinator:start
		CALL_PATH=/v1/workflows/coordinator
		;;
	adapter)
		TOOL=adapterctl CLIENT=registry-adapter-example-client
		CALL_METHOD=POST CALL_PATH=/v1/records/person
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			AUDIENCE=urn:example:adapter SCOPE=records:write
		else
			AUDIENCE=registry-adapter-example SCOPE=records.write
		fi
		;;
	evidence)
		TOOL=evidencectl CLIENT=evidence-client AUDIENCE=urn:example:audience:local-evidence SCOPE=evidence:request
		CALL_PATH=/v1/evidence-definitions CLAIMS='evidence_audience evidence_tags'
		;;
	render)
		TOOL=registry-render CLIENT=portal AUDIENCE=urn:example:render SCOPE=render:render
		CALL_METHOD=POST CALL_PATH=/v1/render/letter
		;;
	*) journey_harness_failure "no recipe is written for product $product; add one to recipe in own-provider.sh" ;;
	esac
	journey_bin "$TOOL" TOOL_BIN
	journey_bin "$SERVER" SERVER_BIN
}

# ---------------------------------------------------------------------------
# Outcomes

# The open cell's product, its folders and its runtime file, and whether the
# cell has stopped.
CELL=''
CELL_OVER=0
WORK=''
PROJECT=''
RUNTIME_FILE=''
PORT=''
METRICS_PORT=''
ACCESS_TOKEN=''
MIGRATION_URL_FILE=''
RUNTIME_URL_FILE=''
SERVER_LOG_OUT=''
SERVER_LOG_ERR=''

# harness_places_secrets PRODUCT: the harness puts the product's secret files in
# secrets/. Evidence's init generates its own local keys beside the project and
# its target names them there, so they are left where init put them.
harness_places_secrets() {
	[[ "$1" != evidence ]]
}

# diagnostic_code FILE...: the code a product printed in any FILE: the code
# nested in the first diagnostic's message as error[code], else that
# diagnostic's code, else a JSON error code, else a human error[code] line,
# else an error[code] after a binary's own `name: ...:` prefix.
diagnostic_code() {
	local file code=''
	for file in "$@"; do
		[[ -s "$file" ]] || continue
		code=$(jq -r '(first(.diagnostics[]?)
			| ((.message // "") | [match("error\\[([a-z0-9._-]+)\\]").captures[0].string] | first) // .code)
			// .error.code // empty' "$file" 2>/dev/null) || code=''
		if [[ -z "$code" ]]; then
			code=$(perl -ne 'if (/^error\[([a-z0-9._-]+)\]/) { print $1; last }' "$file")
		fi
		if [[ -z "$code" ]]; then
			code=$(perl -ne 'if (/^[a-z][a-z0-9-]*: (?:[^:\n]+: )?error\[([a-z0-9._-]+)\]/) { print $1; last }' "$file")
		fi
		[[ -z "$code" ]] || break
	done
	printf '%s' "$code"
}

# stop_with_product_code STEP FILE...: the cell stops at STEP with the code the
# product printed. A refusal that prints no code is a harness failure: the
# journey would otherwise invent one.
stop_with_product_code() {
	local step=$1 code
	shift
	code=$(diagnostic_code "$@")
	[[ -n "$code" ]] || journey_harness_failure "step $step of $CELL failed and printed no diagnostic code; see $*"
	[[ "$code" =~ ^[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*)*$ ]] ||
		journey_harness_failure "step $step of $CELL printed the code '$code', which no table code form can hold; see $*"
	journey_fail "$step" "product.$code"
	CELL_OVER=1
}

# reader_command STEP [STEP OPTIONS] -- COMMAND...: one command of STEP. A
# refusal stops the cell with the product's code.
reader_command() {
	local step=$1 status=0
	shift
	journey_step "$step" "$@" || status=$?
	if [[ $status -ne 0 ]]; then
		stop_with_product_code "$step" "$JOURNEY_STEP_STDOUT" "$JOURNEY_STEP_STDERR"
	fi
}

# mentions_tls FILE...: the output names TLS, SSL or a certificate.
mentions_tls() {
	perl -e '
		local $/;
		for my $path (@ARGV) {
			open my $fh, "<", $path or next;
			my $text = <$fh>;
			exit 0 if defined $text && $text =~ /\b(?:tls|ssl|sslmode)\b|certificate/i;
		}
		exit 1;' "$@"
}

# unrecognized_subcommand FILE...: the tool has no such command, in clap's
# words or in a tool's own usage diagnostic.
unrecognized_subcommand() {
	perl -e '
		local $/;
		for my $path (@ARGV) {
			open my $fh, "<", $path or next;
			my $text = <$fh>;
			exit 0 if defined $text && $text =~ /unrecognized (?:sub)?command/;
		}
		exit 1;' "$@"
}

# ---------------------------------------------------------------------------
# The steps

# Bind the standalone producer to the issuer and subject this run provisions.
bind_casework_producer() {
	local path=$1 issuer=$2 subject=$3 starter_issuer=https://identity.casework.example.test
	if ! grep -Fxq "    issuer: $starter_issuer" "$path"; then
		starter_issuer=http://127.0.0.1:8093
	fi
	edit "$path" "    issuer: $starter_issuer" "    issuer: $issuer" issuer-url
	edit "$path" "    subject: b75315b2-5854-70f3-8867-511dd771a6da" "    subject: $subject"
}

# prepare: the product's starter, its package and its runtime file, with the
# paths and ports of this machine.
step_prepare() {
	local product=$1 package=$WORK/package digest workflow block starter_deployment
	case "$product" in
	breg)
		reader_command prepare --concepts project -- "$TOOL_BIN" init "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		RUNTIME_FILE=$PROJECT/runtime.yaml
		reader_command prepare --concepts runtime-file --typed "cp runtime.example.yaml runtime.yaml" -- \
			copy_file "$PROJECT/runtime.example.yaml" "$RUNTIME_FILE"
		[[ $CELL_OVER -eq 0 ]] || return 0
		edit "$RUNTIME_FILE" "  bind: 127.0.0.1:8080" "  bind: 127.0.0.1:$PORT" listener-bind
		edit "$RUNTIME_FILE" "    root: /var/lib/breg/secrets" "    root: $SECRETS" secret-file
		edit "$RUNTIME_FILE" "  root: /var/lib/breg/package" "  root: $WORK/build/package" package
		edit "$RUNTIME_FILE" "  path: /var/log/breg/audit.jsonl" "  path: $WORK/audit.jsonl"
		free_port BREG_HOOK_PORT
		local hook_decl hook_dest
		hook_decl=$(printf '    hooks:\n      - id: contact-created\n        phase: after\n        trigger: created\n        projection: [name, email, jurisdiction]\n        handler: {type: url, destinationId: contact-sink}')
		edit "$PROJECT/registry.yaml" $'\nactions:\n' $'\n'"$hook_decl"$'\n\nactions:\n'
		hook_dest=$(printf 'destinations:\n  hooks:\n    contact-sink:\n      origin: http://127.0.0.1:%s\n      path: /events\n      networkProfile: loopback-http\n      dnsFamily: dual-stack-strict\n      allowedPrivateCidrs: []\n      hmacSha256KeyRef: secret:file/contact-sink-hmac\n      classificationCeiling: internal\n      deliveryCeilings:\n        attemptTimeoutMilliseconds: 2000\n        maximumAttempts: 5\n' "$BREG_HOOK_PORT")
		journey_write_file "$RUNTIME_FILE" --append < <(printf '\n%s' "$hook_dest")
		;;
	casework)
		reader_command prepare --concepts project -- "$TOOL_BIN" init "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		bind_casework_producer "$PROJECT/casework.yaml" "$ACTIVE_ISSUER" "$CASEWORK_SUBJECT"
		reader_command prepare --concepts package -- "$TOOL_BIN" package --output "$PROJECT/.casework/package" "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		RUNTIME_FILE=$PROJECT/runtime.yaml
		reader_command prepare --concepts runtime-file --typed "cp runtime.example.yaml runtime.yaml" -- \
			copy_file "$PROJECT/runtime.example.yaml" "$RUNTIME_FILE"
		[[ $CELL_OVER -eq 0 ]] || return 0
		edit "$RUNTIME_FILE" "  bind: 127.0.0.1:8100" "  bind: 127.0.0.1:$PORT" listener-bind
		harness_edit "$RUNTIME_FILE" "    root: $PROJECT/secrets" "    root: $SECRETS"
		;;
	messaging | scheduling | documents)
		if [[ "$product" == scheduling ]]; then
			reader_command prepare --concepts project -- "$TOOL_BIN" init --template standalone-exact-time "$PROJECT"
		else
			reader_command prepare --concepts project -- "$TOOL_BIN" init "$PROJECT"
		fi
		[[ $CELL_OVER -eq 0 ]] || return 0
		if [[ "$product" == documents ]]; then
			local hooks
			hooks=$(sed -n '/^hooks:/,$p' "$JOURNEY_ROOT/products/documents/examples/starter/documents.yaml")
			[[ -n "$hooks" ]] || journey_harness_failure "the Documents starter has no observer policy"
			edit "$PROJECT/documents.yaml" $'\ndocumentPolicies:\n' $'\n'"$hooks"$'\n\ndocumentPolicies:\n'
		fi
		reader_command prepare --concepts package -- "$TOOL_BIN" package --output "$package" "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		RUNTIME_FILE=$PROJECT/runtime.yaml
		reader_command prepare --concepts runtime-file --typed "cp runtime.example.yaml runtime.yaml" -- \
			copy_file "$PROJECT/runtime.example.yaml" "$RUNTIME_FILE"
		[[ $CELL_OVER -eq 0 ]] || return 0
		local api metrics
		case "$product" in
		messaging) api=8107 metrics=9107 ;;
		scheduling) api=8105 metrics=9105 ;;
		documents) api=8116 metrics=9116 ;;
		esac
		edit "$RUNTIME_FILE" "  root: /srv/registry-$product/package" "  root: $package" package
		edit "$RUNTIME_FILE" "  bind: 127.0.0.1:$api" "  bind: 127.0.0.1:$PORT" listener-bind
		edit "$RUNTIME_FILE" "  bind: 127.0.0.1:$metrics" "  bind: 127.0.0.1:$METRICS_PORT"
		edit "$RUNTIME_FILE" "    root: /run/secrets/registry-$product" "    root: $SECRETS" secret-file
		edit "$RUNTIME_FILE" "  path: /var/lib/registry-$product/audit.ndjson" "  path: $WORK/audit.ndjson"
		if [[ "$product" == documents ]]; then
			# The starter's listener is the production one, which refuses a
			# loopback HTTP issuer; local development is development-loopback.
			edit "$RUNTIME_FILE" "  tlsTermination: operator-controlled-upstream" "  tlsTermination: development-loopback" \
				tls-termination,posture
			free_port DOCUMENTS_RECEIVER_PORT
			edit "$RUNTIME_FILE" "  url: https://scanner.example.test/v1/verify" \
				"  url: http://127.0.0.1:$DOCUMENTS_RECEIVER_PORT/verify"
			local destination
			destination=$(printf 'destinations:\n  hooks:\n    owning-system-events:\n      url: http://127.0.0.1:%s/document-events\n      hmacSha256KeyRef: secret:file/owning-system-events-hmac' "$DOCUMENTS_RECEIVER_PORT")
			edit "$RUNTIME_FILE" $'\nretention:\n' $'\n'"$destination"$'\nretention:\n'
		fi
		;;
	coordinator)
		reader_command prepare --concepts project -- "$TOOL_BIN" init "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		reader_command prepare --concepts package -- "$TOOL_BIN" --format json package "$PROJECT" --output "$package"
		[[ $CELL_OVER -eq 0 ]] || return 0
		digest=$(jq -er '.packageDigest' "$JOURNEY_STEP_STDOUT") ||
			journey_harness_failure "the coordinatorctl package report names no packageDigest; see $JOURNEY_STEP_STDOUT"
		workflow=$(perl -ne 'if (/^  id: (\S+)/) { print $1; last }' "$PROJECT/workflow.yaml")
		[[ -n "$workflow" ]] || journey_harness_failure "cannot read the workflow id from $PROJECT/workflow.yaml"
		RUNTIME_FILE=$PROJECT/runtime.yaml
		harness_edit "$RUNTIME_FILE" "    root: $PROJECT/.coordinator/secrets" "    root: $SECRETS"
		edit "$RUNTIME_FILE" "  runtimeUrlRef: secret:env/COORDINATOR_TEST_DATABASE_URL" \
			"  runtimeUrlRef: secret:file/runtime-database-url" database-url,secret-file
		edit "$RUNTIME_FILE" "  migrationUrlRef: secret:env/COORDINATOR_TEST_DATABASE_URL" \
			"  migrationUrlRef: secret:file/migration-database-url"
		block=$(fill_template "$PROJECTS_DIR/coordinator/deployment.yaml" \
			"PACKAGE=$package" "DIGEST=$digest" "PORT=$PORT" "SUBJECT=$COORDINATOR_SUBJECT" \
			"WORKFLOW=$workflow" "WORK=$WORK")
		starter_deployment=$(perl -0777 -ne '
			my @blocks = /^(deployment:\n(?:^ +[^\n]*\n)+)/mg;
			die "expected exactly one starter deployment block\n" unless @blocks == 1;
			print $blocks[0];' -- "$RUNTIME_FILE") ||
			journey_harness_failure "cannot locate the Coordinator starter deployment"
		edit "$RUNTIME_FILE" "$starter_deployment" "$block" \
			package,listener-bind,tls-termination,audience,scope-claim,access-profile,required-scopes,database-role
		;;
	adapter)
		local example=$JOURNEY_ROOT/products/adapter/examples/facade-recovery
		reader_command prepare --concepts project --typed "cp products/adapter/examples/facade-recovery/*.yaml $PROJECT" -- \
			copy_files "$PROJECT" "$example/project.yaml" "$example/pack.yaml" "$example/fixture.yaml" "$example/runtime.example.yaml"
		[[ $CELL_OVER -eq 0 ]] || return 0
		RUNTIME_FILE=$PROJECT/runtime.yaml
		reader_command prepare --concepts runtime-file --typed "cp runtime.example.yaml runtime.yaml" -- \
			copy_file "$PROJECT/runtime.example.yaml" "$RUNTIME_FILE"
		[[ $CELL_OVER -eq 0 ]] || return 0
		edit "$RUNTIME_FILE" "  bind: 127.0.0.1:8080" "  bind: 127.0.0.1:$PORT" listener-bind
		free_port ADAPTER_SOURCE_PORT
		edit "$RUNTIME_FILE" "    baseUrl: https://reference.example.invalid" "    baseUrl: http://127.0.0.1:$ADAPTER_SOURCE_PORT"
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			edit "$PROJECT/project.yaml" "    scopes: [records.write]" "    scopes: [records:write]" scopes
			edit "$RUNTIME_FILE" "      audience: registry-adapter-example" "      audience: $AUDIENCE" audience
		fi
		harness_edit "$RUNTIME_FILE" $'\nendpoints:\n' $'\nsecretProviders:\n  file:\n    root: '"$SECRETS"$'\nendpoints:\n'
		harness_edit "$RUNTIME_FILE" secret:env/REFERENCE_USERNAME secret:file/reference-username
		harness_edit "$RUNTIME_FILE" secret:env/REFERENCE_PASSWORD secret:file/reference-password
		harness_edit "$RUNTIME_FILE" secret:env/ADAPTER_DB_RUNTIME secret:file/runtime-database-url
		harness_edit "$RUNTIME_FILE" secret:env/ADAPTER_DB_MIGRATION secret:file/migration-database-url
		harness_edit "$RUNTIME_FILE" secret:env/ADAPTER_AUDIT_HASH_KEY secret:file/audit-hash-key
		# The audit writer creates the missing owner-only directory itself.
		edit "$RUNTIME_FILE" "  path: /var/lib/registry-adapter/audit/audit.jsonl" "  path: $WORK/audit/audit.jsonl"
		;;
	evidence)
		PRODUCT_KEY_DIRS+=("$PROJECT/.generated/secrets")
		reader_command prepare --concepts project -- "$TOOL_BIN" init --profile local --transport sqlite-extract "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		RUNTIME_FILE=$PROJECT/local-target.yaml
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			mkdir -p -- "$PROJECT/extracts"
			python3 - "$PROJECT/extracts/record-status.sqlite" <<'PY'
from datetime import datetime, timezone
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
conn.execute("CREATE TABLE evidence_extract (published_at TEXT NOT NULL, publisher TEXT NOT NULL, extract_id TEXT NOT NULL)")
conn.execute("INSERT INTO evidence_extract (published_at, publisher, extract_id) VALUES (?, 'journey-fixture', 'extract-1')", (now,))
conn.execute("CREATE TABLE records (record_id INTEGER PRIMARY KEY, reference TEXT NOT NULL, qualifying_record_count INTEGER NOT NULL)")
conn.execute("INSERT INTO records (record_id, reference, qualifying_record_count) VALUES (1, 'rec-1', 1)")
conn.commit()
conn.close()
PY
			seal_directory "$PROJECT/extracts"
			edit "$RUNTIME_FILE" "  root: .generated/package" "  root: $WORK/installed-package" package
			edit "$RUNTIME_FILE" "  publicOrigin: http://127.0.0.1:8080" "  publicOrigin: http://127.0.0.1:$PORT"
			edit "$RUNTIME_FILE" "  bind: 127.0.0.1:8080" "  bind: 127.0.0.1:$PORT" listener-bind
			edit "$RUNTIME_FILE" "        maximumTokenLifetimeSeconds: 300" "        maximumTokenLifetimeSeconds: 3600"
		fi
		;;
	render)
		reader_command prepare --concepts project -- "$TOOL_BIN" init "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		reader_command prepare --concepts package -- "$TOOL_BIN" package --bundle "$PROJECT" --output "$package"
		[[ $CELL_OVER -eq 0 ]] || return 0
		RUNTIME_FILE=$WORK/runtime.yaml
		journey_write_file "$RUNTIME_FILE" --concepts runtime-file,listener-bind,package,audience,allowed-clients < <(
			fill_template "$PROJECTS_DIR/render/runtime.yaml" "PORT=$PORT" "WORK=$WORK"
		)
		;;
	esac
	if [[ "$(field "$product" usesPostgres)" == true ]]; then
		edit "$RUNTIME_FILE" $'\ndatabase:\n' $'\ndatabase:\n  transport: loopback-plaintext\n' database-tls
	fi
	if harness_places_secrets "$product"; then
		prefix_secret_references "$product" "$RUNTIME_FILE"
	fi
	journey_pass prepare
}

# Point the starter's issuer entry at Keycloak and apply its token type,
# scope claim and declared caller kind. Keep the starter's client list or
# package rule. Evidence's local starter writes unrestricted, which gives way
# to an explicit client list.
write_keycloak_recipe() {
	local issuer=$1 entry recipe
	entry=$(perl -0777 -ne '
		BEGIN { $issuer = shift @ARGV; }
		my @entries = /^( *)issuers:\n\1  [\w-]+:\n((?:^\1    [^\n]*\n)+)/mg;
		my @matching = grep { /^ +issuer: \Q$issuer\E$/m } @entries;
		die "expected one issuer entry\n" unless @matching == 1;
		print $matching[0];' -- "$issuer" "$RUNTIME_FILE") ||
		journey_harness_failure "cannot find the issuer entry for $CELL"
	recipe=$(printf '%s\n' "$entry" | perl -0777 -pe '
		BEGIN { ($client, $issuer, $product) = splice @ARGV, 0, 3; }
		my ($indent) = /^( +)issuer:/m or die "missing issuer indentation\n";
		s/^\Q$indent\Eissuer:[^\n]*/${indent}issuer: $issuer/m;
		s/^\Q$indent\E(?:accessTokenType|scopeClaim):[^\n]*\n//mg;
		s/\n$/\n${indent}accessTokenType: JWT\n${indent}scopeClaim: scope\n/;
		s/^\Q$indent\EallowedClients: unrestricted\n//m;
		$_ .= "${indent}allowedClients: [$client]\n" unless /^\Q$indent\EallowedClients:/m;
		$_ .= "${indent}clientActorKinds:\n$indent  $client: service\n";
		$_ .= "$indent  case-portal: service\n" if $product eq "documents";' -- "$CLIENT" "$KC_ISSUER" "$CELL") ||
		journey_harness_failure "cannot write the stock Keycloak recipe for $CELL"
	edit "$RUNTIME_FILE" "$entry" "$recipe" issuer-url,token-type,scope-claim,allowed-clients,registry-actor-kind
}

# Point the starter's issuer entry at ThunderID (at+jwt, scope claim, explicit
# allowedClients, no clientActorKinds fallback because ThunderID emits
# registry_actor_kind directly). Refuses closed if the entry or audience is
# missing.
write_thunderid_recipe() {
	local issuer=$1 entry recipe
	entry=$(perl -0777 -ne '
		BEGIN { $issuer = shift @ARGV; }
		my @entries = /^( *)issuers:\n\1  [\w-]+:\n((?:^\1    [^\n]*\n)+)/mg;
		my @matching = grep { /^ +issuer: \Q$issuer\E$/m } @entries;
		die "expected one issuer entry\n" unless @matching == 1;
		print $matching[0];' -- "$issuer" "$RUNTIME_FILE") ||
		journey_harness_failure "cannot find the issuer entry for $CELL"
	recipe=$(printf '%s\n' "$entry" | perl -0777 -pe '
		BEGIN { ($client, $issuer, $product) = splice @ARGV, 0, 3; }
		my ($indent) = /^( +)issuer:/m or die "missing issuer indentation\n";
		/^\Q$indent\Eaudience:\s*\S+/m or die "issuer entry is missing a non-empty audience\n";
		s/^\Q$indent\Eissuer:[^\n]*/${indent}issuer: $issuer/m;
		s/^\Q$indent\E(?:accessTokenType|scopeClaim):[^\n]*\n//mg;
		s/\n$/\n${indent}accessTokenType: at+jwt\n${indent}scopeClaim: scope\n/;
		s/^\Q$indent\EallowedClients: unrestricted\n//m;
		$_ .= "${indent}allowedClients: [$client]\n" unless /^\Q$indent\EallowedClients:/m;' -- "$CLIENT" "$TID_ISSUER" "$CELL") ||
		journey_harness_failure "cannot write the stock ThunderID recipe for $CELL"
	edit "$RUNTIME_FILE" "$entry" "$recipe" issuer-url,token-type,scope-claim,allowed-clients
}

# seal_directory DIR: make DIR and its contents read-only (0555 dirs / 0444 files)
# and register DIR to be unsealed at cleanup.
seal_directory() {
	local dir=$1
	SEALED_DIRS+=("$dir")
	python3 -c '
import os, sys
root = sys.argv[1]
for current, dirs, files in os.walk(root, topdown=False):
    for name in files:
        os.chmod(os.path.join(current, name), 0o444)
    os.chmod(current, 0o555)
' "$dir" || journey_harness_failure "cannot seal directory $dir"
}

# assert_evidence_production_refuses LABEL -- COMMAND...: run COMMAND under
# default production posture and succeed only when it exits non-zero with an
# evidence.posture.* diagnostic code.
assert_evidence_production_refuses() {
	local label=$1 out_file=$WORK/.evidence-prod-out err_file=$WORK/.evidence-prod-err
	local status=0 code=''
	shift 2
	"$@" >"$out_file" 2>"$err_file" || status=$?
	if [[ $status -eq 0 ]]; then
		printf '%s unexpectedly succeeded without --posture development\n' "$label" >&2
		rm -f -- "$out_file" "$err_file"
		return 1
	fi
	code=$(diagnostic_code "$out_file" "$err_file")
	rm -f -- "$out_file" "$err_file"
	if [[ "$code" != evidence.posture.* ]]; then
		printf '%s refused with unexpected code %s instead of evidence.posture.*\n' "$label" "${code:-none}" >&2
		return 1
	fi
	printf '%s refused under default production posture with %s\n' "$label" "$code"
}

# issuer: point the runtime file at the reader's own provider, then the
# product's offline check.
step_issuer() {
	local product=$1 issuer
	journey_count identity-provider-changes 3
	case "$product" in
	breg) issuer=https://issuer.example.com ;;
	casework) issuer=https://identity.example.test ;;
	adapter) issuer=https://issuer.example.invalid ;;
	evidence) issuer=http://127.0.0.1:8081 ;;
	*) issuer=https://identity.example.test/realms/registry ;;
	esac
	if [[ "$ISSUER_KIND" == thunderid ]]; then
		write_thunderid_recipe "$issuer"
	else
		write_keycloak_recipe "$issuer"
	fi
	case "$product" in
	breg)
		edit "$RUNTIME_FILE" "        allowedAlgorithm: EdDSA" "        allowedAlgorithm: RS256"
		edit "$RUNTIME_FILE" "        allowedClients: [directory-client]" \
			"        allowedClients: [directory-client, foreign-directory-client]"
		if [[ "$ISSUER_KIND" == keycloak ]]; then
			journey_count identity-provider-changes "$((10 + BREG_SCOPE_UNLINKS))"
		fi
		reader_command issuer -- "$TOOL_BIN" --format json check "$PROJECT" --runtime-config "$RUNTIME_FILE"
		;;
	messaging | documents)
		reader_command issuer -- "$TOOL_BIN" --format json check --runtime-config "$RUNTIME_FILE"
		;;
	casework | scheduling)
		reader_command issuer -- "$TOOL_BIN" --format json check "$PROJECT" --runtime-config "$RUNTIME_FILE"
		;;
	coordinator)
		reader_command issuer -- "$TOOL_BIN" --format json --runtime-config "$RUNTIME_FILE" check "$PROJECT"
		;;
	adapter)
		reader_command issuer -- "$TOOL_BIN" --format json check "$PROJECT/project.yaml" \
			--profile "$JOURNEY_ROOT/products/adapter/profiles/breg-records/profile.yaml" \
			--pack "$PROJECT/pack.yaml" --runtime-config "$RUNTIME_FILE"
		;;
	evidence)
		# The check and package commands resolve their matching runtime as a child.
		local -x EVIDENCE_BIN="$SERVER_BIN"
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			edit "$RUNTIME_FILE" "          uri: http://127.0.0.1:8081/oauth2/jwks" \
				"          uri: $TID_ISSUER/oauth2/jwks" jwks-uri
			edit "$RUNTIME_FILE" "          - ES256" "          - RS256"
			# Prove default production posture still refuses local assurance.
			journey_step issuer --typed '' -- assert_evidence_production_refuses "evidencectl check" -- \
				"$TOOL_BIN" check "$PROJECT" --target "$RUNTIME_FILE" --format json ||
				journey_harness_failure "Evidence production check did not refuse local assurance"
			# Continue under explicit development posture as Evidence's local contract requires.
			reader_command issuer -- "$TOOL_BIN" check "$PROJECT" --target "$RUNTIME_FILE" --posture development --format json
			[[ $CELL_OVER -eq 0 ]] || return 0
			local candidate=$WORK/candidate installed=$WORK/installed-package
			reader_command issuer -- "$TOOL_BIN" package "$PROJECT" \
				--target "$RUNTIME_FILE" --output "$candidate" --posture development --format json
			[[ $CELL_OVER -eq 0 ]] || return 0
			SEALED_DIRS+=("$candidate")
			cp -R "$candidate/bundle" "$installed" ||
				journey_harness_failure "cannot copy Evidence bundle to $installed"
			seal_directory "$installed"
			# Prove runtime default production check also still refuses local posture settings.
			journey_step issuer --typed '' -- assert_evidence_production_refuses "evidence check" -- \
				"$SERVER_BIN" check --runtime-config "$candidate/runtime.yaml" ||
				journey_harness_failure "Evidence runtime production check did not refuse local posture"
			mkdir -p -- "$PROJECT/.generated/audit"
			reader_command issuer -- "$SERVER_BIN" authority activate --posture development \
				--runtime-config "$candidate/runtime.yaml" \
				--document "$candidate/compiled-authority.yaml"
		else
			edit "$RUNTIME_FILE" "          uri: http://127.0.0.1:8081/oauth2/jwks" \
				"          uri: $KC_ISSUER/protocol/openid-connect/certs" jwks-uri
			edit "$RUNTIME_FILE" "          - ES256" "          - RS256"
			reader_command issuer -- "$TOOL_BIN" check "$PROJECT" --target "$RUNTIME_FILE" --format json
		fi
		;;
	render)
		reader_command issuer -- "$TOOL_BIN" check --runtime-config "$RUNTIME_FILE" --format json
		;;
	esac
	[[ $CELL_OVER -eq 0 ]] || return 0
	journey_pass issuer
}

# write_product_secrets PRODUCT: the secret files the runtime file names. The
# two PostgreSQL URLs carry role names, passwords and the database the
# product's provisioning makes; every other reference gets random bytes.
write_product_secrets() {
	# shellcheck disable=SC2034 # url is read by name in write_own_secret
	local product=$1 name password url bytes
	harness_places_secrets "$product" || return 0
	if [[ "$(field "$product" usesPostgres)" == true ]]; then
		journey_secret_new "$product-migration-password" 24
		journey_secret_new "$product-runtime-password" 24
		read_secret "$product-migration-password" password
		url="postgresql://${product}_migration:$password@127.0.0.1:$PG_PORT/$product"
		write_own_secret "$product-migration-database-url" url
		read_secret "$product-runtime-password" password
		# shellcheck disable=SC2034 # read by name in write_own_secret
		url="postgresql://${product}_runtime:$password@127.0.0.1:$PG_PORT/$product"
		write_own_secret "$product-runtime-database-url" url
		MIGRATION_URL_FILE=$SECRETS/$product-migration-database-url
		RUNTIME_URL_FILE=$SECRETS/$product-runtime-database-url
	fi
	while IFS= read -r name; do
		[[ -n "$name" && ! -e "$SECRETS/$name" ]] || continue
		[[ "$name" == "$product-"* ]] ||
			journey_harness_failure "journey script error: the secret reference $name of $product was not renamed"
		bytes=32
		# Coordinator symmetric keys are exactly 32 bytes in a file (16 random
		# bytes written as 32 hexadecimal characters); its signingKeyRef is a
		# private JWK.
		if [[ "$product" == coordinator && "$name" == coordinator-client-key ]]; then
			local jwk jwk_d
			# shellcheck disable=SC2034 # jwk and jwk_d are read by name in write_own_secret and journey_secret_register
			jwk=$(node -e '
				const { privateKey } = require("node:crypto").generateKeyPairSync("ed25519");
				const jwk = privateKey.export({ format: "jwk" });
				process.stdout.write(JSON.stringify({
					kty: jwk.kty, kid: "journey-client", alg: "EdDSA",
					crv: jwk.crv, d: jwk.d, x: jwk.x
				}));
			') || journey_harness_failure "cannot generate Ed25519 JWK for $name"
			jwk_d=$(printf '%s' "$jwk" | jq -r '.d // empty') ||
				journey_harness_failure "cannot extract private key component for $name"
			[[ -n "$jwk_d" ]] || journey_harness_failure "generated Ed25519 JWK for $name has no private key"
			journey_secret_register "$name" jwk
			journey_secret_register "$name-d" jwk_d
			write_own_secret "$name" jwk
			continue
		fi
		if [[ "$product" == coordinator ]]; then
			bytes=16
		fi
		journey_secret_new "$name" "$bytes"
	done < <(secret_references "$RUNTIME_FILE")
}

# Get a client-credentials token into the caller's variable. Keep the token
# response and the client secret out of the step output.
breg_keycloak_token() {
	local client=$1 ref=$2 variable=$3 claims_scope=${4:-} secret_file response issued
	local -a options=()
	[[ -z "$claims_scope" ]] || options=(--data-urlencode "scope=$claims_scope")
	journey_secret_path "$ref" secret_file
	response=$(curl --silent --show-error --fail --max-time 30 \
		--data grant_type=client_credentials --data "client_id=$client" \
		--data-urlencode "client_secret@$secret_file" "${options[@]}" "$KC_ISSUER/protocol/openid-connect/token") ||
		journey_harness_failure "Keycloak refused the BReg client credentials of $client"
	issued=$(jq -er '.access_token | strings | select(length > 0)' <<<"$response") ||
		journey_harness_failure "Keycloak returned no BReg access token for $client"
	printf -v "$variable" '%s' "$issued"
	local label=${variable,,}
	journey_secret_register "$ref-token-${label//_/-}" "$variable"
}

# Check issuer-provided identity and the exact scope before BReg sees a token.
# An empty principal represents an editor token issued without the mapper scope.
breg_keycloak_token_matches() {
	local variable=$1 client=$2 subject=$3 principal=$4 jurisdiction=$5
	printf '%s' "${!variable}" | perl -MMIME::Base64 -e '
		local $/; my $token = <STDIN>;
		my $payload = (split /\./, $token)[1] // "";
		$payload =~ tr{-_}{+/};
		$payload .= "=" x ((4 - length($payload) % 4) % 4);
		print decode_base64($payload);' |
		jq -e --arg issuer "$KC_ISSUER" --arg client "$client" --arg subject "$subject" \
			--arg audience "$AUDIENCE" --arg scope "$SCOPE" --arg principal "$principal" --arg zone "$jurisdiction" '
			{issuer: (.iss == $issuer), client: (.azp == $client), subject: (.sub == $subject),
			 audience: (([.aud] | flatten | index($audience)) != null), scope: (.scope == $scope),
			 profile: (if $principal == "" then
				(has("registry_principal") or has("registry_purpose") or has("jurisdiction") | not)
			 else
				.registry_principal == $principal and .registry_purpose == "directory-administration" and .jurisdiction == $zone
			 end)} as $checks
			| ($checks | to_entries | map(select(.value | not) | .key)) as $mismatches
			| if ($mismatches | length) == 0 then true else
				"Unexpected Keycloak token fields: \($mismatches | join(", ")); issued scope: \(.scope // "<absent>")\n" | halt_error(1)
			  end' >/dev/null
}

# Acquire exact credentials for every step in the unmodified BReg fixture suite.
breg_schema_test_credentials() {
	local credentials_file=$1
	# shellcheck disable=SC2034 # Read by name through token fetch and secret helpers.
	local breg_schema_token='' breg_foreign_schema_token=''
	if [[ "$ISSUER_KIND" == thunderid ]]; then
		thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" "$CLIENT" breg_schema_token "$AUDIENCE"
		thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" foreign-directory-client breg_foreign_schema_token "$AUDIENCE"
	else
		breg_keycloak_token "$CLIENT" client-breg breg_schema_token "$BREG_KEYCLOAK_CLAIM_SCOPE"
		breg_keycloak_token foreign-directory-client client-breg-foreign breg_foreign_schema_token
		breg_keycloak_token_matches breg_schema_token "$CLIENT" "$BREG_EDITOR_SUBJECT" synthetic-directory-editor zone-a ||
			journey_harness_failure "Keycloak did not issue the exact BReg editor claims and scope"
		breg_keycloak_token_matches breg_foreign_schema_token foreign-directory-client "$BREG_FOREIGN_SUBJECT" synthetic-foreign-editor zone-b ||
			journey_harness_failure "Keycloak did not issue the exact BReg foreign editor claims and scope"
	fi
	write_own_secret breg-schema-token breg_schema_token
	write_own_secret breg-foreign-schema-token breg_foreign_schema_token
	perl -MJSON::PP -e '
		my ($path) = @ARGV;
		open my $fh, "<", $path or die "cannot read $path: $!\n";
		my ($journey, $step, @bindings);
		while (my $line = <$fh>) {
			if ($line =~ /^  - id: (\S+)/) {
				$journey = $1;
				$step = undef;
			} elsif (defined $journey && $line =~ /^      - id: (\S+)/) {
				$step = $1;
				push @bindings, {
					journeyId => $journey,
					stepId => $step,
					credential => {
						type => "bearer",
						tokenRef => "secret:file/breg-schema-token",
					},
				};
			} elsif (@bindings && $line =~ /jurisdiction:\s*zone-b/) {
				$bindings[-1]{credential}{tokenRef} = "secret:file/breg-foreign-schema-token";
			}
		}
		die "no journey steps found in $path\n" unless @bindings;
		print JSON::PP->new->utf8->canonical->pretty->encode({
			apiVersion => "id.registrystack.org/formats/breg/schema-test-credentials/v1",
			kind => "BRegSchemaTestCredentials",
			bindings => \@bindings,
		});' "$PROJECT/tests/journeys.yaml" >"$credentials_file" ||
		journey_harness_failure "cannot prepare the BReg schema test credentials"
}

# database_step STEP TYPED -- COMMAND...: a database step and its blockers.
database_step() {
	local step=$1 typed=$2 status=0
	shift 3
	journey_step "$step" --concepts database-url,database-role,secret-file --typed "$typed" -- "$@" || status=$?
	if [[ $status -eq 0 ]]; then
		journey_pass "$step"
		return 0
	fi
	if [[ "$step" == database.provision ]] && unrecognized_subcommand "$JOURNEY_STEP_STDOUT" "$JOURNEY_STEP_STDERR"; then
		# No provisioning command: the reader's way on is the CREATE ROLE,
		# CREATE DATABASE and GRANT statements of the operate page.
		if ! journey_blocker "$step" journey.needs.hand-written-sql sql \
			"$CELL" "$ADMIN_URL_FILE" "$MIGRATION_URL_FILE" "$RUNTIME_URL_FILE"; then
			CELL_OVER=1
		fi
		return 0
	fi
	if mentions_tls "$JOURNEY_STEP_STDOUT" "$JOURNEY_STEP_STDERR"; then
		if ! journey_blocker "$step" journey.needs.certificate certificate "$CELL" "$RUNTIME_FILE"; then
			CELL_OVER=1
			return 0
		fi
		reader_command "$step" --concepts database-tls --typed "$typed" -- "$@"
		return 0
	fi
	stop_with_product_code "$step" "$JOURNEY_STEP_STDOUT" "$JOURNEY_STEP_STDERR"
}

# database.provision and database.connect: the product's roles and database on
# the reader's PostgreSQL, then its schema. A product with no database has no
# command for either step.
step_database() {
	local product=$1
	write_product_secrets "$product"
	if [[ "$(field "$product" usesPostgres)" != true ]]; then
		journey_pass database.provision
		journey_pass database.connect
		return 0
	fi
	# bregctl also creates the policy role of each access profile the project
	# declares, so it reads the project.
	local -a provision=(provision)
	[[ "$product" != breg ]] || provision+=("$PROJECT")
	provision+=(--runtime-config "$RUNTIME_FILE" --admin-url-file "$ADMIN_URL_FILE")
	database_step database.provision "$TOOL ${provision[*]}" -- "$TOOL_BIN" "${provision[@]}"
	[[ $CELL_OVER -eq 0 ]] || return 0
	case "$product" in
	casework | messaging | documents | coordinator)
		database_step database.connect "$TOOL apply --runtime-config $RUNTIME_FILE" -- \
			"$TOOL_BIN" apply --runtime-config "$RUNTIME_FILE" --format json
		;;
	scheduling)
		if [[ "$ISSUER_KIND" == thunderid && -f "$PROJECT/records.yaml" ]]; then
			reader_command database.connect -- "$TOOL_BIN" apply --runtime-config "$RUNTIME_FILE" --format json
			[[ $CELL_OVER -eq 0 ]] || return 0
			database_step database.connect "$TOOL records apply --runtime-config $RUNTIME_FILE $PROJECT/records.yaml" -- \
				"$TOOL_BIN" records apply --runtime-config "$RUNTIME_FILE" "$PROJECT/records.yaml" --format json
		else
			database_step database.connect "$TOOL apply --runtime-config $RUNTIME_FILE" -- \
				"$TOOL_BIN" apply --runtime-config "$RUNTIME_FILE" --format json
		fi
		;;
	breg)
		local credentials=$WORK/schema-test-credentials.json receipt=$WORK/schema-test-receipt.json build=$WORK/build
		breg_schema_test_credentials "$credentials"
		# bregctl test records an initial activation in its target database, so
		# run schema rehearsal against a separate breg_test database while keeping
		# the serving breg database empty for bregctl apply --initial.
		local test_rt=$WORK/test-runtime.yaml test_pkg=$WORK/test-package
		# shellcheck disable=SC2034 # read by name in write_own_secret
		local mig_pw run_pw test_url
		journey_secret_new breg-test-mig-pw 24
		journey_secret_new breg-test-run-pw 24
		read_secret breg-test-mig-pw mig_pw
		read_secret breg-test-run-pw run_pw
		test_url="postgresql://breg_test_migration:$mig_pw@127.0.0.1:$PG_PORT/breg_test"
		write_own_secret breg-test-migration-database-url test_url
		# shellcheck disable=SC2034 # read by name in write_own_secret
		test_url="postgresql://breg_test_runtime:$run_pw@127.0.0.1:$PG_PORT/breg_test"
		write_own_secret breg-test-runtime-database-url test_url
		mkdir -p -- "$test_pkg"
		copy_file "$RUNTIME_FILE" "$test_rt"
		harness_edit "$test_rt" "  databaseId: local-directory-db" "  databaseId: local-directory-test-db"
		harness_edit "$test_rt" "  runtimeUrlRef: secret:file/breg-runtime-database-url" "  runtimeUrlRef: secret:file/breg-test-runtime-database-url"
		harness_edit "$test_rt" "  migrationUrlRef: secret:file/breg-migration-database-url" "  migrationUrlRef: secret:file/breg-test-migration-database-url"
		harness_edit "$test_rt" "    migration: breg_migration" "    migration: breg_test_migration"
		harness_edit "$test_rt" "    runtime: breg_runtime" "    runtime: breg_test_runtime"
		harness_edit "$test_rt" "  root: $build/package" "  root: $test_pkg"
		reader_command database.connect -- "$TOOL_BIN" provision "$PROJECT" --runtime-config "$test_rt" --admin-url-file "$ADMIN_URL_FILE"
		[[ $CELL_OVER -eq 0 ]] || return 0
		reader_command database.connect \
			--typed "$TOOL test $PROJECT --runtime-config $test_rt --credentials $credentials --output $receipt" -- \
			"$TOOL_BIN" --format json test "$PROJECT" --runtime-config "$test_rt" --credentials "$credentials" --output "$receipt"
		[[ $CELL_OVER -eq 0 ]] || return 0
		reader_command database.connect --concepts package \
			--typed "$TOOL package $PROJECT --test-receipt $receipt --output $build" -- \
			"$TOOL_BIN" --format json package "$PROJECT" --test-receipt "$receipt" --output "$build"
		[[ $CELL_OVER -eq 0 ]] || return 0
		database_step database.connect "$TOOL apply --initial --runtime-config $RUNTIME_FILE --package $build/package" -- \
			"$TOOL_BIN" --format json apply --initial --runtime-config "$RUNTIME_FILE" --package "$build/package"
		;;
	adapter)
		# Adapter applies its write custody and idempotency schema at startup.
		journey_unexercised database.connect
		;;
	esac
}

# The command that starts the product's runtime, as the reader types it.
serve_command() {
	local product=$1
	case "$product" in
	breg | coordinator) SERVE_COMMAND=("$SERVER_BIN" --runtime-config "$RUNTIME_FILE") ;;
	casework | messaging | scheduling | documents) SERVE_COMMAND=("$SERVER_BIN" --runtime-config "$RUNTIME_FILE" serve) ;;
	render) SERVE_COMMAND=("$SERVER_BIN" serve --runtime-config "$RUNTIME_FILE") ;;
	adapter)
		SERVE_COMMAND=("$SERVER_BIN" serve --runtime-config "$RUNTIME_FILE"
			--project "$PROJECT"
			--profile "$JOURNEY_ROOT/products/adapter/profiles/breg-records/profile.yaml"
			--pack "$PROJECT/pack.yaml")
		;;
	evidence)
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			SERVE_COMMAND=("$SERVER_BIN" serve --posture development --runtime-config "$WORK/candidate/runtime.yaml")
		else
			journey_harness_failure "no start recipe is written for $product; add one to serve_command in own-provider.sh"
		fi
		;;
	*) journey_harness_failure "no start recipe is written for $product; add one to serve_command in own-provider.sh" ;;
	esac
}

# server_gone: the open cell's server is no longer running.
server_gone() {
	! journey_process_running server
}

# refresh_server_log: bring the saved, redacted log of the open cell's server
# (SERVER_LOG_OUT and SERVER_LOG_ERR, set at start) up to date. A server that
# has exited was saved by lib.sh when it stopped.
refresh_server_log() {
	# shellcheck disable=SC2034 # journey_process_log sets it; only the refresh matters here
	local ignored
	if journey_process_running server; then
		journey_process_log server ignored
	fi
}

# report_server_stderr NAME FILE: print the end of a server's saved, redacted
# stderr, so a run whose output folder is not kept still names the cause.
report_server_stderr() {
	local name=$1 file=$2 state='still running' tail_text
	if [[ -n "${JOURNEY_PROCESS_STATUS:-}" ]]; then
		state="exit $JOURNEY_PROCESS_STATUS"
	fi
	if tail_text=$(tail -c 4096 -- "$file"); then
		printf 'journey: %s stderr tail (%s):\n%s\n' "$name" "$state" "$tail_text" >&2
	else
		printf 'journey: cannot read the stderr of %s\n' "$name" >&2
	fi
}

# start_composed_scheduling RUNTIME_FILE URL: serve the composed Scheduling
# runtime and wait until it is ready.
start_composed_scheduling() {
	local runtime_file=$1 url=$2 server_err
	journey_start hook comp-scheduling --settle 2 -- "$SERVER_BIN" --posture development --runtime-config "$runtime_file" serve || {
		report_server_stderr comp-scheduling "$JOURNEY_STEP_STDERR"
		journey_harness_failure "composed Scheduling failed to start"
	}
	server_err=$JOURNEY_STEP_STDERR
	journey_ready hook comp-scheduling --typed '' --timeout 90 -- \
		curl --silent --show-error --fail --output /dev/null "$url/ready" || {
		if journey_process_running comp-scheduling; then
			journey_process_log comp-scheduling server_err
		fi
		report_server_stderr comp-scheduling "$server_err"
		journey_harness_failure "composed Scheduling did not become ready"
	}
}

# stop_named_after_failure NAME: stop a helper process belonging to CELL if it
# is still running after a step failure.
stop_named_after_failure() {
	local target_name=$1 pid='' product name
	journey_process_running "$target_name" || return 0
	while IFS=$'\t' read -r pid product name; do
		[[ "$product" == "$CELL" && "$name" == "$target_name" ]] && break
		pid=''
	done <"$JOURNEY_OUT/processes.txt"
	[[ -n "$pid" ]] || return 0
	kill -TERM "$pid" 2>/dev/null || true
	if ! journey_poll 15 -- bash -c "! kill -0 '$pid' 2>/dev/null"; then
		kill -KILL "$pid" 2>/dev/null || true
	fi
}

# stop_server_after_failure: a cell that stopped after its server started
# cannot take the stop step, and the next cell needs the port, so the server
# is sent SIGTERM here by the process id lib.sh recorded in processes.txt.
# lib.sh's cleanup then collects its exit status and saves its log.
stop_server_after_failure() {
	local pid='' product name helper
	for helper in adapter-source comp-scheduling comp-casework comp-breg comp-hook-receiver breg-hook-receiver; do
		stop_named_after_failure "$helper"
	done
	journey_process_running server || return 0
	while IFS=$'\t' read -r pid product name; do
		[[ "$product" == "$CELL" && "$name" == server ]] && break
		pid=''
	done <"$JOURNEY_OUT/processes.txt"
	[[ -n "$pid" ]] || journey_harness_failure "processes.txt has no server of $CELL"
	kill -TERM "$pid" || journey_harness_failure "cannot send SIGTERM to the server of $CELL (pid $pid)"
	if ! journey_poll 30 -- server_gone; then
		kill -KILL "$pid" || journey_harness_failure "cannot stop the server of $CELL (pid $pid)"
		journey_poll 10 -- server_gone || journey_harness_failure "the server of $CELL (pid $pid) is still running after SIGKILL"
	fi
}

# start and ready: the product's runtime, until it answers its readiness
# route.
step_start() {
	local product=$1 status=0 ready_url
	serve_command "$product"
	port_is_free "$PORT" || journey_harness_failure "port $PORT is in use; the journey cannot start $product on it"
	if [[ "$product" == adapter ]]; then
		journey_start start adapter-source -- python3 "$PROJECTS_DIR/adapter-source.py" \
			"$ADAPTER_SOURCE_PORT" "$SECRETS/adapter-reference-username" "$SECRETS/adapter-reference-password" ||
			journey_harness_failure "the Adapter loopback source failed to start"
		journey_ready start adapter-source --typed '' --timeout 30 -- \
			curl --silent --show-error --fail --output /dev/null "http://127.0.0.1:$ADAPTER_SOURCE_PORT/ready" ||
			journey_harness_failure "the Adapter loopback source did not answer /ready"
	fi
	journey_start start server --settle 3 -- "${SERVE_COMMAND[@]}" || status=$?
	SERVER_LOG_OUT=$JOURNEY_STEP_STDOUT
	SERVER_LOG_ERR=$JOURNEY_STEP_STDERR
	if [[ $status -ne 0 ]]; then
		if mentions_tls "$SERVER_LOG_OUT" "$SERVER_LOG_ERR"; then
			if ! journey_blocker start journey.needs.certificate certificate "$CELL" "$RUNTIME_FILE"; then
				CELL_OVER=1
				return 0
			fi
			status=0
			journey_start start server --settle 3 -- "${SERVE_COMMAND[@]}" || status=$?
			SERVER_LOG_OUT=$JOURNEY_STEP_STDOUT
			SERVER_LOG_ERR=$JOURNEY_STEP_STDERR
		fi
		if [[ $status -ne 0 ]]; then
			report_server_stderr "$CELL" "$SERVER_LOG_ERR"
			stop_with_product_code start "$SERVER_LOG_OUT" "$SERVER_LOG_ERR"
			return 0
		fi
	fi
	journey_pass start
	ready_url=http://127.0.0.1:$PORT$READY_PATH
	status=0
	journey_ready ready server --timeout 90 -- curl --silent --show-error --fail --output /dev/null "$ready_url" || status=$?
	if [[ $status -ne 0 ]]; then
		refresh_server_log
		report_server_stderr "$CELL" "$SERVER_LOG_ERR"
		if [[ -z "${JOURNEY_PROCESS_STATUS:-}" ]]; then
			journey_harness_failure "$product kept running but $ready_url did not answer 2xx within 90 seconds; see $SERVER_LOG_ERR"
		fi
		stop_with_product_code ready "$SERVER_LOG_OUT" "$SERVER_LOG_ERR"
		return 0
	fi
	journey_pass ready
}

# token: a client-credentials token from the reader's provider.
step_token() {
	if [[ "$ISSUER_KIND" == thunderid ]]; then
		thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" "$CLIENT" ACCESS_TOKEN "$AUDIENCE"
		token_verify_header ACCESS_TOKEN RS256 at+jwt ||
			journey_harness_failure "ThunderID token for $CLIENT did not carry alg=RS256 and typ=at+jwt"
		token_has_scalar_audience ACCESS_TOKEN "$AUDIENCE" ||
			journey_harness_failure "ThunderID token for $CLIENT did not carry scalar audience $AUDIENCE"
		token_has_audience_and_scope ACCESS_TOKEN "$AUDIENCE" "$SCOPE" ||
			journey_harness_failure "ThunderID token for $CLIENT lacks audience $AUDIENCE or scope $SCOPE"
		journey_pass token
		return 0
	fi
	local token_url=$KC_ISSUER/protocol/openid-connect/token status=0 typed_scope=''
	local -a scope_option=()
	if [[ "$CELL" == breg ]]; then
		scope_option=(--form "scope=$BREG_KEYCLOAK_CLAIM_SCOPE")
		typed_scope=" -d scope=$BREG_KEYCLOAK_CLAIM_SCOPE"
	fi
	journey_http token --concepts client,grant,scopes \
		--typed "curl -X POST $token_url -d grant_type=client_credentials -d client_id=$CLIENT -d client_secret=\$SECRET$typed_scope" \
		--form grant_type=client_credentials --form "client_id=$CLIENT" --form-secret "client_secret=client-$CELL" "${scope_option[@]}" \
		--capture-secret .access_token ACCESS_TOKEN POST "$token_url" || status=$?
	if [[ $status -ne 0 ]]; then
		journey_harness_failure "Keycloak refused the client credentials of $CLIENT (HTTP $JOURNEY_HTTP_STATUS); the realm is the journey's own setup, see $JOURNEY_STEP_STDOUT"
	fi
	# The audience and the scope come from the realm, the journey's own setup:
	# a token without them would turn a realm mistake into a product refusal.
	token_has_audience_and_scope ACCESS_TOKEN "$AUDIENCE" "$SCOPE" ||
		journey_harness_failure "the token Keycloak issued to $CLIENT lacks audience $AUDIENCE or scope $SCOPE; check keycloak/realm.json and the scope setup"
	journey_pass token
}

# token_has_audience_and_scope TOKEN_VARIABLE AUDIENCE SCOPE: check that the
# token carries AUDIENCE and space-delimited SCOPE. Accounts separately for
# stock Keycloak's documented audience shape, where client-role audience
# resolution may emit aud as either a JSON string or a JSON array of strings
# (for example alongside default audiences such as "account"). ThunderID paths
# additionally assert strict JSON string scalar aud via token_has_scalar_audience.
token_has_audience_and_scope() {
	local variable=$1 audience=$2 scope=$3
	printf '%s' "${!variable}" | perl -MMIME::Base64 -e '
		local $/; my $token = <STDIN>;
		my $payload = (split /\./, $token)[1] // "";
		$payload =~ tr{-_}{+/};
		$payload .= "=" x ((4 - length($payload) % 4) % 4);
		print decode_base64($payload);' |
		jq -e --arg audience "$audience" --arg scope "$scope" '
			(((.aud | type) == "string" and .aud == $audience)
			 or ((.aud | type) == "array" and any(.aud[]; type == "string" and . == $audience)))
			and ((.scope | type) == "string" and ((.scope | split(" ")) | index($scope) != null))
		' >/dev/null
}

# missing_claims TOKEN_VARIABLE CLAIM...: the CLAIMs the token's payload lacks,
# one per line. The token reaches perl through a pipe.
missing_claims() {
	local variable=$1
	shift
	[[ $# -gt 0 ]] || return 0
	printf '%s' "${!variable}" | perl -MMIME::Base64 -MJSON::PP -e '
		local $/; my $token = <STDIN>;
		my $payload = (split /\./, $token)[1] // "";
		$payload =~ tr{-_}{+/};
		$payload .= "=" x ((4 - length($payload) % 4) % 4);
		my $claims = decode_json(decode_base64($payload));
		for my $name (@ARGV) { print "$name\n" unless exists $claims->{$name} }' "$@" ||
		journey_harness_failure "cannot read the claims of the token of $CELL"
}

# logged_stage FILE...: the stage word for the `failed_check` label of the last
# refusal line the product logged, or nothing when that label has no stage word.
logged_stage() {
	perl -e '
		my $stage = "";
		my %check_stage = (
			"credential-malformed" => "header",
			"token-algorithm" => "algorithm",
			"token-type" => "token-type",
			"token-key" => "key",
			"token-signature" => "signature",
			"token-issuer" => "issuer",
			"token-audience" => "audience",
			"token-time" => "time",
			"token-client" => "client",
			"token-assertion-issuer" => "client",
			"scope" => "scope",
			"key-source-unavailable" => "unavailable",
		);
		local $/;
		for my $path (@ARGV) {
			open my $fh, "<", $path or next;
			my $text = <$fh>;
			next unless defined $text;
			$text =~ s/\e\[[0-9;]*m//g;
			# The refusal recorder writes a `failed_check` label, which the map
			# turns into the stage word the table lists. The last refusal
			# decides, and a label with no stage word leaves the stage empty,
			# so the problem code names the refusal instead.
			while ($text =~ /\bfailed_check"?[:=]\s*"([a-z]+(?:-[a-z]+)*)"/g) {
				$stage = exists $check_stage{$1} ? $check_stage{$1} : "";
			}
		}
		print $stage;' "$@"
}

# call_request: the first authenticated request, made once more after an
# assist.
call_request() {
	local -a options=()
	case "$CELL" in
	messaging)
		options+=(--header 'Content-Type: application/json' --header 'Idempotency-Key: journey-first-call'
			--data-file "$WORK/call-body.json")
		;;
	render)
		options+=(--header 'Content-Type: application/json' --data-file "$WORK/request.json")
		;;
	adapter)
		options+=(--header 'Content-Type: application/json'
			--header 'Idempotency-Key: journey-adapter-first-call'
			--data-file "$WORK/adapter-call-body.json")
		;;
	esac
	local status=0
	journey_http call --bearer ACCESS_TOKEN "${options[@]+"${options[@]}"}" "$CALL_METHOD" "http://127.0.0.1:$PORT$CALL_PATH" || status=$?
	[[ $status -eq 0 ]] || return "$status"
	if [[ "$CELL" == scheduling && "$CALL_METHOD" == GET && "$CALL_PATH" == /v1/locations && "$JOURNEY_HTTP_STATUS" == 200 ]]; then
		scheduling_catalogue_ok=1
	fi
	if [[ "$CELL" == adapter ]]; then
		[[ "$JOURNEY_HTTP_STATUS" == 201 ]] ||
			journey_harness_failure "Adapter POST /v1/records/person returned HTTP $JOURNEY_HTTP_STATUS instead of 201"
		jq -e '.data == {name: "Example Person"} and .meta.recordTypeId == "person"' "$JOURNEY_STEP_STDOUT" >/dev/null ||
			journey_harness_failure "Adapter did not return the source fixture's person record"
		cp -- "$JOURNEY_STEP_STDOUT" "$WORK/call.response" ||
			journey_harness_failure "cannot preserve the Adapter response for promotion"
	fi
	journey_request_contract "$CALL_METHOD" "$CALL_PATH" "${options[@]+"${options[@]}"}" >"$WORK/call.contract"
	journey_claim_names ACCESS_TOKEN >"$WORK/call.claims"
}

# render_request DATA TARGET: the request body of the Render tutorial.
render_request() {
	jq -c '{issuedAt: "2026-09-16T10:32:00Z", data: .}' "$1" >"$2"
}

# The two human-only profiles must still refuse a real service-account token.
check_wrong_kind() {
	local token_url=$KC_ISSUER/protocol/openid-connect/token path=$CALL_PATH problem=profile.not-authorized
	case "$CELL" in
	casework)
		token_has_audience_and_scope ACCESS_TOKEN "$AUDIENCE" casework:staff ||
			journey_harness_failure "the Casework service token lacks the staff scope for the wrong-kind check"
		path='/v1/review-policies?accessProfile=staff'
		problem=profile.not-human
		# shellcheck disable=SC2034 # journey_http reads the bearer variable by name
		WRONG_KIND_TOKEN=$ACCESS_TOKEN
		;;
	documents)
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" case-portal WRONG_KIND_TOKEN "$AUDIENCE"
			token_verify_header WRONG_KIND_TOKEN RS256 at+jwt ||
				journey_harness_failure "the Documents wrong-kind ThunderID token lacks RS256 / at+jwt"
			token_has_scalar_audience WRONG_KIND_TOKEN "$AUDIENCE" ||
				journey_harness_failure "the Documents wrong-kind ThunderID token lacks string scalar audience $AUDIENCE"
		else
			journey_http call --typed '' --form grant_type=client_credentials --form client_id=case-portal \
				--form-secret client_secret=client-documents-wrong-kind \
				--capture-secret .access_token WRONG_KIND_TOKEN POST "$token_url" ||
				journey_harness_failure "Keycloak refused the Documents wrong-kind service credentials"
		fi
		token_has_audience_and_scope WRONG_KIND_TOKEN "$AUDIENCE" documents:staff ||
			journey_harness_failure "the Documents wrong-kind service token lacks the staff scope"
		;;
	*) return 0 ;;
	esac
	journey_http call --typed '' --bearer WRONG_KIND_TOKEN --expect-status 403 GET "http://127.0.0.1:$PORT$path" &&
		[[ "$JOURNEY_HTTP_PROBLEM_CODE" == "$problem" ]] ||
		journey_harness_failure "$CELL returned HTTP $JOURNEY_HTTP_STATUS ($JOURNEY_HTTP_PROBLEM_CODE) for the wrong-kind service account"
}

# check_thunderid_negative_auth: every token-verifying product under ThunderID
# must refuse closed on missing bearer and on a real ThunderID token minted for
# a different audience.
check_thunderid_negative_auth() {
	local trace before=0
	local -a options=()
	case "$CELL" in
	messaging)
		options+=(--header 'Content-Type: application/json' --header 'Idempotency-Key: journey-negative-call'
			--data-file "$WORK/call-body.json")
		;;
	render)
		options+=(--header 'Content-Type: application/json' --data-file "$WORK/request.json")
		;;
	adapter)
		options+=(--header 'Content-Type: application/json' --header 'Idempotency-Key: journey-adapter-negative-call'
			--data-file "$WORK/adapter-call-body.json")
		;;
	esac
	journey_http call --typed '' --expect-status 401 "${options[@]+"${options[@]}"}" "$CALL_METHOD" "http://127.0.0.1:$PORT$CALL_PATH" ||
		journey_harness_failure "$CELL did not refuse a missing bearer with HTTP 401 (got HTTP $JOURNEY_HTTP_STATUS)"
	# These two products do not expose a correlatable trace in both places.
	# Each isolated fixture server receives only this control between snapshots.
	case "$CELL" in
	adapter | documents) before=$(thunderid_audience_count '') ;;
	esac
	journey_http call --typed '' --bearer WRONG_AUDIENCE_TOKEN --expect-status 401 "${options[@]+"${options[@]}"}" "$CALL_METHOD" "http://127.0.0.1:$PORT$CALL_PATH" ||
		journey_harness_failure "$CELL did not refuse a wrong-audience ThunderID token with HTTP 401 (got HTTP $JOURNEY_HTTP_STATUS)"
	case "$CELL" in
	adapter | documents) trace='' ;;
	*) trace=$(jq -er '.traceId | strings | select(test("^[0-9a-f]{32}$"))' "$JOURNEY_STEP_STDOUT") || {
		journey_diagnostic wrong-audience unverified
		return 0
	} ;;
	esac
	if journey_poll 5 -- thunderid_audience_logged "$trace" "$before"; then
		journey_diagnostic wrong-audience verified
	else
		journey_diagnostic wrong-audience unverified
	fi
}

thunderid_audience_count() {
	refresh_server_log
	journey_audience_remedies "$1" "$SERVER_LOG_OUT" "$SERVER_LOG_ERR"
}

thunderid_audience_logged() {
	local after
	after=$(thunderid_audience_count "$1") || return 1
	[[ "$after" -eq $(($2 + 1)) ]]
}

# Match the claims check to the trace from the control's HTTP response.
breg_claims_refused_at_trace() {
	local trace=$1
	shift
	jq -Rne --arg trace "$trace" 'any(inputs | fromjson?;
		.fields.trace_id == $trace and .fields.decision == "refused" and .fields.failed_check == "token-claims")' "$@" >/dev/null
}

breg_no_mapper_control() {
	# shellcheck disable=SC2034 # Read by name through the token and HTTP helpers.
	local control_token='' trace
	breg_keycloak_token "$CLIENT" client-breg control_token
	breg_keycloak_token_matches control_token "$CLIENT" "$BREG_EDITOR_SUBJECT" '' '' ||
		journey_harness_failure "Keycloak did not issue the exact stock BReg scope and caller for the no-mapper control"
	journey_http call --typed '' --expect-status 401 --bearer control_token GET "http://127.0.0.1:$PORT$CALL_PATH" &&
		[[ "$JOURNEY_HTTP_PROBLEM_CODE" == authentication.refused ]] ||
		journey_harness_failure "BReg's no-mapper control returned HTTP $JOURNEY_HTTP_STATUS ($JOURNEY_HTTP_PROBLEM_CODE)"
	trace=$(jq -er '.traceId | strings | select(test("^[0-9a-f]{32}$"))' "$JOURNEY_STEP_STDOUT") ||
		journey_harness_failure "BReg's no-mapper response did not include a valid trace ID"
	refresh_server_log
	breg_claims_refused_at_trace "$trace" "$SERVER_LOG_OUT" "$SERVER_LOG_ERR" ||
		journey_harness_failure "BReg's no-mapper trace $trace has no refusal at the authored claims check"
}

# call: the first authenticated request. A refusal is named by the HTTP status
# and the stage the product logged, by the problem code it answered when its
# log names no stage. Optional assists may retry the request.
step_call() {
	local status=0 stage='' missing attempt
	case "$CELL" in
	messaging)
		journey_write_file "$WORK/call-body.json" < <(printf '%s\n' \
			'{"senderProfile":"reminders-sms","to":{"phone":"+15555550100"},"template":{"id":"appointment-reminder-sms","version":"1"},"locale":"en","data":{"name":"Ada Lovelace","day":"2026-10-01","office":"Central Registry Office"}}')
		;;
	render)
		journey_step call --typed "jq -c '{issuedAt: \"2026-09-16T10:32:00Z\", data: .}' fixtures/data.json > request.json" -- \
			render_request "$PROJECT/fixtures/data.json" "$WORK/request.json" ||
			journey_harness_failure "cannot build the Render request body; see $JOURNEY_STEP_STDERR"
		;;
	adapter)
		journey_write_file "$WORK/adapter-call-body.json" < <(printf '%s\n' \
			'{"data":{"recordId":"person-1","domainData":{"name":"Example Person"}}}')
		;;
	esac
	call_request || status=$?
	if [[ $status -eq 0 ]]; then
		[[ "$CALL_METHOD" != GET ]] || journey_reached t1
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			check_thunderid_negative_auth
			REACHED_AUTH_PRODUCTS+=("$CELL")
		fi
		check_wrong_kind
		if [[ "$CELL" == breg && "$ISSUER_KIND" == keycloak ]]; then
			breg_no_mapper_control
		fi
		journey_pass call
		return 0
	fi
	[[ "$JOURNEY_HTTP_STATUS" != 000 ]] ||
		journey_harness_failure "the call to $CELL got no answer; see $JOURNEY_STEP_STDERR"
	[[ -z "${JOURNEY_HTTP_CAPTURE_FAILED:-}" ]] ||
		journey_harness_failure "the call to $CELL answered 2xx without what the journey reads; see $JOURNEY_STEP_STDOUT"
	# The refusal is logged as the response is written; wait a moment for it.
	for attempt in 1 2 3; do
		refresh_server_log
		stage=$(logged_stage "$SERVER_LOG_OUT" "$SERVER_LOG_ERR")
		[[ -z "$stage" ]] || break
		[[ $attempt -eq 3 ]] || sleep 1
	done
	# Each blocker the assists can clear is met once. After an assist the call
	# is made again. The shared verifier logs a stage at most once a minute, so
	# the log of a second refusal repeats the stage of the first: a token-type
	# refusal already assisted is followed by the claim check, not by a second
	# token-type assist.
	for attempt in 1 2; do
		# shellcheck disable=SC2086 # CLAIMS is a list of words
		missing=$(missing_claims ACCESS_TOKEN $CLAIMS)
		if [[ "$stage" == token-type && $attempt -eq 1 ]] && journey_assist_enabled token-type; then
			if ! journey_blocker call "http.$JOURNEY_HTTP_STATUS.token-type" token-type "$CELL" "$CLIENT" ACCESS_TOKEN; then
				CELL_OVER=1
				return 0
			fi
		elif [[ -n "$missing" && (-z "$stage" || "$stage" == profile || $attempt -eq 2) ]] && journey_assist_enabled mapper; then
			# shellcheck disable=SC2086 # missing is a list of words
			if ! journey_blocker call journey.needs.claim-mapper mapper "$CELL" "$CLIENT" ACCESS_TOKEN $missing; then
				CELL_OVER=1
				return 0
			fi
		else
			break
		fi
		status=0
		call_request || status=$?
		if [[ $status -eq 0 ]]; then
			[[ "$CALL_METHOD" != GET ]] || journey_reached t1
			return 0
		fi
		# The refusal of this call is logged after the response is written, and
		# the log already holds the one before it.
		sleep 1
		refresh_server_log
		stage=$(logged_stage "$SERVER_LOG_OUT" "$SERVER_LOG_ERR")
	done
	if [[ -z "$stage" ]]; then
		# A product whose log names no stage still names its refusal in the
		# problem body. That code is recorded rather than a stage the journey
		# would have to guess.
		if [[ "${JOURNEY_HTTP_PROBLEM_CODE:-}" =~ ^[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*)*$ ]]; then
			journey_fail call "product.$JOURNEY_HTTP_PROBLEM_CODE"
			CELL_OVER=1
			return 0
		fi
		journey_harness_failure "the call to $CELL answered HTTP $JOURNEY_HTTP_STATUS with problem code '${JOURNEY_HTTP_PROBLEM_CODE:-none}', and its log names no authentication stage; see $SERVER_LOG_ERR and extend own-provider.sh"
	fi
	if [[ "$STAGES" != *" $stage "* ]]; then
		journey_harness_failure "the call to $CELL answered HTTP $JOURNEY_HTTP_STATUS and its log names the stage '$stage', which the table does not list; see $SERVER_LOG_ERR"
	fi
	journey_fail call "http.$JOURNEY_HTTP_STATUS.$stage"
	CELL_OVER=1
}

# assert_wrong_agent_grant_refused ISSUER_BIN TID_ROOT TASK_CONN CLIENT GRANT_ID:
# run `journey-issuer grant` for an unintended agent and succeed only when it
# exits non-zero, emits no stdout or header file, and reports the exact
# value-free Casework grant-refusal diagnostic (distinguishing setup, key, or
# bootstrap-credential errors from Casework refusing the grant assertion).
assert_wrong_agent_grant_refused() {
	local issuer_bin=$1 tid_root=$2 task_conn=$3 client=$4 grant_id=$5
	local expected_reason='Casework refused the grant; check its approval, client, expiry and revocation'
	local tmp_dir=${WORK:-${TMPDIR:-/tmp}} out_file err_file status=0
	out_file=$(mktemp "$tmp_dir/.wrong-agent-out.XXXXXX") || return 1
	err_file=$(mktemp "$tmp_dir/.wrong-agent-err.XXXXXX") || {
		rm -f -- "$out_file"
		return 1
	}
	"$issuer_bin" grant "$tid_root" "$task_conn" "$client" "$grant_id" >"$out_file" 2>"$err_file" || status=$?
	if [[ $status -eq 0 ]]; then
		printf 'wrong agent %s unexpectedly exchanged task grant %s\n' "$client" "$grant_id" >&2
		rm -f -- "$out_file" "$err_file"
		return 1
	fi
	if [[ -s "$out_file" ]]; then
		printf 'wrong agent %s grant refusal unexpectedly wrote to stdout\n' "$client" >&2
		rm -f -- "$out_file" "$err_file"
		return 1
	fi
	if [[ -e "$tid_root/grants/$client-$grant_id.header" ]]; then
		printf 'wrong agent %s grant refusal unexpectedly created a grant header file\n' "$client" >&2
		rm -f -- "$out_file" "$err_file"
		return 1
	fi
	if ! grep -Fq "$expected_reason" "$err_file"; then
		printf 'wrong agent %s failed without Casework grant refusal (exit %d): %s\n' \
			"$client" "$status" "$(tr '\n' ' ' <"$err_file")" >&2
		rm -f -- "$out_file" "$err_file"
		return 1
	fi
	rm -f -- "$out_file" "$err_file"
	printf 'wrong-agent grant refusal confirmed: client=%s exit_status=%d reason="%s"\n' \
		"$client" "$status" "$expected_reason"
}

# casework_refusal_counts LOG_FILE OUT_TOTAL OUT_BINDING: count total structured
# refusal log entries and `failed_check == "task-grant-binding"` entries in a
# Casework JSON stdout log.
casework_refusal_counts() {
	local _crc_log=$1 _crc_total_var=$2 _crc_binding_var=$3 _crc_counts
	_crc_counts=$(jq -R -s -r '
		[split("\n")[] | select(length > 0) | fromjson?
		 | select(type == "object" and .fields.decision == "refused")]
		| "\(length)\t\([.[] | select(.fields.failed_check == "task-grant-binding")] | length)"
	' "$_crc_log") || return 1
	printf -v "$_crc_total_var" '%s' "${_crc_counts%%$'\t'*}"
	printf -v "$_crc_binding_var" '%s' "${_crc_counts#*$'\t'}"
}

# assert_casework_task_grant_binding_refusal LOG_FILE BEFORE_TOTAL BEFORE_BINDING:
# confirm Casework recorded exactly one new refusal and that its value-free
# `failed_check` label is `task-grant-binding` (proving the wrong agent's
# ThunderID bootstrap token passed authentication and scope checks and was
# refused specifically on grant-client binding).
assert_casework_task_grant_binding_refusal() {
	local log_file=$1 before_total=$2 before_binding=$3
	local after_total=0 after_binding=0 delta_total delta_binding
	casework_refusal_counts "$log_file" after_total after_binding || return 1
	delta_total=$((after_total - before_total))
	delta_binding=$((after_binding - before_binding))
	if [[ $delta_total -ne 1 || $delta_binding -ne 1 ]]; then
		printf 'expected Casework refusal delta total=1 task-grant-binding=1, observed total=%d task-grant-binding=%d\n' \
			"$delta_total" "$delta_binding" >&2
		return 1
	fi
	printf 'casework_refusal decision=refused failed_check=task-grant-binding delta=%d total_delta=%d\n' \
		"$delta_binding" "$delta_total"
}

documents_hook() {
	local receipt=$WORK/document-hook.json fixture=$WORK/rejected.pdf
	local origin=http://127.0.0.1:$PORT upload document version digest receiver_out='' receiver_err
	printf '%%PDF-1.7\n%%%%EOF\n' >"$fixture"
	digest=$(perl -MDigest::SHA -e 'print Digest::SHA->new(256)->addfile($ARGV[0], "b")->hexdigest' "$fixture")
	jq -cn --arg subject "$DOCUMENTS_SUBJECT" --arg digest "sha256:$digest" \
		--argjson length "$(wc -c <"$fixture")" \
		'{policyId:"institutional-custody", custodian:{subject:$subject},
		 expectedDigest:$digest, length:$length, mediaType:"application/pdf"}' >"$WORK/reserve.json" ||
		journey_harness_failure "cannot prepare the document reservation"
	journey_start hook receiver -- python3 "$PROJECTS_DIR/documents-receiver.py" "$DOCUMENTS_RECEIVER_PORT" "$fixture" \
		"$SECRETS/documents-content-verifier-authorization" "$SECRETS/documents-owning-system-events-hmac" "$receipt" || {
		# journey_start redacts the process log before returning its exit status.
		if receiver_err=$(tail -c 4096 -- "$JOURNEY_STEP_STDERR"); then
			printf 'journey: Documents verifier and hook receiver stderr tail (exit %s):\n%s\n' \
				"$JOURNEY_PROCESS_STATUS" "$receiver_err" >&2
		else
			printf 'journey: cannot read the Documents verifier and hook receiver stderr\n' >&2
		fi
		journey_harness_failure "the Documents verifier and hook receiver exited"
	}
	receiver_out=$JOURNEY_STEP_STDOUT
	journey_http hook --expect-status 201 --bearer ACCESS_TOKEN --header 'Content-Type: application/json' \
		--header 'Idempotency-Key: journey-document-reservation' --data-file "$WORK/reserve.json" \
		--capture .uploadPath upload --capture .document.id document --capture .document.version.id version \
		POST "$origin/v1/documents" ||
		journey_harness_failure "the Documents reservation failed (HTTP $JOURNEY_HTTP_STATUS, $JOURNEY_HTTP_PROBLEM_CODE)"
	journey_http hook --bearer ACCESS_TOKEN --header 'Content-Type: application/pdf' \
		--data-file "$fixture" PUT "$origin$upload" ||
		journey_harness_failure "the Documents upload failed (HTTP $JOURNEY_HTTP_STATUS, $JOURNEY_HTTP_PROBLEM_CODE)"
	journey_ready hook receiver --typed '' --timeout 45 -- test -s "$receipt" ||
		journey_harness_failure "the receiver did not accept the signed Documents hook"
	# shellcheck disable=SC2016 # jq binds its own variables
	journey_step hook --typed '' -- jq -e --arg document "$document" --arg version "$version" \
		'.source == "urn:registrystack:documents:civil-registry-documents"
		and .type == "document-version-rejected"
		and .data == {documentId:$document,versionId:$version,policyId:"institutional-custody",policyVersion:"1"}' "$receipt" ||
		journey_harness_failure "the signed hook did not describe the rejected Documents upload"
	journey_stop hook receiver || journey_harness_failure "the Documents receiver ignored SIGTERM"
	journey_step hook --typed '' -- assert_signed_hook_acceptance "$receiver_out" /document-events document-version-rejected ||
		journey_harness_failure "the Documents signed hook acceptance record did not confirm HMAC receiver authority without inbound credential headers"
}

# breg_hook: create a contact over BReg's authenticated API and verify the
# signed Standard Webhooks delivery on a loopback receiver.
breg_hook() {
	local receipt=$WORK/breg-hook.json origin=http://127.0.0.1:$PORT record_id='' receiver_out=''
	journey_write_file "$WORK/contact-create.json" < <(printf '%s\n' \
		'{"data":{"name":"Ada Lovelace","email":"ada@example.invalid","jurisdiction":"zone-a"}}')
	journey_start hook breg-hook-receiver -- python3 "$PROJECTS_DIR/hook-receiver.py" \
		"$BREG_HOOK_PORT" /events contact-created "$SECRETS/breg-contact-sink-hmac" "$receipt" ||
		journey_harness_failure "the BReg hook receiver exited"
	receiver_out=$JOURNEY_STEP_STDOUT
	journey_ready hook breg-hook-receiver --typed '' --timeout 30 -- \
		curl --silent --show-error --fail --output /dev/null "http://127.0.0.1:$BREG_HOOK_PORT/ready" ||
		journey_harness_failure "the BReg hook receiver did not answer /ready"
	journey_http hook --expect-status 201 --bearer ACCESS_TOKEN \
		--header 'Content-Type: application/json' \
		--header 'Idempotency-Key: journey-breg-contact-hook' \
		--data-file "$WORK/contact-create.json" \
		--capture .data.recordId record_id \
		POST "$origin/v1/records/contacts" ||
		journey_harness_failure "BReg contact creation failed (HTTP $JOURNEY_HTTP_STATUS, $JOURNEY_HTTP_PROBLEM_CODE)"
	journey_ready hook breg-hook-receiver --typed '' --timeout 45 -- test -s "$receipt" ||
		journey_harness_failure "the BReg hook receiver did not accept the signed contact-created hook"
	# shellcheck disable=SC2016 # jq binds its own variables
	journey_step hook --typed '' -- jq -e --arg record "$record_id" \
		'.type == "contact-created"
		and .data.recordId == $record
		and .data.recordType == "contact"
		and .data.trigger == "created"
		and .data.values == {email:"ada@example.invalid",jurisdiction:"zone-a",name:"Ada Lovelace"}' \
		"$receipt" ||
		journey_harness_failure "the signed BReg hook did not describe the created contact"
	journey_stop hook breg-hook-receiver || journey_harness_failure "the BReg hook receiver ignored SIGTERM"
	journey_step hook --typed '' -- assert_signed_hook_acceptance "$receiver_out" /events contact-created ||
		journey_harness_failure "the BReg signed hook acceptance record did not confirm HMAC receiver authority without inbound credential headers"
	if [[ "$ISSUER_KIND" == keycloak ]]; then
		journey_http hook --expect-status 200 --bearer ACCESS_TOKEN GET "$origin/v1/records/contacts/$record_id" ||
			journey_harness_failure "the BReg editor could not read the contact named by the signed hook"
		# shellcheck disable=SC2016 # jq binds its own variables.
		journey_step hook --typed '' -- jq -e --arg record "$record_id" '.data.recordId == $record' "$JOURNEY_STEP_STDOUT" ||
			journey_harness_failure "the BReg editor did not receive the exact contact"
		local foreign_token=''
		breg_keycloak_token foreign-directory-client client-breg-foreign foreign_token
		breg_keycloak_token_matches foreign_token foreign-directory-client "$BREG_FOREIGN_SUBJECT" synthetic-foreign-editor zone-b ||
			journey_harness_failure "Keycloak did not issue the exact BReg foreign caller for the hook assertion"
		[[ "$foreign_token" != "$(<"$SECRETS/breg-foreign-schema-token")" ]] ||
			journey_harness_failure "Keycloak reused the BReg schema test token for the hook assertion"
		journey_http hook --expect-status 404 --bearer foreign_token GET "$origin/v1/records/contacts/$record_id" &&
			[[ "$JOURNEY_HTTP_PROBLEM_CODE" == resource.not-found ]] ||
			journey_harness_failure "the BReg foreign caller was not concealed from the exact contact"
	fi
}

# composed_scheduling_hook: exercise a real BReg + Casework + Scheduling
# composition on a dedicated 3-resource ThunderID session so Scheduling commits
# a hold + appointment with a real approved and exchanged Casework task grant
# (using Casework's live /.well-known/jwks.json) and delivers a signed
# Standard Webhooks appointment-observer event.
composed_scheduling_hook() {
	local comp=$WORK/composed breg_bin bregctl_bin cw_bin cwctl_bin
	local breg_port cw_port sched_port sched_metrics_port hook_port
	local comp_reg comp_tid_root comp_tid_issuer saved_tid_root saved_tid_reg saved_tid_port saved_tid_issuer saved_active_issuer
	local mig_pw run_pw url client_key client_id
	# shellcheck disable=SC2034 # read by name through thunderid_fetch_token / journey_http --bearer
	local seed_token='' agent_token='' seed_sub='' agent_sub=''
	local breg_boot=$comp/breg-bootstrap breg_schemas=$comp/breg-schemas
	local breg_boot_rt=$comp/breg-boot-runtime.yaml breg_boot_build=$comp/breg-boot-build
	local cw_proj=$comp/casework-project cw_pkg=$comp/casework-package cw_rt=$comp/casework-runtime.yaml
	local cw_check=$comp/casework-check.json
	local breg_final=$comp/breg-final breg_final_rt=$comp/breg-final-runtime.yaml breg_final_build=$comp/breg-final-build
	local sched_proj=$comp/sched-project sched_pkg=$comp/sched-package sched_rt=$comp/sched-runtime.yaml
	local task_conn=$comp/task-connection.json receipt=$comp/scheduling-hook.json
	local managed_report=$comp/managed-scheduling.json bound_plan=$comp/managed-dev-plan.json
	local day start_time
	local breg_url cw_url sched_url comp_hook_out='' comp_cw_out=''
	# shellcheck disable=SC2034 # journey_process_log sets comp_cw_err while refreshing comp_cw_out
	local comp_cw_err=''

	mkdir -p -- "$comp"
	journey_bin breg breg_bin
	journey_bin bregctl bregctl_bin
	journey_bin casework cw_bin
	journey_bin caseworkctl cwctl_bin

	free_port breg_port
	free_port cw_port
	free_port sched_port
	free_port sched_metrics_port
	free_port hook_port

	# Save current standalone ThunderID session pointers while running the
	# dedicated composed 3-resource session.
	saved_tid_root=$TID_ROOT
	saved_tid_reg=$TID_REGISTRATION
	saved_tid_port=$TID_PORT
	saved_tid_issuer=$TID_ISSUER
	saved_active_issuer=$ACTIVE_ISSUER

	comp_reg=$comp/issuer-registration.json
	python3 "$PROJECTS_DIR/composed_fixtures.py" issuer-registration "$comp_reg" --casework-port "$cw_port" ||
		journey_harness_failure "cannot write composed ThunderID issuer registration"
	start_thunderid_session composed "$comp_reg" "urn:example:journey:breg"
	comp_tid_root=$TID_ROOT
	comp_tid_issuer=$TID_ISSUER

	# Provision disposable PostgreSQL URLs and service secrets in $SECRETS.
	local db_spec db_prefix db_name
	for db_spec in \
		"comp-breg:breg_comp" \
		"comp-breg-boot:breg_comp_boot" \
		"comp-breg-test:breg_comp_test" \
		"comp-casework:cw_comp" \
		"comp-sched:sched_comp"; do
		db_prefix=${db_spec%%:*}
		db_name=${db_spec#*:}
		journey_secret_new "$db_prefix-mig-pw" 24
		journey_secret_new "$db_prefix-run-pw" 24
		read_secret "$db_prefix-mig-pw" mig_pw
		read_secret "$db_prefix-run-pw" run_pw
		# shellcheck disable=SC2034 # read by name in write_own_secret
		url="postgresql://${db_name}_migration:$mig_pw@127.0.0.1:$PG_PORT/$db_name"
		write_own_secret "$db_prefix-migration-url" url
		# shellcheck disable=SC2034 # read by name in write_own_secret
		url="postgresql://${db_name}_runtime:$run_pw@127.0.0.1:$PG_PORT/$db_name"
		write_own_secret "$db_prefix-runtime-url" url
	done
	journey_secret_new comp-breg-audit-key 32
	journey_secret_new comp-breg-cursor-key 32
	journey_secret_new comp-casework-audit-key 32
	journey_secret_new comp-sched-audit-key 32
	journey_secret_new comp-sched-hook-hmac 32

	# Generate ES256 P-256 JWK for Casework taskAuthority.signingKeyRef.
	# shellcheck disable=SC2034 # read by name in write_own_secret and journey_secret_register
	local ta_jwk ta_jwk_d
	ta_jwk=$(node -e '
		const { privateKey } = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" });
		const jwk = privateKey.export({ format: "jwk" });
		process.stdout.write(JSON.stringify({
			kty: jwk.kty, kid: "journey-task-authority", alg: "ES256",
			crv: jwk.crv, d: jwk.d, x: jwk.x, y: jwk.y
		}));
	') || journey_harness_failure "cannot generate ES256 JWK for Casework taskAuthority"
	ta_jwk_d=$(printf '%s' "$ta_jwk" | jq -r '.d // empty') ||
		journey_harness_failure "cannot read private component of Casework taskAuthority JWK"
	[[ -n "$ta_jwk_d" ]] || journey_harness_failure "Casework taskAuthority JWK has no private component"
	journey_secret_register comp-task-authority-key ta_jwk
	journey_secret_register comp-task-authority-key-d ta_jwk_d
	write_own_secret comp-task-authority-key ta_jwk

	# Copy private client assertion keys from the composed ThunderID session into $SECRETS.
	local pair src_client dst_name
	for pair in \
		"producer:comp-producer-key" \
		"source-reader:comp-source-reader-key" \
		"scheduling-status:comp-sched-status-key" \
		"task-agent:comp-task-agent-key" \
		"other-agent:comp-other-agent-key"; do
		src_client=${pair%%:*}
		dst_name=${pair#*:}
		# shellcheck disable=SC2034 # read by name in write_own_secret and journey_secret_register
		client_key=$(<"$comp_tid_root/keys/$src_client")
		journey_secret_register "$dst_name" client_key
		write_own_secret "$dst_name" client_key
	done
	# shellcheck disable=SC2034 # read by name in write_own_secret
	client_id='producer'
	write_own_secret comp-producer-id client_id
	# shellcheck disable=SC2034 # read by name in write_own_secret
	client_id='source-reader'
	write_own_secret comp-source-reader-id client_id

	# Obtain exact ThunderID subjects for seed-client and task-agent.
	thunderid_fetch_token "$comp_tid_root" "$comp_reg" seed-client seed_token "urn:example:journey:breg"
	token_has_scalar_audience seed_token "urn:example:journey:breg" ||
		journey_harness_failure "composed BReg seed token lacks string scalar BReg audience"
	token_subject seed_token seed_sub
	thunderid_fetch_token "$comp_tid_root" "$comp_reg" task-agent agent_token "urn:example:journey:casework"
	token_has_scalar_audience agent_token "urn:example:journey:casework" ||
		journey_harness_failure "composed task-agent token lacks string scalar Casework audience"
	token_subject agent_token agent_sub
	write_own_secret comp-seed-token seed_token

	# 1) Bootstrap BReg project -> generate schemas -> package bootstrap -> pair Casework.
	python3 "$PROJECTS_DIR/composed_fixtures.py" breg-project "$breg_boot" --seed-subject "$seed_sub" ||
		journey_harness_failure "cannot write composed BReg bootstrap project"
	python3 "$PROJECTS_DIR/composed_fixtures.py" breg-runtime "$breg_boot_rt" \
		--port "$breg_port" --secrets "$SECRETS" --package "$comp/breg-boot-test-pkg" \
		--audit "$comp/breg-boot-audit.jsonl" --issuer "$comp_tid_issuer" --casework-port "$cw_port" ||
		journey_harness_failure "cannot write composed BReg bootstrap runtime"
	harness_edit "$breg_boot_rt" '"databaseId": "journey-composed-breg-db"' '"databaseId": "journey-composed-breg-boot-db"'
	harness_edit "$breg_boot_rt" '"runtimeUrlRef": "secret:file/comp-breg-runtime-url"' '"runtimeUrlRef": "secret:file/comp-breg-boot-runtime-url"'
	harness_edit "$breg_boot_rt" '"migrationUrlRef": "secret:file/comp-breg-migration-url"' '"migrationUrlRef": "secret:file/comp-breg-boot-migration-url"'
	harness_edit "$breg_boot_rt" '"migration": "breg_comp_migration"' '"migration": "breg_comp_boot_migration"'
	harness_edit "$breg_boot_rt" '"runtime": "breg_comp_runtime"' '"runtime": "breg_comp_boot_runtime"'
	mkdir -p -- "$comp/breg-boot-test-pkg"
	journey_step hook -- "$bregctl_bin" provision "$breg_boot" --runtime-config "$breg_boot_rt" --admin-url-file "$ADMIN_URL_FILE" ||
		journey_harness_failure "composed BReg bootstrap provision failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$bregctl_bin" generate schemas "$breg_boot" --output "$breg_schemas" ||
		journey_harness_failure "composed BReg schema generation failed; see $JOURNEY_STEP_STDERR"

	local comp_creds=$comp/breg-creds.json comp_boot_receipt=$comp/breg-boot-receipt.json
	cat >"$comp_creds" <<'JSON'
{
  "apiVersion": "id.registrystack.org/formats/breg/schema-test-credentials/v1",
  "kind": "BRegSchemaTestCredentials",
  "bindings": [
    {"journeyId": "synthetic-application", "stepId": "create", "credential": {"type": "bearer", "tokenRef": "secret:file/comp-seed-token"}},
    {"journeyId": "synthetic-application", "stepId": "read", "credential": {"type": "bearer", "tokenRef": "secret:file/comp-seed-token"}}
  ]
}
JSON
	journey_step hook -- "$bregctl_bin" --format json test "$breg_boot" \
		--runtime-config "$breg_boot_rt" --credentials "$comp_creds" --output "$comp_boot_receipt" ||
		journey_harness_failure "composed BReg bootstrap test failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$bregctl_bin" --format json package "$breg_boot" \
		--test-receipt "$comp_boot_receipt" --output "$breg_boot_build" --posture development ||
		journey_harness_failure "composed BReg bootstrap package failed; see $JOURNEY_STEP_STDERR"

	# 2) Build Casework project, pair with bootstrap BReg package, export compiled PolicyBinding.
	python3 "$PROJECTS_DIR/composed_fixtures.py" casework-project "$cw_proj" \
		--schema-dir "$breg_schemas" --issuer "$comp_tid_issuer" --agent-subject "$agent_sub" ||
		journey_harness_failure "cannot write composed Casework project"
	journey_step hook -- "$cwctl_bin" provider pair "$cw_proj" --provider-id applications \
		--breg-package "$breg_boot_build/package" --action-id correct-email \
		--bregctl-bin "$bregctl_bin" --apply --format json ||
		journey_harness_failure "composed Casework bootstrap pairing failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$cwctl_bin" --format json check "$cw_proj" ||
		journey_harness_failure "composed Casework project check failed; see $JOURNEY_STEP_STDERR"
	copy_file "$JOURNEY_STEP_STDOUT" "$cw_check"

	# 3) Build final BReg project pinned to Casework's compiled PolicyBinding, package & apply.
	python3 "$PROJECTS_DIR/composed_fixtures.py" breg-project "$breg_final" \
		--seed-subject "$seed_sub" --policy-binding "$cw_check" ||
		journey_harness_failure "cannot write composed final BReg project"
	python3 "$PROJECTS_DIR/composed_fixtures.py" breg-runtime "$breg_final_rt" \
		--port "$breg_port" --secrets "$SECRETS" --package "$breg_final_build/package" \
		--audit "$comp/breg-audit.jsonl" --issuer "$comp_tid_issuer" --casework-port "$cw_port" --with-review ||
		journey_harness_failure "cannot write composed final BReg runtime"
	local breg_final_test_rt=$comp/breg-final-test-runtime.yaml comp_final_receipt=$comp/breg-final-receipt.json
	copy_file "$breg_final_rt" "$breg_final_test_rt"
	harness_edit "$breg_final_test_rt" '"databaseId": "journey-composed-breg-db"' '"databaseId": "journey-composed-breg-test-db"'
	harness_edit "$breg_final_test_rt" '"runtimeUrlRef": "secret:file/comp-breg-runtime-url"' '"runtimeUrlRef": "secret:file/comp-breg-test-runtime-url"'
	harness_edit "$breg_final_test_rt" '"migrationUrlRef": "secret:file/comp-breg-migration-url"' '"migrationUrlRef": "secret:file/comp-breg-test-migration-url"'
	harness_edit "$breg_final_test_rt" '"migration": "breg_comp_migration"' '"migration": "breg_comp_test_migration"'
	harness_edit "$breg_final_test_rt" '"runtime": "breg_comp_runtime"' '"runtime": "breg_comp_test_runtime"'
	harness_edit "$breg_final_test_rt" "\"root\": \"$breg_final_build/package\"" "\"root\": \"$comp/breg-final-test-pkg\""
	mkdir -p -- "$comp/breg-final-test-pkg"
	journey_step hook -- "$bregctl_bin" provision "$breg_final" --runtime-config "$breg_final_test_rt" --admin-url-file "$ADMIN_URL_FILE" --posture development ||
		journey_harness_failure "composed final BReg test-db provision failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$bregctl_bin" provision "$breg_final" --runtime-config "$breg_final_rt" --admin-url-file "$ADMIN_URL_FILE" --posture development ||
		journey_harness_failure "composed final BReg serving-db provision failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$bregctl_bin" --format json test "$breg_final" \
		--runtime-config "$breg_final_test_rt" --credentials "$comp_creds" --output "$comp_final_receipt" --posture development ||
		journey_harness_failure "composed final BReg test failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$bregctl_bin" --format json package "$breg_final" \
		--test-receipt "$comp_final_receipt" --output "$breg_final_build" --posture development ||
		journey_harness_failure "composed final BReg package failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$bregctl_bin" --format json apply --initial \
		--runtime-config "$breg_final_rt" --package "$breg_final_build/package" --posture development ||
		journey_harness_failure "composed final BReg apply failed; see $JOURNEY_STEP_STDERR"

	# 4) Re-pair Casework with final BReg package, package, provision & apply Casework.
	journey_step hook -- "$cwctl_bin" provider pair "$cw_proj" --provider-id applications \
		--breg-package "$breg_final_build/package" --action-id correct-email \
		--bregctl-bin "$bregctl_bin" --apply --format json ||
		journey_harness_failure "composed Casework final pairing failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$cwctl_bin" package --output "$cw_pkg" "$cw_proj" ||
		journey_harness_failure "composed Casework package failed; see $JOURNEY_STEP_STDERR"
	python3 "$PROJECTS_DIR/composed_fixtures.py" casework-runtime "$cw_rt" \
		--port "$cw_port" --secrets "$SECRETS" --package "$cw_pkg" \
		--audit "$comp/casework-audit.ndjson" --issuer "$comp_tid_issuer" --breg-port "$breg_port" ||
		journey_harness_failure "cannot write composed Casework runtime"
	journey_step hook -- "$cwctl_bin" provision --runtime-config "$cw_rt" --admin-url-file "$ADMIN_URL_FILE" --posture development ||
		journey_harness_failure "composed Casework provision failed; see $JOURNEY_STEP_STDERR"
	journey_step hook -- "$cwctl_bin" apply --runtime-config "$cw_rt" --posture development --format json ||
		journey_harness_failure "composed Casework apply failed; see $JOURNEY_STEP_STDERR"

	# 5) Build, package, provision & apply composed Scheduling with appointment-observer hook.
	day=$(python3 -c 'from datetime import datetime, timedelta, timezone; print((datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%d"))')
	start_time="${day}T10:00:00Z"
	if [[ "$SCHEDULING_RUNTIME" == managed ]]; then
		mkdir -m 700 -- "$COMPOSED_MANAGED_ROOT" "$COMPOSED_MANAGED_ROOT/state" "$COMPOSED_MANAGED_ROOT/install"
		sched_proj=$COMPOSED_MANAGED_ROOT/project
		journey_step hook -- "$TOOL_BIN" init --template standalone-exact-time "$COMPOSED_MANAGED_ROOT/starter" ||
			journey_harness_failure "cannot initialize the managed Scheduling fixture"
		mkdir -m 700 -- "$sched_proj"
		copy_file "$COMPOSED_MANAGED_ROOT/starter/runtime.example.yaml" "$sched_proj/runtime.example.yaml"
	fi
	python3 "$PROJECTS_DIR/composed_fixtures.py" scheduling-project "$sched_proj" --day "$day" ||
		journey_harness_failure "cannot write composed Scheduling project"
	if [[ "$SCHEDULING_RUNTIME" == managed ]]; then
		python3 "$PROJECTS_DIR/composed_fixtures.py" scheduling-managed-plan "$sched_proj" \
			--issuer "$comp_tid_issuer" --jwks "$comp_tid_issuer/oauth2/jwks" \
			--casework-port "$cw_port" --agent-subject "$agent_sub" --status-key "$SECRETS/comp-sched-status-key" ||
			journey_harness_failure "cannot write the managed Scheduling plan"
		copy_file "$sched_proj/dev.yaml" "$bound_plan"
	else
		journey_step hook -- "$TOOL_BIN" package --output "$sched_pkg" "$sched_proj" ||
			journey_harness_failure "composed Scheduling package failed; see $JOURNEY_STEP_STDERR"
		python3 "$PROJECTS_DIR/composed_fixtures.py" scheduling-runtime "$sched_rt" \
			--port "$sched_port" --metrics-port "$sched_metrics_port" --secrets "$SECRETS" \
			--package "$sched_pkg" --audit "$comp/sched-audit.ndjson" \
			--issuer "$comp_tid_issuer" --casework-port "$cw_port" --hook-port "$hook_port" ||
			journey_harness_failure "cannot write composed Scheduling runtime"
		journey_step hook -- "$TOOL_BIN" provision --runtime-config "$sched_rt" --admin-url-file "$ADMIN_URL_FILE" --posture development ||
			journey_harness_failure "composed Scheduling provision failed; see $JOURNEY_STEP_STDERR"
		journey_step hook -- "$TOOL_BIN" apply --runtime-config "$sched_rt" --posture development --format json ||
			journey_harness_failure "composed Scheduling apply failed; see $JOURNEY_STEP_STDERR"
		journey_step hook -- "$TOOL_BIN" records apply --runtime-config "$sched_rt" "$sched_proj/records.yaml" --posture development --format json ||
			journey_harness_failure "composed Scheduling records apply failed; see $JOURNEY_STEP_STDERR"
	fi

	python3 "$PROJECTS_DIR/composed_fixtures.py" task-connection "$task_conn" \
		--casework-port "$cw_port" --issuer "$comp_tid_issuer" --secrets "$SECRETS" ||
		journey_harness_failure "cannot write composed task connection"

	# 6) Start hook receiver + composed BReg + composed Casework + composed Scheduling.
	breg_url=http://127.0.0.1:$breg_port
	cw_url=http://127.0.0.1:$cw_port
	sched_url=http://127.0.0.1:$sched_port

	if [[ "$SCHEDULING_RUNTIME" == standalone ]]; then
		journey_start hook comp-hook-receiver -- python3 "$PROJECTS_DIR/hook-receiver.py" \
			"$hook_port" /scheduling-events appointment-observer "$SECRETS/comp-sched-hook-hmac" "$receipt" ||
			journey_harness_failure "composed Scheduling hook receiver failed to start"
		comp_hook_out=$JOURNEY_STEP_STDOUT
		journey_ready hook comp-hook-receiver --typed '' --timeout 30 -- \
			curl --silent --show-error --fail --output /dev/null "http://127.0.0.1:$hook_port/ready" ||
			journey_harness_failure "composed Scheduling hook receiver did not answer /ready"
	fi

	journey_start hook comp-breg --settle 2 -- "$breg_bin" --posture development --runtime-config "$breg_final_rt" ||
		journey_harness_failure "composed BReg failed to start"
	journey_ready hook comp-breg --typed '' --timeout 90 -- \
		curl --silent --show-error --fail --output /dev/null "$breg_url/ready" ||
		journey_harness_failure "composed BReg did not become ready"

	journey_start hook comp-casework --settle 2 -- "$cw_bin" --posture development --runtime-config "$cw_rt" serve ||
		journey_harness_failure "composed Casework failed to start"
	comp_cw_out=$JOURNEY_STEP_STDOUT
	journey_ready hook comp-casework --typed '' --timeout 90 -- \
		curl --silent --show-error --fail --output /dev/null "$cw_url/ready" ||
		journey_harness_failure "composed Casework did not become ready"
	# Verify Casework serves its live task-authority JWKS document (used by ThunderID exchange).
	curl --silent --show-error --fail --max-time 15 "$cw_url/.well-known/jwks.json" |
		jq -e '[.keys[]? | select(.kid == "journey-task-authority")] | length == 1' >/dev/null ||
		journey_harness_failure "composed Casework did not publish journey-task-authority on /.well-known/jwks.json"

	if [[ "$SCHEDULING_RUNTIME" == standalone ]]; then
		start_composed_scheduling "$sched_rt" "$sched_url"
	fi

	# 7) Bootstrap Casework directory.
	# shellcheck disable=SC2034 # read by name through journey_http --bearer
	local admin_token='' dir_rev=''
	thunderid_fetch_token "$comp_tid_root" "$comp_reg" administrator admin_token "urn:example:journey:casework"
	token_has_scalar_audience admin_token "urn:example:journey:casework" ||
		journey_harness_failure "composed Casework administrator token lacks string scalar Casework audience"
	journey_http hook --bearer admin_token --capture .revision dir_rev \
		GET "$cw_url/v1/directory?accessProfile=administrator" ||
		journey_harness_failure "composed Casework directory read failed (HTTP $JOURNEY_HTTP_STATUS)"
	jq -cn --arg issuer "$comp_tid_issuer" \
		'{teamId:"team",queueId:"review",supervisors:[{issuer:$issuer,subject:"synthetic-journey-supervisor"}],staff:[{issuer:$issuer,subject:"synthetic-journey-staff"}]}' \
		>"$comp/dir-bootstrap.json"
	journey_http hook --bearer admin_token \
		--header 'Content-Type: application/json' \
		--header "If-Match: \"$dir_rev\"" \
		--header 'Idempotency-Key: journey-comp-dir-bootstrap' \
		--data-file "$comp/dir-bootstrap.json" \
		POST "$cw_url/v1/directory/bootstrap?accessProfile=administrator" ||
		journey_harness_failure "composed Casework directory bootstrap failed (HTTP $JOURNEY_HTTP_STATUS)"

	# 8) Create BReg application, start & submit review-required proposal.
	local app_id='' prop_id='' prop_path='' prop_ifmatch='' prop_profile=''
	printf '%s\n' '{"data":{"tenant":"tenant-a","applicantName":"Amina Example","email":"journey@example.invalid"}}' >"$comp/app-create.json"
	journey_http hook --expect-status 201 --bearer seed_token \
		--header 'Content-Type: application/json' \
		--header 'Idempotency-Key: journey-comp-app-create' \
		--data-file "$comp/app-create.json" \
		--capture .data.recordId app_id \
		POST "$breg_url/v1/records/applications?accessProfile=seeder" ||
		journey_harness_failure "composed BReg application create failed (HTTP $JOURNEY_HTTP_STATUS)"

	local action_path=''
	journey_http hook --bearer seed_token \
		--capture '(.actions[] | select(.id == "correct-email") | .routes.start.path)' action_path \
		GET "$breg_url/v1/registry?accessProfile=seeder" ||
		journey_harness_failure "composed BReg registry metadata read failed (HTTP $JOURNEY_HTTP_STATUS)"
	jq -cn --arg app "$app_id" \
		'{input:{applicationId:$app,proposedEmail:"updated@example.invalid",reason:"Journey composed review"}}' \
		>"$comp/prop-start.json"
	journey_http hook --expect-status 201 --bearer seed_token \
		--header 'Content-Type: application/json' \
		--header 'Idempotency-Key: journey-comp-prop-start' \
		--data-file "$comp/prop-start.json" \
		--capture .id prop_id \
		--capture .links.submit.path prop_path \
		--capture .links.submit.ifMatch prop_ifmatch \
		--capture .links.submit.accessProfile prop_profile \
		POST "$breg_url$action_path?accessProfile=seeder" ||
		journey_harness_failure "composed BReg proposal start failed (HTTP $JOURNEY_HTTP_STATUS)"
	printf '{}\n' >"$comp/empty.json"
	journey_http hook --bearer seed_token \
		--header 'Content-Type: application/json' \
		--header "If-Match: $prop_ifmatch" \
		--header 'Idempotency-Key: journey-comp-prop-submit' \
		--data-file "$comp/empty.json" \
		POST "$breg_url$prop_path?accessProfile=$prop_profile" ||
		journey_harness_failure "composed BReg proposal submit failed (HTTP $JOURNEY_HTTP_STATUS)"

	# 9) Mint separate scalar-audience human staff tokens for Casework and BReg
	#    (same sub, distinct audiences), wait for task in Casework inbox.
	# shellcheck disable=SC2034 # read by name through journey_http --bearer / --source-bearer
	local staff_cw='' staff_breg='' staff_cw_sub='' staff_breg_sub=''
	thunderid_fetch_token "$comp_tid_root" "$comp_reg" staff staff_cw "urn:example:journey:casework"
	thunderid_fetch_token "$comp_tid_root" "$comp_reg" staff staff_breg "urn:example:journey:breg"
	token_has_scalar_audience staff_cw "urn:example:journey:casework" ||
		journey_harness_failure "composed human Casework token lacks scalar Casework audience"
	token_has_scalar_audience staff_breg "urn:example:journey:breg" ||
		journey_harness_failure "composed human BReg source token lacks scalar BReg audience"
	token_subject staff_cw staff_cw_sub
	token_subject staff_breg staff_breg_sub
	[[ "$staff_cw_sub" == "$staff_breg_sub" ]] ||
		journey_harness_failure "composed human Casework and BReg tokens have differing subjects"

	local task_id='' task_rev='' attempt
	for attempt in $(seq 1 60); do
		journey_http hook --bearer staff_cw --source-bearer staff_breg \
			--header 'Registry-Source-Profile: reviewer' \
			GET "$cw_url/v1/review-tasks?queue=review&limit=25&accessProfile=staff" ||
			journey_harness_failure "composed Casework inbox read failed (HTTP $JOURNEY_HTTP_STATUS)"
		task_id=$(jq -r --arg prop "$prop_id" 'first(.items[]? | select(.state == "open" and .subject.id == $prop) | .taskId) // empty' "$JOURNEY_STEP_STDOUT")
		task_rev=$(jq -r --arg prop "$prop_id" 'first(.items[]? | select(.state == "open" and .subject.id == $prop) | .revision) // empty' "$JOURNEY_STEP_STDOUT")
		[[ -z "$task_id" ]] || break
		sleep 1
	done
	[[ -n "$task_id" ]] || journey_harness_failure "composed BReg proposal never appeared in Casework review inbox"

	# Negative check: wrong source token (reusing Casework audience token as source bearer) must refuse closed (concealed as 404).
	journey_http hook --expect-status 404 --bearer staff_cw --source-bearer staff_cw \
		--header 'Registry-Source-Profile: reviewer' \
		GET "$cw_url/v1/review-tasks/$task_id?accessProfile=staff" ||
		journey_harness_failure "composed Casework did not conceal wrong-audience source bearer with HTTP 404 (got HTTP $JOURNEY_HTTP_STATUS)"

	# 10) Claim task and approve the book-appointment deferred task grant.
	journey_http hook --bearer staff_cw --source-bearer staff_breg \
		--header 'Registry-Source-Profile: reviewer' \
		--header "If-Match: \"$task_rev\"" \
		--header 'Idempotency-Key: journey-comp-claim' \
		POST "$cw_url/v1/review-tasks/$task_id/claim?accessProfile=staff" ||
		journey_harness_failure "composed Casework task claim failed (HTTP $JOURNEY_HTTP_STATUS)"
	journey_http hook --bearer staff_cw --source-bearer staff_breg \
		--header 'Registry-Source-Profile: reviewer' \
		--capture .revision task_rev \
		GET "$cw_url/v1/review-tasks/$task_id?accessProfile=staff" ||
		journey_harness_failure "composed Casework task read after claim failed (HTTP $JOURNEY_HTTP_STATUS)"
	printf '%s\n' '{"templateId":"book-appointment","templateVersion":"1"}' >"$comp/grant-approve.json"
	local grant_id=''
	journey_http hook --bearer staff_cw --source-bearer staff_breg \
		--header 'Registry-Source-Profile: reviewer' \
		--header 'Content-Type: application/json' \
		--header "If-Match: \"$task_rev\"" \
		--header 'Idempotency-Key: journey-comp-approve-grant' \
		--data-file "$comp/grant-approve.json" \
		--capture '(.grantId // .id)' grant_id \
		POST "$cw_url/v1/review-tasks/$task_id/task-grants?accessProfile=staff" ||
		journey_harness_failure "composed Casework task grant approval failed (HTTP $JOURNEY_HTTP_STATUS)"

	# 11) Negative check: prove other-agent has valid ThunderID registration and
	#     Casework bootstrap credential acquisition (distinct subject from
	#     task-agent), then prove Casework refuses its grant assertion with the
	#     exact value-free task-grant-binding refusal rather than a setup or
	#     credential error.
	# shellcheck disable=SC2034 # read by name through thunderid_fetch_token / token_* helpers
	local other_agent_token='' other_agent_sub=''
	local total_refusals_before=0 binding_refusals_before=0
	thunderid_fetch_token "$comp_tid_root" "$comp_reg" other-agent other_agent_token "urn:example:journey:casework"
	token_verify_header other_agent_token RS256 at+jwt ||
		journey_harness_failure "wrong-agent other-agent token lacks RS256 / at+jwt"
	token_has_scalar_audience other_agent_token "urn:example:journey:casework" ||
		journey_harness_failure "wrong-agent other-agent token lacks string scalar Casework audience"
	token_has_audience_and_scope other_agent_token "urn:example:journey:casework" "casework:grants:assert" ||
		journey_harness_failure "wrong-agent other-agent token lacks Casework assertion scope"
	token_subject other_agent_token other_agent_sub
	[[ "$other_agent_sub" != "$agent_sub" ]] ||
		journey_harness_failure "wrong-agent other-agent subject unexpectedly matched task-agent"
	# shellcheck disable=SC2034 # journey_process_log sets comp_cw_err while refreshing comp_cw_out
	journey_process_log comp-casework comp_cw_err
	casework_refusal_counts "$comp_cw_out" total_refusals_before binding_refusals_before ||
		journey_harness_failure "cannot read composed Casework refusal baseline from $comp_cw_out"
	journey_step hook --typed '' -- assert_wrong_agent_grant_refused "$JOURNEY_ISSUER_BIN" "$comp_tid_root" "$task_conn" other-agent "$grant_id" ||
		journey_harness_failure "wrong agent other-agent did not produce the exact Casework grant refusal (see $JOURNEY_STEP_STDERR)"
	# shellcheck disable=SC2034 # journey_process_log sets comp_cw_err while refreshing comp_cw_out
	journey_process_log comp-casework comp_cw_err
	journey_step hook --typed '' -- assert_casework_task_grant_binding_refusal "$comp_cw_out" "$total_refusals_before" "$binding_refusals_before" ||
		journey_harness_failure "composed Casework did not log the exact task-grant-binding refusal for other-agent (see $JOURNEY_STEP_STDERR)"

	# 12) Exchange the approved grant for task-agent via ThunderID RFC 8693 exchange
	#     against Casework's live /.well-known/jwks.json.
	# shellcheck disable=SC2034 # read by name through journey_http --bearer
	local grant_header_path grant_header_line exchanged_token='' ordinary_agent_token=''
	grant_header_path=$("$JOURNEY_ISSUER_BIN" grant "$comp_tid_root" "$task_conn" task-agent "$grant_id") ||
		journey_harness_failure "journey-issuer grant failed for task-agent on grant $grant_id"
	IFS= read -r grant_header_line <"$grant_header_path" ||
		journey_harness_failure "cannot read exchanged grant header file"
	rm -- "$grant_header_path" || true
	exchanged_token=${grant_header_line#Authorization: Bearer }
	[[ "$exchanged_token" != "$grant_header_line" && -n "$exchanged_token" ]] ||
		journey_harness_failure "exchanged grant header carried no Bearer token"
	journey_secret_register comp-exchanged-grant exchanged_token
	token_verify_header exchanged_token RS256 at+jwt ||
		journey_harness_failure "exchanged Scheduling task grant token lacks RS256 / at+jwt"
	token_has_scalar_audience exchanged_token "urn:example:journey:scheduling" ||
		journey_harness_failure "exchanged Scheduling task grant token lacks scalar Scheduling audience"

	# 13) Negative check: ordinary task-agent token without a task grant is refused by Scheduling POST /v1/holds.
	if [[ "$SCHEDULING_RUNTIME" == managed ]]; then
		# The same real exchanged bearer must be refused without an explicit
		# assertion-authority binding. Use a separate stopped/restarted run.
		jq 'del(.externalScheduling)' "$bound_plan" >"$sched_proj/dev.yaml" ||
			journey_harness_failure "cannot assemble the unbound managed Scheduling control"
		start_composed_managed_scheduling "$sched_proj" "$comp/unbound-scheduling.json"
		sched_url=$(composed_scheduling_url "$comp/unbound-scheduling.json") ||
			journey_harness_failure "the unbound Scheduling run has no loopback address"
	fi
	thunderid_fetch_token "$comp_tid_root" "$comp_reg" task-agent ordinary_agent_token "urn:example:journey:scheduling"
	token_has_scalar_audience ordinary_agent_token "urn:example:journey:scheduling" ||
		journey_harness_failure "composed ordinary task-agent token lacks string scalar Scheduling audience"
	local sched_rev=''
	journey_http hook --bearer ordinary_agent_token --capture .policyRevision sched_rev \
		GET "$sched_url/v1/scheduling" ||
		journey_harness_failure "composed Scheduling policy metadata read failed (HTTP $JOURNEY_HTTP_STATUS)"
	jq -cn --arg start "$start_time" --arg app "$app_id" --arg duplicate_key "cross-product-$app_id" --argjson rev "$sched_rev" \
		'{offering:"application-review",start:$start,party:{recipients:1,attendees:1},channel:"assisted",duplicateKey:$duplicate_key,policyRevision:$rev,windowRevision:null,capabilities:[],prerequisites:[],externalReferences:[{product:"breg",recordType:"application",identifier:$app}]}' \
		>"$comp/hold-request.json"
	if [[ "$SCHEDULING_RUNTIME" == managed ]]; then
		assert_composed_scheduling_authority_refused "$sched_url" "$comp/hold-request.json" journey-comp-unbound-authority
		stop_composed_managed_scheduling || journey_harness_failure "cannot stop the unbound managed Scheduling control"

		# The genuine exchanged token also fails when the same named client is
		# bound to a different authority. Only this disposable plan is varied.
		jq '.externalScheduling.taskGrant.sourceIssuer = "https://unrelated.casework.journey.example"' \
			"$bound_plan" >"$sched_proj/dev.yaml" ||
			journey_harness_failure "cannot assemble the wrong-authority managed Scheduling control"
		start_composed_managed_scheduling "$sched_proj" "$comp/wrong-authority-scheduling.json"
		sched_url=$(composed_scheduling_url "$comp/wrong-authority-scheduling.json") ||
			journey_harness_failure "the wrong-authority Scheduling run has no loopback address"
		assert_composed_scheduling_authority_refused "$sched_url" "$comp/hold-request.json" journey-comp-wrong-authority
		stop_composed_managed_scheduling || journey_harness_failure "cannot stop the wrong-authority managed Scheduling control"

		copy_file "$bound_plan" "$sched_proj/dev.yaml"
		start_composed_managed_scheduling "$sched_proj" "$managed_report"
		sched_url=$(composed_scheduling_url "$managed_report") ||
			journey_harness_failure "the managed Scheduling run has no loopback address"
		local managed_config
		managed_config=$(jq -er '.runtimeConfigs.scheduling' "$managed_report") ||
			journey_harness_failure "the managed Scheduling run did not report its runtime configuration"
		journey_runtime_json "$managed_config" | jq -e --slurpfile plan "$bound_plan" '
			$plan[0].externalScheduling.taskGrant as $binding |
			.authentication.oidc.issuers.main as $issuer |
			$issuer.issuer == $plan[0].issuer and $issuer.audience == $plan[0].audiences.scheduling and
			$issuer.allowedClients == [$binding.assertionClient] and
			$issuer.assertionIssuers == {($binding.assertionClient): [$binding.sourceIssuer]} and
			(.taskGrantStatus | type == "array" and length == 1) and
			(.taskGrantStatus[0] | .sourceIssuer == $binding.sourceIssuer and .baseUrl == $binding.statusUrl and
			 .tokenEndpoint == $binding.tokenEndpoint and .clientAssertionAudience == $issuer.issuer and
			 .clientId == $binding.statusClient and .statusResource == $binding.statusResource and
			 (.privateKeyRef | startswith("secret:file/")))' >"$comp/managed-status-binding.json" ||
			journey_harness_failure "managed Scheduling did not project the exact live Casework status binding"
		journey_http hook --bearer ordinary_agent_token GET "$sched_url/v1/scheduling" ||
			journey_harness_failure "the managed Scheduling policy metadata request failed"
		jq -e --argjson revision "$sched_rev" '.policyRevision == $revision' "$JOURNEY_STEP_STDOUT" >/dev/null ||
			journey_harness_failure "the managed Scheduling run did not load the same booking policy revision"
	fi
	journey_http hook --expect-status 403 --bearer ordinary_agent_token \
		--header 'Content-Type: application/json' \
		--header 'Idempotency-Key: journey-comp-hold-no-grant' \
		--data-file "$comp/hold-request.json" \
		POST "$sched_url/v1/holds" ||
		journey_harness_failure "composed Scheduling did not refuse grantless hold with HTTP 403 (got HTTP $JOURNEY_HTTP_STATUS)"
	[[ "$JOURNEY_HTTP_PROBLEM_CODE" == operation.not-authorized ]] ||
		journey_harness_failure "composed Scheduling returned an unexpected grantless hold problem code"
	if [[ "$SCHEDULING_RUNTIME" == managed ]]; then
		jq -e '.failedCheck == "task-grant-missing"' "$JOURNEY_STEP_STDOUT" >/dev/null ||
			journey_harness_failure "managed Scheduling grantless hold did not refuse at task-grant-missing"
	fi

	# 14) Positive check: create hold and confirm appointment with the exchanged grant,
	#     then verify signed Standard Webhooks appointment-observer delivery.
	local appt_id=''
	journey_scheduling_appointment "$sched_url" "$comp" "$comp/hold-request.json" exchanged_token appt_id
	[[ -n "$appt_id" ]] || journey_harness_failure "composed Scheduling appointment response carried no appointmentId"

	if [[ "$SCHEDULING_RUNTIME" == managed ]]; then
		local sink expected
		sink=$(jq -er '.hookSinks.scheduling.receivedUrl | select(test("^http://127[.]0[.]0[.]1:[0-9]+/received$"))' "$managed_report") ||
			journey_harness_failure "managed Scheduling did not report a loopback hook sink"
		expected=$(jq -cn --arg id "$appt_id" '{type:"appointment-observer", source:"urn:registrystack:scheduling:journey-composed-scheduling",data:{appointmentId:$id,state:"confirmed"}}')
		journey_poll 45 -- signed_hook_received "$sink" "$expected" ||
			journey_harness_failure "the managed Scheduling hook sink did not receive the signed appointment"
		journey_http hook GET "$sink" || journey_harness_failure "the managed Scheduling hook sink did not answer"
		signed_hook_matches "$expected" "$JOURNEY_STEP_STDOUT" ||
			journey_harness_failure "the managed Scheduling hook receipt does not match the confirmed appointment"
		# A subsequent write with the same issued bearer needs a fresh status
		# result. Stop our disposable Casework after proving the appointment.
		journey_stop hook comp-casework || journey_harness_failure "composed Casework ignored SIGTERM"
		journey_http hook --expect-status 503 --bearer exchanged_token \
			--header 'Content-Type: application/json' --header 'Idempotency-Key: journey-comp-status-unavailable' \
			--data-file "$comp/hold-request.json" POST "$sched_url/v1/holds" ||
			journey_harness_failure "managed Scheduling returned HTTP $JOURNEY_HTTP_STATUS when live status was unavailable"
		[[ "$JOURNEY_HTTP_PROBLEM_CODE" == service.unavailable ]] ||
			journey_harness_failure "managed Scheduling did not report service.unavailable for the stopped status authority"
		stop_composed_managed_scheduling || journey_harness_failure "managed Scheduling did not stop"
	else
		journey_ready hook comp-hook-receiver --typed '' --timeout 45 -- test -s "$receipt" ||
			journey_harness_failure "composed Scheduling hook receiver did not accept the signed appointment-observer hook"
		# shellcheck disable=SC2016 # jq binds its own variables
		journey_step hook --typed '' -- jq -e --arg appt "$appt_id" \
			'.type == "appointment-observer" and .data.appointmentId == $appt and .data.state == "confirmed"' \
			"$receipt" ||
			journey_harness_failure "composed Scheduling signed hook did not carry appointment-observer for appointment $appt_id"
		journey_stop hook comp-scheduling || journey_harness_failure "composed Scheduling ignored SIGTERM"
		journey_stop hook comp-hook-receiver || journey_harness_failure "composed Scheduling hook receiver ignored SIGTERM"
		journey_step hook --typed '' -- assert_signed_hook_acceptance "$comp_hook_out" /scheduling-events appointment-observer ||
			journey_harness_failure "composed Scheduling signed hook acceptance record did not confirm HMAC receiver authority without inbound credential headers"
		journey_stop hook comp-casework || journey_harness_failure "composed Casework ignored SIGTERM"
	fi

	# 15) Stop composed processes and composed ThunderID session cleanly, then
	#     restore the outer standalone session variables.
	journey_stop hook comp-breg || journey_harness_failure "composed BReg ignored SIGTERM"
	stop_thunderid_session "$comp_tid_root" ||
		journey_harness_failure "cannot stop composed ThunderID session"
	TID_ROOT=$saved_tid_root
	TID_REGISTRATION=$saved_tid_reg
	TID_PORT=$saved_tid_port
	TID_ISSUER=$saved_tid_issuer
	ACTIVE_ISSUER=$saved_active_issuer
	scheduling_hook_verified=1
}

# hook: the products whose runtime format has hook destinations need a hook
# receiver in this journey once their cells pass database.provision and call;
# the others deliver nothing, so the step has no command for them.
step_hook() {
	case "$CELL" in
	breg)
		breg_hook
		journey_pass hook
		;;
	scheduling)
		[[ $scheduling_catalogue_ok -eq 1 ]] ||
			journey_harness_failure "Scheduling catalogue proof requires an authenticated GET /v1/locations with HTTP 200"
		if [[ "$ISSUER_KIND" == thunderid ]]; then
			composed_scheduling_hook
			journey_pass hook
		else
			journey_unreached hook "Stock Keycloak has no supported exact-resource exchange for the Casework-approved assertion required to commit the appointment and deliver its signed hook."
			CELL_OVER=1
		fi
		;;
	documents)
		documents_hook
		journey_pass hook
		;;
	adapter) journey_unexercised hook ;;
	*) journey_pass hook ;;
	esac
}

step_stop() {
	if [[ "$CELL" == adapter ]] && journey_process_running adapter-source; then
		journey_stop stop adapter-source || journey_harness_failure "the Adapter loopback source ignored SIGTERM"
	fi
	if journey_stop stop server; then
		journey_pass stop
	else
		journey_fail stop product.stop.ignored-signal
		CELL_OVER=1
	fi
}

# walk_product PRODUCT: walk one product through the steps.
walk_product() {
	local product=$1 step
	# Only the authenticated catalogue call and completed composition can set these witnesses.
	local scheduling_catalogue_ok=0 scheduling_hook_verified=0
	CELL=$product
	CELL_OVER=0
	RUNTIME_FILE=''
	# shellcheck disable=SC2034 # read by name through journey_http --bearer
	ACCESS_TOKEN=''
	MIGRATION_URL_FILE=''
	RUNTIME_URL_FILE=''
	SERVER_LOG_OUT=''
	SERVER_LOG_ERR=''
	journey_cell_begin "$product"
	if [[ "$(field "$product" tier)" == supporting ]]; then
		journey_unreached prepare "Supporting runtime. It starts beside its parent and is added to the journey when the parent's cell passes."
		journey_cell_end
		return 0
	fi
	if [[ "$(field "$product" verifiesTokens)" != true && "$(field "$product" usesPostgres)" != true ]]; then
		journey_unreached prepare "The product verifies no token and keeps no database, so the reader's own provider and PostgreSQL have nothing to serve it, and its tutorial's publication server is Python, which a journey does not run."
		journey_cell_end
		return 0
	fi
	journey_read_recipe own-provider "$ISSUER_KIND" "$product"
	journey_workdir "$product" WORK
	PROJECT=$WORK/$product
	recipe "$product"
	for step in prepare issuer database start token call hook stop; do
		"step_$step" "$product"
		[[ $CELL_OVER -eq 0 ]] || break
	done
	if [[ "$product" == scheduling && "$ISSUER_KIND" == thunderid && $CELL_OVER -eq 0 ]]; then
		[[ $scheduling_hook_verified -eq 1 ]] ||
			journey_harness_failure "Scheduling signed hook proof did not complete"
	fi
	stop_server_after_failure
	journey_cell_end
}

# run_thunderid_chunk CHUNK_ID PRODUCT...: start one narrow ThunderID session
# for at most 7 products (+1 wrong-audience <= 8 resources), fetch needed
# subjects and wrong-audience token, walk those products, then stop the session.
run_thunderid_chunk() {
	local chunk_id=$1
	shift
	local -a chunk_products=("$@")
	local reg=$JOURNEY_OUT/work/.thunderid/chunk-${chunk_id}-registration.json
	# shellcheck disable=SC2034 # read by name through thunderid_fetch_token / token_subject
	local product subject_token=''
	mkdir -p -- "$JOURNEY_OUT/work/.thunderid"
	chmod 0700 -- "$JOURNEY_OUT/work/.thunderid"
	write_thunderid_chunk_registration "$reg" "${chunk_products[@]}"
	start_thunderid_session "chunk-${chunk_id}" "$reg" "$WRONG_AUDIENCE_URI"
	thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" wrong-audience-client WRONG_AUDIENCE_TOKEN "$WRONG_AUDIENCE_URI"
	token_verify_header WRONG_AUDIENCE_TOKEN RS256 at+jwt ||
		journey_harness_failure "ThunderID wrong-audience token did not carry RS256 / at+jwt"
	token_has_scalar_audience WRONG_AUDIENCE_TOKEN "$WRONG_AUDIENCE_URI" ||
		journey_harness_failure "ThunderID wrong-audience token did not carry scalar wrong audience"
	for product in "${chunk_products[@]}"; do
		case "$product" in
		casework)
			thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" casework-client subject_token "urn:example:casework"
			token_subject subject_token CASEWORK_SUBJECT
			;;
		documents)
			thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" civil-registry-app subject_token "urn:example:documents"
			token_subject subject_token DOCUMENTS_SUBJECT
			;;
		coordinator)
			thunderid_fetch_token "$TID_ROOT" "$TID_REGISTRATION" coordinator-producer subject_token "urn:example:coordinator"
			token_subject subject_token COORDINATOR_SUBJECT
			;;
		esac
	done
	for product in "${chunk_products[@]}"; do
		walk_product "$product"
	done
	stop_thunderid_session "$TID_ROOT" ||
		journey_harness_failure "cannot stop ThunderID session chunk-$chunk_id"
}

# ---------------------------------------------------------------------------
# Setup and the cells

NEEDS_ISSUER=0
NEEDS_POSTGRES=0
PRIMARY=()
UNREACHED_SELECTED=()
for product in "${JOURNEY_PRODUCTS[@]}"; do
	if [[ "$(field "$product" tier)" != primary || ("$(field "$product" verifiesTokens)" != true && "$(field "$product" usesPostgres)" != true) ]]; then
		UNREACHED_SELECTED+=("$product")
		continue
	fi
	PRIMARY+=("$product")
	[[ "$(field "$product" verifiesTokens)" != true ]] || NEEDS_ISSUER=1
	[[ "$(field "$product" usesPostgres)" != true ]] || NEEDS_POSTGRES=1
done

if [[ ${#PRIMARY[@]} -gt 0 ]]; then
	BIN_OPTS=()
	if [[ "$ISSUER_KIND" == thunderid ]]; then
		for product in "${PRIMARY[@]}"; do
			if [[ "$product" == scheduling ]]; then
				BIN_OPTS+=(--package registry-breg --package registry-bregctl --feature registry-breg/runtime
					--package registry-casework --package registry-caseworkctl)
				NEEDS_POSTGRES=1
				break
			fi
		done
	fi
	[[ "$SCHEDULING_RUNTIME" != managed ]] || BIN_OPTS+=(--package registry-rstack)
	journey_resolve_binaries ${BIN_OPTS[@]+"${BIN_OPTS[@]}"} "${PRIMARY[@]}"
	[[ "$SCHEDULING_RUNTIME" != managed ]] || journey_bin rstack COMPOSED_RSTACK_BIN
	if [[ "$ISSUER_KIND" == thunderid && $NEEDS_ISSUER -eq 1 ]]; then
		journey_resolve_example registry-thunderid-tooling session journey-issuer JOURNEY_ISSUER_BIN
	fi
	[[ $NEEDS_POSTGRES -eq 0 ]] || start_postgres
	if [[ -n "$JOURNEY_PORT_BASE" ]]; then
		PORT=$((JOURNEY_PORT_BASE + 4))
		METRICS_PORT=$((JOURNEY_PORT_BASE + 5))
	else
		free_port PORT
		free_port METRICS_PORT
		[[ "$PORT" != "$METRICS_PORT" ]] || free_port METRICS_PORT
	fi
	if [[ "$ISSUER_KIND" == keycloak ]]; then
		[[ $NEEDS_ISSUER -eq 0 ]] || start_keycloak
		if [[ $NEEDS_ISSUER -eq 1 ]]; then
			keycloak_admin_login
			for product in "${PRIMARY[@]}"; do
				recipe "$product"
				keycloak_default_scope "$CLIENT" "$SCOPE"
				case "$product" in
				breg)
					keycloak_default_scope foreign-directory-client "$SCOPE"
					breg_keycloak_exact_scope "$CLIENT"
					breg_keycloak_exact_scope foreign-directory-client
					keycloak_service_account_subject "$CLIENT" BREG_EDITOR_SUBJECT
					keycloak_service_account_subject foreign-directory-client BREG_FOREIGN_SUBJECT
					breg_keycloak_editor_scope
					breg_keycloak_add_mappers foreign-directory-client synthetic-foreign-editor zone-b
					;;
				casework)
					keycloak_default_scope "$CLIENT" casework:staff
					keycloak_service_account_subject "$CLIENT" CASEWORK_SUBJECT
					;;
				documents)
					keycloak_default_scope case-portal documents:staff
					keycloak_service_account_subject "$CLIENT" DOCUMENTS_SUBJECT
					;;
				coordinator) keycloak_service_account_subject "$CLIENT" COORDINATOR_SUBJECT ;;
				esac
			done
		fi
		jq -n --arg issuer "$ISSUER_KIND" --arg image "$KEYCLOAK_IMAGE" --arg realm "$REALM" \
			--arg issuerUrl "$KC_ISSUER" --arg postgres "$POSTGRES_IMAGE" --arg pgPort "$PG_PORT" \
			--arg port "$PORT" --arg metricsPort "$METRICS_PORT" --args \
			'def opt: if . == "" then null else . end;
			 {schema: "registry.journey-own-provider/v1", issuer: $issuer, issuerImage: $image, realm: $realm,
			  issuerUrl: ($issuerUrl | opt), postgresImage: $postgres, postgresPort: ($pgPort | opt | if . == null then null else tonumber end),
			  productPort: ($port | tonumber), productMetricsPort: ($metricsPort | tonumber),
			  fixtureOnlyProducts: [$ARGS.positional[] | select(. == "breg")],
			  containers: {issuer: "kc", postgres: "pg"}}' "${PRIMARY[@]}" >"$JOURNEY_OUT/own-provider.json" ||
			journey_harness_failure "cannot write $JOURNEY_OUT/own-provider.json"
	else
		jq -n --arg issuer "$ISSUER_KIND" --arg image "$THUNDERID_IMAGE" \
			--arg postgres "$POSTGRES_IMAGE" --arg pgPort "$PG_PORT" \
			--arg port "$PORT" --arg metricsPort "$METRICS_PORT" \
			'def opt: if . == "" then null else . end;
			 {schema: "registry.journey-own-provider/v1", issuer: $issuer, issuerImage: $image, realm: null,
			  issuerUrl: null, postgresImage: $postgres, postgresPort: ($pgPort | opt | if . == null then null else tonumber end),
			  productPort: ($port | tonumber), productMetricsPort: ($metricsPort | tonumber),
			  containers: {issuer: "journey-issuer", postgres: "pg"}}' >"$JOURNEY_OUT/own-provider.json" ||
			journey_harness_failure "cannot write $JOURNEY_OUT/own-provider.json"
	fi
fi

if [[ "$ISSUER_KIND" == thunderid ]]; then
	# Chunk primary products into sessions of at most 7 products (+1 wrong-audience <= 8 resources).
	chunk_num=0
	chunk_slice=()
	for product in ${PRIMARY[@]+"${PRIMARY[@]}"}; do
		chunk_slice+=("$product")
		if [[ ${#chunk_slice[@]} -eq 7 ]]; then
			chunk_num=$((chunk_num + 1))
			run_thunderid_chunk "$chunk_num" "${chunk_slice[@]}"
			chunk_slice=()
		fi
	done
	if [[ ${#chunk_slice[@]} -gt 0 ]]; then
		chunk_num=$((chunk_num + 1))
		run_thunderid_chunk "$chunk_num" "${chunk_slice[@]}"
	fi
	for product in ${UNREACHED_SELECTED[@]+"${UNREACHED_SELECTED[@]}"}; do
		walk_product "$product"
	done
	# Verify no primary token-verifying product's authenticated route was silently skipped.
	missing_auth=()
	for product in ${PRIMARY[@]+"${PRIMARY[@]}"}; do
		[[ "$(field "$product" verifiesTokens)" == true ]] || continue
		found=0
		for reached in ${REACHED_AUTH_PRODUCTS[@]+"${REACHED_AUTH_PRODUCTS[@]}"}; do
			if [[ "$reached" == "$product" ]]; then
				found=1
				break
			fi
		done
		[[ $found -eq 1 ]] || missing_auth+=("$product")
	done
	if [[ ${#missing_auth[@]} -gt 0 ]]; then
		printf 'ThunderID authenticated route check did not reach: %s\n' "${missing_auth[*]}" >&2
	fi
else
	for product in "${JOURNEY_PRODUCTS[@]}"; do
		walk_product "$product"
	done
fi

journey_finish
