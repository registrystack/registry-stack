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
#     [--issuer keycloak] [--out DIR] [--expected FILE [--strict]] [--keep]
#     [--assist LIST]

set -euo pipefail

# shellcheck disable=SC1091 # lib.sh is checked on its own
source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"

journey_init own-provider --value-option issuer -- "$@"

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
ISSUER_KIND=${ISSUER_KIND:-keycloak}
[[ "$ISSUER_KIND" == keycloak ]] ||
	journey_usage_error "--issuer $ISSUER_KIND: this journey starts only keycloak, the provider products.yaml names"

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
PG_PORT=''
ADMIN_URL_FILE=''
KC_ADMIN_TOKEN=''
KC_STATUS=''
KC_BODY=''
CASEWORK_SUBJECT=''
DOCUMENTS_SUBJECT=''
COORDINATOR_SUBJECT=''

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
	journey_container_run kc --port 8080 \
		--env=KC_BOOTSTRAP_ADMIN_USERNAME=admin \
		--secret-env KC_BOOTSTRAP_ADMIN_PASSWORD=keycloak-admin "${secret_envs[@]}" \
		-v "$JOURNEY_LIB_DIR/keycloak:/opt/keycloak/data/import:ro" -- \
		"$KEYCLOAK_IMAGE" start-dev --import-realm
	journey_container_port kc 8080 KC_PORT
	KC_URL=http://127.0.0.1:$KC_PORT
	KC_ISSUER=$KC_URL/realms/$REALM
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
		READY_PATH=/readyz CALL_PATH=/v1/locations CLAIMS=registry_actor_kind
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
		TOOL=adapterctl CLIENT=registry-adapter-example-client AUDIENCE=registry-adapter-example SCOPE=records.write
		CALL_PATH=/v1/records/person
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
# diagnostic's code, else a JSON error code, else a human error[code] line.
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

# prepare: the product's starter, its package and its runtime file, with the
# paths and ports of this machine.
step_prepare() {
	local product=$1 package=$WORK/package digest workflow block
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
		;;
	casework)
		reader_command prepare --concepts project -- "$TOOL_BIN" init "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		edit "$PROJECT/casework.yaml" "    issuer: http://127.0.0.1:8093" "    issuer: $KC_ISSUER" issuer-url
		edit "$PROJECT/casework.yaml" "    subject: b75315b2-5854-70f3-8867-511dd771a6da" "    subject: $CASEWORK_SUBJECT"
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
		reader_command prepare --concepts project -- "$TOOL_BIN" init --directory "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		reader_command prepare --concepts package -- "$TOOL_BIN" --format json package --project "$PROJECT" --output "$package"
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
		edit "$RUNTIME_FILE" $'\nconnections:\n' $'\n'"$block"$'\nconnections:\n' \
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
		;;
	evidence)
		PRODUCT_KEY_DIRS+=("$PROJECT/.generated/secrets")
		reader_command prepare --concepts project -- "$TOOL_BIN" init --profile local --transport sqlite-extract "$PROJECT"
		[[ $CELL_OVER -eq 0 ]] || return 0
		RUNTIME_FILE=$PROJECT/local-target.yaml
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
# scope claim and declared caller kind. Keep the starter's client rule where
# it has one. Evidence's local starter needs an explicit client list.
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
		$_ .= "${indent}allowedClients: [$client]\n" unless /^\Q$indent\EallowedClients:/m;
		$_ .= "${indent}clientActorKinds:\n$indent  $client: service\n";
		$_ .= "$indent  case-portal: service\n" if $product eq "documents";' -- "$CLIENT" "$KC_ISSUER" "$CELL") ||
		journey_harness_failure "cannot write the stock Keycloak recipe for $CELL"
	edit "$RUNTIME_FILE" "$entry" "$recipe" issuer-url,token-type,scope-claim,allowed-clients,registry-actor-kind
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
	write_keycloak_recipe "$issuer"
	case "$product" in
	breg)
		edit "$RUNTIME_FILE" "        allowedAlgorithm: EdDSA" "        allowedAlgorithm: RS256"
		reader_command issuer -- "$TOOL_BIN" --format json check "$PROJECT" --runtime-config "$RUNTIME_FILE"
		;;
	messaging | documents)
		reader_command issuer -- "$TOOL_BIN" --format json check --runtime-config "$RUNTIME_FILE"
		;;
	casework | scheduling)
		reader_command issuer -- "$TOOL_BIN" --format json check "$PROJECT" --runtime-config "$RUNTIME_FILE"
		;;
	coordinator)
		reader_command issuer -- "$TOOL_BIN" --format json --runtime-config "$RUNTIME_FILE" check --project "$PROJECT"
		;;
	adapter)
		reader_command issuer -- "$TOOL_BIN" --format json check "$PROJECT/project.yaml" \
			--profile "$JOURNEY_ROOT/products/adapter/profiles/breg-records/profile.yaml" \
			--pack "$PROJECT/pack.yaml" --runtime "$RUNTIME_FILE"
		;;
	evidence)
		edit "$RUNTIME_FILE" "          uri: http://127.0.0.1:8081/oauth2/jwks" \
			"          uri: $KC_ISSUER/protocol/openid-connect/certs" jwks-uri
		edit "$RUNTIME_FILE" "          - ES256" "          - RS256"
		reader_command issuer -- "$TOOL_BIN" check "$PROJECT" --target "$RUNTIME_FILE" --format json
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

# breg_schema_test_credentials: acquire a client-credentials token from Keycloak
# for BReg's caller client and write a schema-test credential binding document
# covering every step of tests/journeys.yaml.
breg_schema_test_credentials() {
	local credentials_file=$1 secret_file response token
	journey_secret_path "client-breg" secret_file
	response=$(curl --silent --show-error --max-time 30 \
		--data grant_type=client_credentials \
		--data "client_id=$CLIENT" \
		--data-urlencode "client_secret@$secret_file" \
		"$KC_ISSUER/protocol/openid-connect/token") ||
		journey_harness_failure "Keycloak did not answer for $CLIENT while preparing bregctl test"
	token=$(printf '%s' "$response" | jq -r '.access_token // empty') ||
		journey_harness_failure "Keycloak answered non-JSON for $CLIENT while preparing bregctl test"
	[[ -n "$token" ]] ||
		journey_harness_failure "Keycloak refused client credentials for $CLIENT while preparing bregctl test"
	# shellcheck disable=SC2034 # read by name in write_own_secret and journey_secret_register
	BREG_SCHEMA_TOKEN=$token
	journey_secret_register breg-schema-token BREG_SCHEMA_TOKEN
	write_own_secret breg-schema-token BREG_SCHEMA_TOKEN
	journey_write_file "$credentials_file" --concepts client,grant,scopes,secret-file < <(
		perl -MJSON::PP -e '
			my ($path) = @ARGV;
			open my $fh, "<", $path or die "cannot read $path: $!\n";
			my ($journey, @bindings);
			while (my $line = <$fh>) {
				if ($line =~ /^  - id: (\S+)/) {
					$journey = $1;
				} elsif (defined $journey && $line =~ /^      - id: (\S+)/) {
					push @bindings, {
						journeyId => $journey,
						stepId => $1,
						credential => {
							type => "bearer",
							tokenRef => "secret:file/breg-schema-token",
						},
					};
				}
			}
			die "no journey steps found in $path\n" unless @bindings;
			print JSON::PP->new->utf8->canonical->pretty->encode({
				apiVersion => "id.registrystack.org/formats/breg/schema-test-credentials/v1",
				kind => "BRegSchemaTestCredentials",
				bindings => \@bindings,
			});' "$PROJECT/tests/journeys.yaml"
	)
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
	database_step database.provision "$TOOL provision --runtime-config $RUNTIME_FILE --admin-url-file $ADMIN_URL_FILE" -- \
		"$TOOL_BIN" provision --runtime-config "$RUNTIME_FILE" --admin-url-file "$ADMIN_URL_FILE"
	[[ $CELL_OVER -eq 0 ]] || return 0
	case "$product" in
	casework | messaging | scheduling | documents | coordinator)
		database_step database.connect "$TOOL apply --runtime-config $RUNTIME_FILE" -- \
			"$TOOL_BIN" apply --runtime-config "$RUNTIME_FILE" --format json
		;;
	breg)
		local credentials=$WORK/schema-test-credentials.json receipt=$WORK/schema-test-receipt.json build=$WORK/build
		breg_schema_test_credentials "$credentials"
		reader_command database.connect \
			--typed "$TOOL test $PROJECT --runtime-config $RUNTIME_FILE --credentials $credentials --output $receipt" -- \
			"$TOOL_BIN" --format json test "$PROJECT" --runtime-config "$RUNTIME_FILE" --credentials "$credentials" --output "$receipt"
		[[ $CELL_OVER -eq 0 ]] || return 0
		reader_command database.connect --concepts package \
			--typed "$TOOL package $PROJECT --test-receipt $receipt --output $build" -- \
			"$TOOL_BIN" --format json package "$PROJECT" --test-receipt "$receipt" --output "$build"
		[[ $CELL_OVER -eq 0 ]] || return 0
		database_step database.connect "$TOOL apply --initial --runtime-config $RUNTIME_FILE --package $build/package" -- \
			"$TOOL_BIN" --format json apply --initial --runtime-config "$RUNTIME_FILE" --package "$build/package"
		;;
	adapter)
		journey_harness_failure "no database.connect recipe is written for adapter: it has no apply command, and its runtime reads the database URLs from secret:env references; extend step_database in own-provider.sh"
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

# stop_server_after_failure: a cell that stopped after its server started
# cannot take the stop step, and the next cell needs the port, so the server
# is sent SIGTERM here by the process id lib.sh recorded in processes.txt.
# lib.sh's cleanup then collects its exit status and saves its log.
stop_server_after_failure() {
	local pid='' product name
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
	local token_url=$KC_ISSUER/protocol/openid-connect/token status=0
	journey_http token --concepts client,grant,scopes \
		--typed "curl -X POST $token_url -d grant_type=client_credentials -d client_id=$CLIENT -d client_secret=\$SECRET" \
		--form grant_type=client_credentials --form "client_id=$CLIENT" --form-secret "client_secret=client-$CELL" \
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

# token_has_audience_and_scope TOKEN_VARIABLE AUDIENCE SCOPE
token_has_audience_and_scope() {
	local variable=$1
	shift
	printf '%s' "${!variable}" | perl -MMIME::Base64 -MJSON::PP -e '
		local $/; my $token = <STDIN>;
		my $payload = (split /\./, $token)[1] // "";
		$payload =~ tr{-_}{+/};
		$payload .= "=" x ((4 - length($payload) % 4) % 4);
		my $claims = decode_json(decode_base64($payload));
		my ($audience, $scope) = @ARGV;
		my @aud = ref $claims->{aud} eq "ARRAY" ? @{ $claims->{aud} } : ($claims->{aud} // ());
		exit 1 unless grep { $_ eq $audience } @aud;
		exit 1 unless grep { $_ eq $scope } split / /, ($claims->{scope} // "");
		exit 0;' "$@"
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
	esac
	local status=0
	journey_http call --bearer ACCESS_TOKEN "${options[@]+"${options[@]}"}" "$CALL_METHOD" "http://127.0.0.1:$PORT$CALL_PATH" || status=$?
	[[ $status -eq 0 ]] || return "$status"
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
		journey_http call --form grant_type=client_credentials --form client_id=case-portal \
			--form-secret client_secret=client-documents-wrong-kind \
			--capture-secret .access_token WRONG_KIND_TOKEN POST "$token_url" ||
			journey_harness_failure "Keycloak refused the Documents wrong-kind service credentials"
		token_has_audience_and_scope WRONG_KIND_TOKEN "$AUDIENCE" documents:staff ||
			journey_harness_failure "the Documents wrong-kind service token lacks the staff scope"
		;;
	*) return 0 ;;
	esac
	journey_http call --bearer WRONG_KIND_TOKEN --expect-status 403 GET "http://127.0.0.1:$PORT$path" &&
		[[ "$JOURNEY_HTTP_PROBLEM_CODE" == "$problem" ]] ||
		journey_harness_failure "$CELL returned HTTP $JOURNEY_HTTP_STATUS ($JOURNEY_HTTP_PROBLEM_CODE) for the wrong-kind service account"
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
	esac
	call_request || status=$?
	if [[ $status -eq 0 ]]; then
		check_wrong_kind
		journey_pass call
		journey_reached t1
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
			journey_reached t1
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

documents_hook() {
	local receipt=$WORK/document-hook.json fixture=$WORK/rejected.pdf
	local origin=http://127.0.0.1:$PORT upload document version digest
	journey_write_file "$fixture" < <(printf '%%PDF-1.7\n%%%%EOF\n')
	digest=$(perl -MDigest::SHA -e 'print Digest::SHA->new(256)->addfile($ARGV[0], "b")->hexdigest' "$fixture")
	journey_write_file "$WORK/reserve.json" < <(
		jq -cn --arg subject "$DOCUMENTS_SUBJECT" --arg digest "sha256:$digest" \
			--argjson length "$(wc -c <"$fixture")" \
			'{policyId:"institutional-custody", custodian:{subject:$subject},
			 expectedDigest:$digest, length:$length, mediaType:"application/pdf"}'
	)
	journey_start hook receiver -- python3 "$PROJECTS_DIR/documents-receiver.py" "$DOCUMENTS_RECEIVER_PORT" "$fixture" \
		"$SECRETS/documents-content-verifier-authorization" "$SECRETS/documents-owning-system-events-hmac" "$receipt" ||
		journey_harness_failure "the Documents verifier and hook receiver exited"
	journey_http hook --expect-status 201 --bearer ACCESS_TOKEN --header 'Content-Type: application/json' \
		--header 'Idempotency-Key: journey-document-reservation' --data-file "$WORK/reserve.json" \
		--capture .uploadPath upload --capture .document.id document --capture .document.version.id version \
		POST "$origin/v1/documents" ||
		journey_harness_failure "the Documents reservation failed (HTTP $JOURNEY_HTTP_STATUS, $JOURNEY_HTTP_PROBLEM_CODE)"
	journey_http hook --bearer ACCESS_TOKEN --header 'Content-Type: application/pdf' \
		--data-file "$fixture" PUT "$origin$upload" ||
		journey_harness_failure "the Documents upload failed (HTTP $JOURNEY_HTTP_STATUS, $JOURNEY_HTTP_PROBLEM_CODE)"
	journey_ready hook receiver --timeout 45 -- test -s "$receipt" ||
		journey_harness_failure "the receiver did not accept the signed Documents hook"
	# shellcheck disable=SC2016 # jq binds its own variables
	journey_step hook -- jq -e --arg document "$document" --arg version "$version" \
		'.source == "urn:registrystack:documents:civil-registry-documents"
		and .type == "document-version-rejected"
		and .data == {documentId:$document,versionId:$version,policyId:"institutional-custody",policyVersion:"1"}' "$receipt" ||
		journey_harness_failure "the signed hook did not describe the rejected Documents upload"
	journey_stop hook receiver || journey_harness_failure "the Documents receiver ignored SIGTERM"
}

# hook: the products whose runtime format has hook destinations need a hook
# receiver in this journey once their cells pass database.provision and call;
# the others deliver nothing, so the step has no command for them.
step_hook() {
	case "$CELL" in
	breg)
		journey_unreached hook "The product delivers hooks, and this journey does not start a hook receiver yet."
		CELL_OVER=1
		;;
	scheduling)
		journey_unreached hook "Stock Keycloak supplies the service catalogue token. A Scheduling event needs an appointment committed with a real approved and exchanged task grant, which this realm does not issue."
		CELL_OVER=1
		;;
	documents)
		documents_hook
		journey_pass hook
		;;
	*) journey_pass hook ;;
	esac
}

step_stop() {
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
	journey_workdir "$product" WORK
	PROJECT=$WORK/$product
	recipe "$product"
	for step in prepare issuer database start token call hook stop; do
		"step_$step" "$product"
		[[ $CELL_OVER -eq 0 ]] || break
	done
	stop_server_after_failure
	journey_cell_end
}

# ---------------------------------------------------------------------------
# Setup and the cells

NEEDS_ISSUER=0
NEEDS_POSTGRES=0
PRIMARY=()
for product in "${JOURNEY_PRODUCTS[@]}"; do
	[[ "$(field "$product" tier)" == primary ]] || continue
	[[ "$(field "$product" verifiesTokens)" == true || "$(field "$product" usesPostgres)" == true ]] || continue
	PRIMARY+=("$product")
	[[ "$(field "$product" verifiesTokens)" != true ]] || NEEDS_ISSUER=1
	[[ "$(field "$product" usesPostgres)" != true ]] || NEEDS_POSTGRES=1
done

if [[ ${#PRIMARY[@]} -gt 0 ]]; then
	journey_resolve_binaries "${PRIMARY[@]}"
	[[ $NEEDS_ISSUER -eq 0 ]] || start_keycloak
	[[ $NEEDS_POSTGRES -eq 0 ]] || start_postgres
	if [[ $NEEDS_ISSUER -eq 1 ]]; then
		keycloak_admin_login
		for product in "${PRIMARY[@]}"; do
			recipe "$product"
			keycloak_default_scope "$CLIENT" "$SCOPE"
			case "$product" in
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
	if [[ -n "$JOURNEY_PORT_BASE" ]]; then
		PORT=$((JOURNEY_PORT_BASE + 4))
		METRICS_PORT=$((JOURNEY_PORT_BASE + 5))
	else
		free_port PORT
		free_port METRICS_PORT
		[[ "$PORT" != "$METRICS_PORT" ]] || free_port METRICS_PORT
	fi
	jq -n --arg issuer "$ISSUER_KIND" --arg image "$KEYCLOAK_IMAGE" --arg realm "$REALM" \
		--arg issuerUrl "$KC_ISSUER" --arg postgres "$POSTGRES_IMAGE" --arg pgPort "$PG_PORT" \
		--arg port "$PORT" --arg metricsPort "$METRICS_PORT" \
		'def opt: if . == "" then null else . end;
		 {schema: "registry.journey-own-provider/v1", issuer: $issuer, issuerImage: $image, realm: $realm,
		  issuerUrl: ($issuerUrl | opt), postgresImage: $postgres, postgresPort: ($pgPort | opt | if . == null then null else tonumber end),
		  productPort: ($port | tonumber), productMetricsPort: ($metricsPort | tonumber),
		  containers: {issuer: "kc", postgres: "pg"}}' >"$JOURNEY_OUT/own-provider.json" ||
		journey_harness_failure "cannot write $JOURNEY_OUT/own-provider.json"
fi

for product in "${JOURNEY_PRODUCTS[@]}"; do
	walk_product "$product"
done

journey_finish
