#!/usr/bin/env bash
set -euo pipefail

# Build Registry Stack commands from this checkout and link it into an
# install directory, so unreleased changes are testable as plain commands.
# The published product installers only install tagged release assets; this
# script covers the gap for local working-tree builds.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/.." && pwd)"

profile="release"
only=""
install_dir="${REGISTRY_INSTALL_DIR:-$HOME/.local/bin}"

usage() {
	cat <<'EOF'
Build Registry Stack binaries from source and link them as local commands.

Usage:
  scripts/install-local.sh [--only flow|flow-checker] [--profile <profile>] [--install-dir <dir>]

The commands are absolute symlinks into the cargo target directory, so a
rebuild plus a rerun of this script refreshes every command at once.

Options:
  --only flow             Build and link flow, flow-runtime and flow-host from source.
  --only flow-checker     Build and link only flow for offline authoring.
  --profile <profile>     Cargo profile to build with. Default: release.
                          The dev profile lands in target/debug; a custom
                          profile such as ci lands in target/<profile>.
  --install-dir <dir>     Directory to link the commands into.
                          Default: $HOME/.local/bin, or $REGISTRY_INSTALL_DIR
                          when set.

Default commands:
  breg bregctl casework caseworkctl discovery discoveryctl evidence
  evidence-oid4vci evidencectl registry-manifest
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--profile | --install-dir | --only)
		if [ "$#" -lt 2 ]; then
			printf '%s needs a value.\n' "$1" >&2
			exit 2
		fi
		case "$1" in
		--profile) profile="$2" ;;
		--install-dir) install_dir="$2" ;;
		--only)
			case "$2" in
			flow | flow-checker) only="$2" ;;
			*)
				printf '%s\n' 'Use --only flow or --only flow-checker.' >&2
				exit 2
				;;
			esac
			;;
		esac
		shift 2
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		printf 'unknown argument: %s\n' "$1" >&2
		printf 'usage: scripts/install-local.sh [--only flow|flow-checker] [--profile <profile>] [--install-dir <dir>]\n' >&2
		exit 2
		;;
	esac
done

case "$profile" in
dev) target_subdir="debug" ;;
*) target_subdir="$profile" ;;
esac
cd "$repo_root"

if [ -n "$only" ]; then
	target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
	if [[ "$target_dir" != /* ]]; then
		target_dir="$repo_root/$target_dir"
	fi
	bin_dir="$target_dir/$target_subdir"
	binaries=(flow)
	if [ "$only" = flow ]; then
		binaries+=(flow-runtime flow-host)
	fi
	for binary in "${binaries[@]}"; do
		dest="$install_dir/$binary"
		if [ -e "$dest" ] || [ -L "$dest" ]; then
			if [ ! -L "$dest" ] || [ "$(readlink "$dest")" != "$bin_dir/$binary" ]; then
				printf 'Already installed at %s. Choose a separate --install-dir.\n' "$dest" >&2
				exit 1
			fi
		fi
	done
	cargo build --locked --profile "$profile" --target-dir "$target_dir" \
		-p registry-flowctl --bin flow
	if [ "$only" = flow ]; then
		build=(cargo build)
		if [[ $(uname -s) == Darwin ]]; then
			build=(python3 -B scripts/build_flow_local.py)
		fi
		"${build[@]}" --locked --profile "$profile" --target-dir "$target_dir" \
			--manifest-path crates/registry-flow/Cargo.toml --bin flow-runtime
		"${build[@]}" --locked --profile "$profile" --target-dir "$target_dir" \
			--manifest-path crates/registry-flow/Cargo.toml -p registry-flow-host --bin flow-host
	fi
else
	bin_dir="$repo_root/target/$target_subdir"
	binaries=(
		breg
		bregctl
		casework
		caseworkctl
		discovery
		discoveryctl
		evidence
		evidence-oid4vci
		evidencectl
		registry-manifest
	)

	# The invocation grouping follows release/scripts/build-release-binaries.sh.
	# bregctl enables authoring-only tooling features on its server library.
	# Build the server separately to keep its production feature set.
	cargo build --locked --profile "$profile" \
		-p registry-manifest-cli \
		-p registry-evidence \
		-p registry-evidencectl \
		-p registry-evidence-oid4vci \
		-p registry-discovery \
		-p registry-discoveryctl \
		-p registry-casework \
		-p registry-caseworkctl

	cargo build --locked --profile "$profile" \
		-p registry-breg --bin breg --features runtime

	cargo build --locked --profile "$profile" \
		-p registry-bregctl
fi

for binary in "${binaries[@]}"; do
	if [ ! -x "$bin_dir/$binary" ]; then
		printf 'The %s profile build produced no executable %s at %s.\n' \
			"$profile" "$binary" "$bin_dir/$binary" >&2
		exit 1
	fi
done

mkdir -p "$install_dir"
for binary in "${binaries[@]}"; do
	dest="$install_dir/$binary"
	if [ -e "$dest" ] && [ ! -L "$dest" ]; then
		printf 'Replacing %s, which was a file rather than a symlink.\n' "$dest"
	fi
	ln -sfn "$bin_dir/$binary" "$dest"
	printf '%s -> %s\n' "$dest" "$bin_dir/$binary"
done

case ":$PATH:" in
*":$install_dir:"*) ;;
*) printf 'Add %s to PATH to run these commands from any shell.\n' "$install_dir" >&2 ;;
esac
