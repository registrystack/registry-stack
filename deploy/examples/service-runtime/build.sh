#!/usr/bin/env bash
set -euo pipefail

host="${1:-}"
if [[ $# != 1 || "$host" != /* || "$host" == *,* || -L "$host" || ! -f "$host" || ! -x "$host" ]] ||
	[[ "$(file -b "$host")" != ELF*executable* ]]; then
	printf 'Expected a regular Linux executable\n' >&2
	exit 2
fi

here="$(dirname "$(realpath "$0")")"
base=debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

# Supply only the two named inputs and the glibc runtime. Keep the loader at
# its architecture-specific path and follow Debian's symlinks into /usr.
docker run --rm --pull=never --network=none --read-only \
	--cap-drop=ALL --security-opt=no-new-privileges --user=65532:65532 \
	--mount "type=bind,src=$here/Dockerfile,dst=/Dockerfile,readonly" \
	--mount "type=bind,src=$host,dst=/compact,readonly" \
	"$base" sh -ec '
		tar -chf - --owner=0 --group=0 --mtime=@0 --transform="s,^lib,runtime/lib," \
			Dockerfile compact lib*/ld-linux-*.so.* \
			lib/*-linux-gnu/libc.so.6 lib/*-linux-gnu/libm.so.6 lib/*-linux-gnu/libgcc_s.so.1
	' | docker build --network=none --pull=false --quiet -
