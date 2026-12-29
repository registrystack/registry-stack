#!/usr/bin/env bash
# Point RUSTC_WRAPPER at the compile cache, or leave the job a plain build.
# Every path exits 0: a missing cache must never fail a job.
set -uo pipefail

version=0.12.0
archive_sha256=b0e89ead6899224a4ba2b90e9073bf1ce036d95bab30f3dc33c1e1468bc4ad44
binary_sha256=e381a9675f971082a522907b8381c1054777ea60511043e4c67de5dfddff3029

root="${HOME}/.cache/registry-compile-cache"
sccache="${root}/bin/sccache"
work="${RUNNER_TEMP}/compile-cache"

plain_build() {
  printf '::notice title=Compile cache::%s This job compiles every crate itself.\n' "$1"
  exit 0
}

pinned() {
  printf '%s  %s\n' "$1" "$2" | sha256sum --check --strict --status 2>/dev/null
}

[[ "$(uname -s)-$(uname -m)" == Linux-x86_64 ]] || plain_build "No build of sccache is pinned for this runner."
mkdir -p "${work}" || plain_build "The runner has no place for the compile cache."

# The blob carries the binary, so an ordinary job downloads nothing else.
if ! pinned "${binary_sha256}" "${sccache}"; then
  [[ "${COMPILE_CACHE_FILL:-false}" == true ]] || plain_build "Main has published no compile cache for this toolchain."
  name="sccache-v${version}-x86_64-unknown-linux-musl"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 --max-time 120 \
    --output "${work}/sccache.tar.gz" \
    "https://github.com/mozilla/sccache/releases/download/v${version}/${name}.tar.gz" ||
    ! pinned "${archive_sha256}" "${work}/sccache.tar.gz"; then
    plain_build "The pinned sccache release did not download."
  fi
  mkdir -p "${root}/bin"
  tar -xzf "${work}/sccache.tar.gz" -C "${root}/bin" --strip-components=1 "${name}/sccache"
  pinned "${binary_sha256}" "${sccache}" || plain_build "The sccache release does not hold the pinned binary."
fi

# cc-rs also caches the C sources of -sys crates, when the wrapper is named sccache.
# The wrapper carries its own settings: some scripts pass on only RUSTC_WRAPPER.
# It needs bash. Ubuntu's sh is dash, which does not pass on a variable whose name
# has a hyphen, and Cargo names a test's binary in CARGO_BIN_EXE_breg-mcp.
wrapper="${work}/sccache"
write_wrapper() {
  {
    printf '#!/bin/bash\n'
    printf "real='%s'\n" "${sccache}"
    printf "export SCCACHE_DIR='%s' SCCACHE_SERVER_UDS='%s'\n" "${root}/objects" "${work}/server.sock"
    cat "${GITHUB_ACTION_PATH}/rustc-wrapper.sh"
  } >"${wrapper}" && chmod 755 "${wrapper}" &&
    cp "${GITHUB_ACTION_PATH}/build-script.sh" "${work}/build-script.sh"
}
write_wrapper || plain_build "The compiler wrapper could not be written."

start_server() {
  mkdir -p "${root}/objects" &&
    "${wrapper}" --registry-compile-cache --start-server &&
    "${wrapper}" --registry-compile-cache --show-stats
}
start_server >/dev/null 2>&1 || plain_build "The sccache server did not start."

# An object with a later time than this file was used or written by this job.
find "${root}/objects" -type f -printf '%f\n' >"${work}/restored"
touch "${work}/started"
{
  printf 'RUSTC_WRAPPER=%s\n' "${wrapper}"
  printf 'COMPILE_CACHE_FILL=%s\n' "${COMPILE_CACHE_FILL:-false}"
} >>"${GITHUB_ENV}"
printf 'Restored %s objects, %s.\n' "$(wc -l <"${work}/restored")" "$(du -sh "${root}/objects" | cut -f1)"
