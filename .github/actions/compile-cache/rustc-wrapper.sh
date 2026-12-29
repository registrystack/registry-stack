# shellcheck shell=bash
# start.sh writes the lines above. Cargo runs this file in place of rustc.
export SCCACHE_CACHE_SIZE=10G SCCACHE_IDLE_TIMEOUT=0 SCCACHE_IGNORE_SERVER_IO_ERROR=1
# Preprocess C sources on every run: the shortcut can miss a header that appears later.
export SCCACHE_DIRECT=false

if [ "${1:-}" = --registry-compile-cache ]; then
  shift
  # shellcheck disable=SC2154 # start.sh assigns it.
  exec "$real" "$@"
fi

# Cargo compiles a downloaded crate from its own directory and this repository's
# crates from the workspace root. Only downloaded crates use the cache. The
# compiler or clippy itself always judges the code under review.
case "$PWD" in
*/registry/src/index.crates.io-*/* | */git/checkouts/*/*) ;;
*) exec "$@" ;;
esac

# The libraries whose C build takes most of a minute in every job.
case "${CARGO_PKG_NAME:-}: $*" in
"aws-lc-fips-sys: "*"--crate-name build_script_"* | \
  "aws-lc-sys: "*"--crate-name build_script_"* | \
  "pg_query: "*"--crate-name build_script_"*)
  "$@" || exit
  name='' directory='' suffix='' previous=''
  for argument in "$@"; do
    case "$previous" in
    --crate-name) name=$argument ;;
    --out-dir) directory=$argument ;;
    esac
    case "$argument" in extra-filename=*) suffix=${argument#extra-filename=} ;; esac
    previous=$argument
  done
  script=$directory/$name$suffix
  # On any surprise the real build script stays in place.
  if [ -x "$script" ] && {
    printf "#!/bin/bash\nreal='%s'\nobjects='%s'\n" "$script.real" "$SCCACHE_DIR"
    cat "${0%/*}/build-script.sh"
  } >"$script.stored" && chmod 755 "$script.stored" && ln -f "$script" "$script.real"; then
    mv -f "$script.stored" "$script"
  fi
  exit 0
  ;;
esac

# sccache puts every CARGO_ variable in the key. Cargo has already turned these
# into compiler arguments, or no compiler reads them.
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_RUSTC_WRAPPER CARGO_TERM_COLOR \
  CARGO_NET_OFFLINE CARGO_INCREMENTAL CARGO_PROFILE_DEV_DEBUG CARGO_PROFILE_TEST_DEBUG \
  CARGO_FUZZ_VERSION CARGO_LLVM_COV_VERSION

"$real" "$@"
status=$?
# 2 is sccache's own failure, before any compiler ran. rustc exits 1 or 101.
[ "$status" -ne 2 ] || exec "$@"
exit "$status"
