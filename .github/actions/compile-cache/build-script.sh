# shellcheck shell=bash
# shellcheck disable=SC2154 # The lines above assign real and objects.
# rustc-wrapper.sh writes the lines above and puts this file in place of the
# build script of a large C library. Cargo then runs it. It stores what the real
# build script wrote and printed, and gives that back to the next job that
# would run it with the same inputs. sccache alone cannot: these builds also
# configure, generate assembly and link, and that is most of their time.
export LC_ALL=C

# OUT_DIR holds Cargo's hash of the crate, its features, its profile, rustc and
# every build dependency. The rest is what a C build reads around the crate.
inputs() {
  env | grep -E '^(CARGO_|DEP_|AWS_LC_|CC|CXX|AR|RANLIB|CFLAGS|CXXFLAGS|CPPFLAGS|LDFLAGS|ASM|CMAKE|GO|HOST=|HOST_|TARGET=|TARGET_|BINDGEN|LIBCLANG|LLVM|CLANG|CRATE_|OPT_LEVEL=|DEBUG=|PROFILE=|OUT_DIR=|RUST)' |
    grep -vE '^(CARGO_MAKEFLAGS|CARGO_BUILD_JOBS|CARGO_TARGET_DIR|CARGO_BUILD_TARGET_DIR|CARGO_BUILD_RUSTC_WRAPPER|CARGO_TERM_COLOR|CARGO_NET_OFFLINE|CARGO_FUZZ_VERSION|CARGO_LLVM_COV_VERSION)=' |
    sort
  cat /etc/os-release
  for tool in cc c++ ld cmake go perl clang; do
    printf '%s: ' "$tool"
    "$tool" "$([ "$tool" = go ] && echo version || echo --version)" 2>&1 | head -n 3
  done
}

[ -n "${OUT_DIR:-}" ] || exec "$real" "$@"
key=$(inputs | sha256sum | cut -c1-64)
entry=$objects/$(printf %.1s "$key")/$(printf %.1s "${key#?}")/$key
printed=.compile-cache-printed

if [ -f "$entry" ] && tar -xzf "$entry" -C "$OUT_DIR" 2>/dev/null; then
  # The time tells the job's report that this entry was used.
  touch "$entry"
  cat "$OUT_DIR/$printed"
  exit 0
fi

"$real" "$@" >"$OUT_DIR/$printed"
status=$?
cat "$OUT_DIR/$printed"
[ "$status" -eq 0 ] || exit "$status"

# Nothing downstream reads the object files or CMake's and Go's own working files.
part=$entry.$$
store() {
  mkdir -p "${entry%/*}" &&
    GZIP=-1 tar -czf "$part" -C "$OUT_DIR" --exclude='*.o' --exclude=CMakeFiles --exclude=./go-cache . &&
    mv "$part" "$entry"
}
store 2>/dev/null || rm -f "$part"
exit 0
