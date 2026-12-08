#!/usr/bin/env bash
#
# mayhem/build.sh — build tinc's fuzz harnesses and its cmocka unit-test suite.
#
# Runs in the commit image as `mayhem` in /mayhem; offline-safe and re-runnable (meson trees are
# configured once, then ninja does incremental builds). Two independent meson builds, both under
# mayhem/ and gitignored by mayhem/.gitignore:
#   mayhem/build-fuzz  tinc's static libs with $SANITIZER_FLAGS + SanCov + DWARF 3 (fuzzed code)
#   mayhem/build-test  tinc with upstream's normal flags + cmocka unit tests (run by mayhem/test.sh)
# crypto=nolegacy uses tinc's bundled ed25519/chacha-poly1305 (no external crypto); curses/readline,
# docs and miniupnpc are off so meson never reaches for a wrap download. The fuzz build links the
# system zlib/LZO/LZ4 (apt, in the Dockerfile) so the sptps_record target reaches every
# uncompress_packet() backend; the unit-test build leaves compression off, as before.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export CC CXX

cd "$SRC"
OPTS=(--buildtype=plain -Dcrypto=nolegacy
      -Dcurses=disabled -Dreadline=disabled -Ddocs=disabled -Dsystemd=disabled
      -Dminiupnpc=disabled -Dvde=disabled -Dhardening=false -Dwrap_mode=nodownload)

# tinc stores every splay/list callback as a generic function pointer (splay_compare_t,
# splay_action_t) and calls it through that type; UBSan's `function` check reports each such call
# (on every input, in every target). It is the one check relaxed; ASan and the rest of UBSan halt.
UBSAN_RELAX=""
case "$SANITIZER_FLAGS" in *undefined*|*function*) UBSAN_RELAX="-fno-sanitize=function" ;; esac
FUZZ_CFLAGS="$SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS"
# SanCov for the project code too, so coverage feedback reaches tinc and not just the harness.
COV_CFLAGS="-fsanitize=fuzzer-no-link"

# 1) Sanitized + instrumented build of tinc's static libraries.
BF=mayhem/build-fuzz
if [ ! -f "$BF/build.ninja" ]; then
  CFLAGS="$FUZZ_CFLAGS $COV_CFLAGS" LDFLAGS="$SANITIZER_FLAGS" \
    meson setup "$BF" . "${OPTS[@]}" -Dzlib=enabled -Dlzo=enabled -Dlz4=enabled -Dtests=disabled
fi
ninja -C "$BF" -j"$MAYHEM_JOBS" src/tincd src/tinc

LIBS=(-Wl,--start-group "$BF/src/libtincd.a" "$BF/src/libcommon.a" "$BF/src/libtinc_crypto.a"
      "$BF/src/ed25519/libed25519.a" "$BF/src/chacha-poly1305/libchacha_poly.a" -Wl,--end-group -lz -llzo2 -llz4 -lm)
INC=(-iquote src -I"$BF/src/include")

# 2) Harnesses: libFuzzer binary + run-once standalone reproducer each.
OBJ=mayhem/build-fuzz/harness-obj
mkdir -p "$OBJ"
$CC $FUZZ_CFLAGS -c mayhem/lsan_off.c -o "$OBJ/lsan_off.o"
$CC $FUZZ_CFLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"

build_harness() { # <target> <source> [extra cflags...]
  local t="$1" src="$2"; shift 2
  $CC $FUZZ_CFLAGS "$@" "${INC[@]}" $LIB_FUZZING_ENGINE "mayhem/harnesses/$src" "$OBJ/lsan_off.o" \
      "${LIBS[@]}" -o "/mayhem/fuzz_$t"
  $CC $FUZZ_CFLAGS "$@" "${INC[@]}" "mayhem/harnesses/$src" "$OBJ/standalone_main.o" "$OBJ/lsan_off.o" \
      "${LIBS[@]}" -o "/mayhem/fuzz_$t-standalone"
}
build_harness str2net        fuzz_str2net.c
build_harness config         fuzz_config.c
build_harness proxy          fuzz_proxy.c
build_harness sptps_stream   fuzz_sptps.c
build_harness sptps_datagram fuzz_sptps.c -DFUZZ_SPTPS_DATAGRAM=1
build_harness ecdsa_key      fuzz_ecdsa_key.c
build_harness protocol       fuzz_protocol.c
build_harness meta           fuzz_meta.c
build_harness route          fuzz_route.c
build_harness sptps_record   fuzz_sptps_record.c

# 3) Upstream's cmocka unit tests, normal flags (independent of the fuzz build). The test
#    executables are build_by_default:false, so build exactly the ones `meson test` will run.
BT=mayhem/build-test
if [ ! -f "$BT/build.ninja" ]; then
  env -u CFLAGS -u LDFLAGS CFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" \
    meson setup "$BT" . "${OPTS[@]}" -Dzlib=disabled -Dlzo=disabled -Dlz4=disabled -Dtests=enabled
fi
TEST_TARGETS=()
mapfile -t TEST_TARGETS < <(meson introspect --tests "$BT" | python3 -c '
import json, os, sys
for t in json.load(sys.stdin):
    if any(s == "unit" or s.endswith(":unit") for s in t.get("suite", [])):
        print(os.path.relpath(t["cmd"][0], sys.argv[1]))
' "$BT")
[ "${#TEST_TARGETS[@]}" -gt 0 ] || { echo "build.sh: no unit tests found in $BT" >&2; exit 1; }
ninja -C "$BT" -j"$MAYHEM_JOBS" src/tincd src/tinc "${TEST_TARGETS[@]}"
