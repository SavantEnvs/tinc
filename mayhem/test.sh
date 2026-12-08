#!/usr/bin/env bash
#
# mayhem/test.sh — run tinc's own cmocka unit-test suite (test/unit, built by mayhem/build.sh with
# normal flags) and report CTRF counts. The tests assert concrete values (subnet parsing, proxy
# request bytes, netutl, splay tree, graph, ...), and the two "should fail" tests must abort.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

BT=mayhem/build-test
if [ ! -f "$BT/build.ninja" ]; then
  echo "test.sh: $BT is missing — run mayhem/build.sh first" >&2
  emit_ctrf "meson-cmocka" 0 1
  exit 1
fi

out="$(meson test -C "$BT" --no-rebuild --suite unit --print-errorlogs 2>&1)"
rc=$?
echo "$out"
count() { echo "$out" | sed -n "s/^$1:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p" | tail -1; }
ok=$(count 'Ok'); xfail=$(count 'Expected Fail'); fail=$(count 'Fail'); xpass=$(count 'Unexpected Pass')
skip=$(count 'Skipped'); tout=$(count 'Timeout')
passed=$(( ${ok:-0} + ${xfail:-0} ))
failed=$(( ${fail:-0} + ${xpass:-0} + ${tout:-0} ))
if [ $(( passed + failed )) -eq 0 ] || { [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; }; then
  failed=$(( failed + 1 ))   # no results or runner error: never report a pass
fi
emit_ctrf "meson-cmocka" "$passed" "$failed" "${skip:-0}"
