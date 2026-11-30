#!/usr/bin/env bash
# mayhem/test.sh — run the known-answer self-test (built by mayhem/build.sh with normal flags):
# parse_cmdline_args() results, libxdp opening lib/testing/xdp_pass.o (name, run priority,
# chain-call actions, xdp_program__create) and the pcapng writer's output. Emits CTRF.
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

EXPECTED=30
if [ ! -x ./xdp-selftest ] || [ ! -f lib/testing/xdp_pass.o ]; then
  echo "xdp-selftest or lib/testing/xdp_pass.o missing — run mayhem/build.sh first" >&2
  emit_ctrf xdp-selftest 0 "$EXPECTED"
  exit 1
fi

out=$(./xdp-selftest lib/testing/xdp_pass.o 2>&1); rc=$?
echo "$out"
passed=$(grep -c '^PASS ' <<<"$out")
failed=$(grep -c '^FAIL ' <<<"$out")
# Checks that never printed (crash, early exit) count as failures.
missing=$(( EXPECTED - passed - failed ))
[ "$missing" -gt 0 ] && failed=$(( failed + missing ))
grep -q '^SUMMARY failures=0$' <<<"$out" || [ "$failed" -gt 0 ] || failed=1
[ "$rc" -eq 0 ] || [ "$failed" -gt 0 ] || failed=1
emit_ctrf xdp-selftest "$passed" "$failed"
