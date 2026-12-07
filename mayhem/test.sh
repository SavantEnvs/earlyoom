#!/usr/bin/env bash
#
# mayhem/test.sh — earlyoom's functional oracle (everything built by mayhem/build.sh, normal flags):
#   * mayhem/out/earlyoom.test: upstream's own suite (`make test` = `go test -v`; testsuite_*.go, a cgo
#     package over the C sources), run with -test.v from the repo root as upstream runs it (it execs
#     ./earlyoom). Every `--- PASS/FAIL/SKIP` line, subtests included, is counted. Like `go test -v`, it
#     runs the Test* functions only, not the Benchmark* ones.
#   * mayhem/out/known_answer: supplementary known-answer tests of the parsers and victim selection.
#   * ./earlyoom: CLI checks with asserted output (help, version, option-value errors and exit codes).
# Never compiles; exits non-zero iff a test failed. Emits a CTRF report.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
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

GOT="$SRC/mayhem/out/earlyoom.test"
KAT="$SRC/mayhem/out/known_answer"
EO="$SRC/earlyoom"
for b in "$GOT" "$KAT" "$EO"; do
  [ -x "$b" ] || { echo "missing $b — run mayhem/build.sh first" >&2; emit_ctrf go-test 0 1; exit 1; }
done

passed=0 failed=0 skipped=0

# 1) Upstream's Go suite.
go_out=$("$GOT" -test.v 2>&1); go_rc=$?
echo "$go_out"
gp=$(grep -Ec '^[[:space:]]*--- PASS: ' <<<"$go_out")
gf=$(grep -Ec '^[[:space:]]*--- FAIL: ' <<<"$go_out")
gs=$(grep -Ec '^[[:space:]]*--- SKIP: ' <<<"$go_out")
passed=$((passed + gp)); failed=$((failed + gf)); skipped=$((skipped + gs))
# The suite must have run to completion: exit 0, a final PASS line, and every test reported.
if [ "$go_rc" -ne 0 ] || ! grep -q '^PASS$' <<<"$go_out" || [ $((gp + gs)) -lt 70 ]; then
  echo "FAIL go-test: rc=$go_rc passed=$gp skipped=$gs (expected rc 0, PASS, >= 70 reported)"
  [ "$gf" -gt 0 ] || failed=$((failed + 1))
fi

# 2) Supplementary known-answer tests.
kat_out=$("$KAT" 2>&1); kat_rc=$?
echo "$kat_out"
p=$(grep -c '^PASS ' <<<"$kat_out"); f=$(grep -c '^FAIL ' <<<"$kat_out")
passed=$((passed + p)); failed=$((failed + f))
# The program must have run to completion with every case reported.
if [ "$kat_rc" -ne 0 ] || ! grep -q '^DONE failed=0$' <<<"$kat_out" || [ "$p" -lt 25 ]; then
  echo "FAIL known_answer: rc=$kat_rc passed=$p (expected >= 25 and DONE failed=0)"; failed=$((failed + 1))
fi

# check <name> <expected-rc> <regex-on-combined-output> -- <cmd...>
check() {
  local name="$1" want_rc="$2" pat="$3"; shift 4
  local out rc
  out=$("$@" 2>&1); rc=$?
  if [ "$rc" -eq "$want_rc" ] && grep -Eq -- "$pat" <<<"$out"; then
    echo "PASS $name"; passed=$((passed + 1))
  else
    echo "FAIL $name: rc=$rc (want $want_rc), output:"; echo "$out" | head -5; failed=$((failed + 1))
  fi
}
check cli_help 0 '^Usage: .*earlyoom \[OPTION\]' -- "$EO" -h
check cli_version 0 '^earlyoom v0-mayhem$' -- "$EO" -v
check cli_m_over_limit 15 'fatal: -m: value 100\.000000 exceeds limit 99' -- "$EO" -m 100
check cli_s_garbage 16 "fatal: -s: trailing garbage 'x'" -- "$EO" -s 5x
check cli_m_zero 15 'fatal: -m: both SIGTERM and SIGKILL values are zero' -- "$EO" -m 0,0
check cli_extra_arg 13 "fatal: extra argument not understood: 'bogus'" -- "$EO" bogus

emit_ctrf go-test "$passed" "$failed" "$skipped"
