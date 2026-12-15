#!/usr/bin/env bash
# mayhem/test.sh — run upstream's own tests, all built by build.sh with normal flags:
#   - modemmeshcore/test/smoke.cpp: known-answer crypto vectors, builder/decoder round-trips, command
#     parsing; prints "  ok: <name>" per REQUIRE and aborts on the first failure.
#   - the ctest projects modemamps/tests (19), modemnmt/tests (20), modemcellular/tests (17) and
#     plugins/channelrx/demodpacket/tests (1), enumerated from their own ctest registration.
#   - the 10 radiopaging self-tests (modemradiopaging/test).
# Each test program is one CTRF test. It passes only when it exits 0 AND prints its own success line
# ("all ... tests passed", "N passed, 0 failed", "ALL PASSED", "OK (0 failures)", "PASS: ..."); the smoke
# test must also report every expected assertion. A program that exits without testing anything fails.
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

T="$SRC/mayhem/build/test"
export QT_QPA_PLATFORM=offscreen
passed=0 failed=0
log=$(mktemp)

# run_one <name> <success-regex> <cmd...>
run_one() {
  local name="$1" ok_re="$2"; shift 2
  if [ ! -x "$1" ]; then
    echo "FAIL $name: $1 missing (run mayhem/build.sh first)"; failed=$((failed + 1)); return
  fi
  "$@" >"$log" 2>&1
  local rc=$?
  if [ "$rc" -eq 0 ] && grep -Eq "$ok_re" "$log" && ! grep -Eq '^(FAIL|.*CHECK failed)' "$log"; then
    echo "ok   $name"; passed=$((passed + 1))
  else
    echo "FAIL $name (rc=$rc)"; tail -20 "$log"; failed=$((failed + 1))
  fi
}

# 1) modemmeshcore smoke test: every one of its REQUIREs must print "ok:".
SMOKE_EXPECTED=130
if [ -x "$T/modemmeshcore_smoke" ]; then
  "$T/modemmeshcore_smoke" >"$log" 2>&1; rc=$?
  n=$(grep -c '^  ok: ' "$log")
  if [ "$rc" -eq 0 ] && [ "$n" -ge "$SMOKE_EXPECTED" ] && ! grep -q 'FAIL:' "$log"; then
    echo "ok   modemmeshcore_smoke ($n assertions)"; passed=$((passed + 1))
  else
    echo "FAIL modemmeshcore_smoke (rc=$rc, $n of $SMOKE_EXPECTED assertions)"; tail -20 "$log"; failed=$((failed + 1))
  fi
else
  echo "FAIL modemmeshcore_smoke: missing (run mayhem/build.sh first)"; failed=$((failed + 1))
fi

# 2) The ctest projects: the programs each one registers, run directly so their output is checked.
for spec in modemamps-tests:19 modemnmt-tests:20 modemcellular-tests:17 plugins-channelrx-demodpacket-tests:1; do
  dir="$T/ctest-${spec%%:*}" want="${spec##*:}"
  mapfile -t cmds < <(ctest --test-dir "$dir" -N -V 2>/dev/null | sed -n 's/^[0-9]*: Test command: //p')
  if [ "${#cmds[@]}" -ne "$want" ]; then
    echo "FAIL ${spec%%:*}: ${#cmds[@]} of $want tests registered in $dir"
    failed=$((failed + want - ${#cmds[@]}))
  fi
  for c in "${cmds[@]}"; do
    run_one "$(basename "$c")" '([Pp]assed|PASS)' $c
  done
done

# 3) The radiopaging self-tests.
for t in radiopagingtest radiopaginggsctest radiopagingflextest radiopagingflexdecodertest radiopagingflexreceivertest \
         radiopagingfskmodtest radiopagingtxstreamtest radiopagingpagetest radiopagingvoiceprocessortest radiopagingcharsettest; do
  run_one "$t" '(OK \(0 failures\)|ALL PASSED| passed, 0 failed)' "$T/radiopaging/$t"
done

rm -f "$log"
# Skipped: modemcellular's 4 SIP tests (libre, sipgateway, sipregister, sippeer) need libre >= 4.13.0
# (cmake/Modules/FindLibre.cmake); the base image's Debian trixie ships libre-dev 2.0.1, so upstream's
# CMakeLists does not register them (they are only added when find_package(Libre) succeeds).
emit_ctrf sdrangel-upstream-tests "$passed" "$failed" 4
