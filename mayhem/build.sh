#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# earlyoom is six C files and a one-line Makefile rule (`$(CC) ... -o earlyoom *.c`); there is no
# library. The harnesses link every upstream source except main.c (the daemon's main/poll loop),
# compiled here with the sanitizer + debug flags, using upstream's own CFLAGS std (-std=gnu99).
LIB_SRCS="globals.c kill.c meminfo.c msg.c proc_pid.c"
COMMON="-std=gnu99 -I$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"

# Leak detection off (ASan/UBSan stay on): linked into every sanitized binary.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"

# 1+2) libFuzzer harnesses (the project sources are compiled into each, instrumented) and their
#      run-once standalone reproducers.
for h in fuzz_find_largest_process fuzz_parse_term_kill_tuple; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $COMMON \
      "$SRC/mayhem/harnesses/$h.c" $LIB_SRCS "$OUT/lsan_off.o" -lm -o "$OUT/$h"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $COMMON "$STANDALONE_FUZZ_MAIN" \
      "$SRC/mayhem/harnesses/$h.c" $LIB_SRCS "$OUT/lsan_off.o" -lm -o "$OUT/$h-standalone"
done

# AFL file-input target: parse_meminfo() fatal()s (exit) on a malformed /proc/meminfo by design, so it
# is a run-once program instrumented with afl-clang-fast (its own reproducer, no -standalone).
afl-clang-fast++ $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off_afl.o"
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS $COMMON \
    "$SRC/mayhem/harnesses/parse_meminfo_file.c" $LIB_SRCS "$OUT/lsan_off_afl.o" -lm -o "$OUT/parse_meminfo_file"

# 3) The functional oracle, with upstream's NORMAL flags (no sanitizers): upstream's own `make earlyoom`
#    (the daemon, for the CLI checks) and the known-answer test program over the same sources.
#    VERSION is passed explicitly so the build does not depend on `git describe`.
env -u CFLAGS -u LDFLAGS make -C "$SRC" earlyoom VERSION=v0-mayhem CC="$CC" CFLAGS="-Wall -std=gnu99 -O2 $COVERAGE_FLAGS -DVERSION=\\\"v0-mayhem\\\""
$CC -std=gnu99 -O2 $COVERAGE_FLAGS -I"$SRC" "$SRC/mayhem/tests/known_answer.c" $LIB_SRCS -lm -o "$OUT/known_answer"

# 4) Upstream's own functional suite (`make test` runs `go test -v`): the cgo test package in the repo
#    root (testsuite_*.go) compiles the same C sources with -DCGO. Compiled here into a test binary that
#    test.sh runs from $SRC. Modules resolve offline from the pre-filled $GOMODCACHE (Dockerfile: GOPROXY
#    is the file:// cache, GOFLAGS=-mod=readonly so go.mod/go.sum are never rewritten).
CGO_ENABLED=1 CC="$CC" CGO_CFLAGS="-O2 $COVERAGE_FLAGS" CGO_LDFLAGS="$COVERAGE_FLAGS" \
    go test -c -o "$OUT/earlyoom.test" .
