#!/usr/bin/env bash
# mayhem/build.sh — build xdp-tools' libxdp + lib/util with sanitizers, the four fuzz harnesses
# (+ -standalone reproducers), and the functional self-test (normal flags).
# Uses the system libbpf (libbpf-dev, apt) — no network access needed; re-runnable.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export CC CXX

cd "$SRC"

# The BPF objects (dispatcher, test programs) are built with clang -target bpf and need the
# multiarch asm/ headers; configure only finds them via `$CC -print-multiarch`, which clang lacks.
MULTIARCH=$(gcc -print-multiarch 2>/dev/null || echo "$(uname -m)-linux-gnu")
export ARCH_INCLUDES="-I/usr/include/${MULTIARCH}"
LIBS="-lbpf -lelf -lz"
INC="-I$SRC/headers -I$SRC/lib/util -I$SRC/lib/libxdp $ARCH_INCLUDES"
UTIL_OBJS="lib/util/params.o lib/util/logging.o lib/util/util.o lib/util/xpcapng.o"

configure_and_make() {
  # $1 = CFLAGS. configure does not record CFLAGS in config.mk; make reads it from the
  # environment. LDFLAGS stays empty: libxdp's `$(CC) -r -nostdlib ... $(LDFLAGS)` step that
  # embeds the dispatcher BPF objects would otherwise pull the sanitizer runtime into libxdp.a.
  # Every link step that matters also passes $(CFLAGS), so the sanitizers still link.
  [ -f config.mk ] && make -C lib clean >/dev/null 2>&1 || true
  rm -f config.mk
  CFLAGS="$1" LDFLAGS= ./configure
  CFLAGS="$1" LDFLAGS= make -j"$MAYHEM_JOBS" -C lib
}

# 1) Functional self-test with the project's NORMAL flags (independent of the fuzz build).
configure_and_make "-O2 -g $COVERAGE_FLAGS"
$CC -O2 -g $COVERAGE_FLAGS $INC -DHAVE_LIBBPF_BTF__TYPE_CNT mayhem/harnesses/xdp_selftest.c \
    $UTIL_OBJS lib/libxdp/libxdp.a $LIBS $COVERAGE_FLAGS -o "$SRC/xdp-selftest"

# 2) The sanitized project (libxdp.a + lib/util objects) for the fuzz harnesses.
# -fsanitize=fuzzer-no-link: SanCov on the library itself, not just the harness TU.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
configure_and_make "$FUZZ_CFLAGS -O1"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o /tmp/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o /tmp/standalone_main.o

for h in fuzz_params fuzz_program_open fuzz_program_create fuzz_xpcapng; do
  $CC $FUZZ_CFLAGS $INC -c "mayhem/harnesses/$h.c" -o "/tmp/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "/tmp/$h.o" /tmp/lsan_off.o \
      $UTIL_OBJS lib/libxdp/libxdp.a $LIBS -o "$SRC/$h"
  $CXX $FUZZ_CFLAGS /tmp/standalone_main.o "/tmp/$h.o" /tmp/lsan_off.o \
      $UTIL_OBJS lib/libxdp/libxdp.a $LIBS -o "$SRC/$h-standalone"
done
