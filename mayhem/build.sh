#!/usr/bin/env bash
# mayhem/build.sh — EASTL: sanitized fuzz harnesses + the upstream EASTLTest suite.
# Runs in the commit image as `mayhem` in /mayhem. Offline: EABase and the test-only EA libraries
# come from /opt/toolchains/deps (fetched by mayhem/Dockerfile at the commits upstream pins).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
cd "$SRC"

DEPS=/opt/toolchains/deps
EABASE="$DEPS/EABase-0699a15efdfd20b6cecf02153bfa5663decb653c/src"
OUT="$SRC/build-fuzz"          # gitignored by upstream's `build*/*`
OBJ="$OUT/obj"
mkdir -p "$OBJ"

# -D_DEBUG turns EASTL_DEBUG (and with it EASTL_ASSERT_ENABLED) on, as upstream's Debug config does
# (scripts/CMake/CommonCppFlags.cmake); mayhem/harnesses/eastl_assert.cpp makes a failed assert abort().
DEFS="-D_DEBUG -DEASTL_OPENSOURCE=1 -D_CHAR16T -D_CRT_SECURE_NO_WARNINGS -D_SCL_SECURE_NO_WARNINGS"
INC="-I$SRC/include -I$EABASE/include/Common -I$SRC/mayhem/harnesses"
CXXF="-std=c++17 -O1 $DEFS $INC $SANITIZER_FLAGS $DEBUG_FLAGS"

# 1) The EASTL library (source/*.cpp) with the fuzz flags, so the fuzzed code is instrumented.
LIBOBJS=()
for f in "$SRC"/source/*.cpp; do
  o="$OBJ/lib_$(basename "${f%.cpp}").o"
  $CXX $CXXF -fsanitize=fuzzer-no-link -c "$f" -o "$o"
  LIBOBJS+=("$o")
done
$CXX $CXXF -c "$SRC/mayhem/harnesses/eastl_alloc.cpp" -o "$OBJ/eastl_alloc.o"
$CXX $CXXF -c "$SRC/mayhem/harnesses/eastl_assert.cpp" -o "$OBJ/eastl_assert.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
COMMON=("${LIBOBJS[@]}" "$OBJ/eastl_alloc.o" "$OBJ/eastl_assert.o" "$OBJ/lsan_off.o")

# 2) Each harness: a libFuzzer binary and a run-once -standalone reproducer.
for h in sort string map hash sequence fixed bitset algorithm; do
  $CXX $CXXF -fsanitize=fuzzer-no-link -c "$SRC/mayhem/harnesses/fuzz_$h.cpp" -o "$OBJ/fuzz_$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/fuzz_$h.o" "${COMMON[@]}" -o "$OUT/fuzz_$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ/fuzz_$h.o" "${COMMON[@]}" -o "$OUT/fuzz_$h-standalone"
done

# 3) Upstream's own test suite (test/EASTLTest) with normal flags, via its CMake build, offline.
fc=()
for spec in EABase:0699a15efdfd20b6cecf02153bfa5663decb653c EAAssert:e5e181255de2e883dd1f987c78ccc42ac81d3bca \
            EAStdC:fbcc34e89c63636054334888f3a5bd7ac2fd4b76 EAMain:24ca8bf09e6b47b860286fc2f4c832f4009273d1 \
            EATest:a59b372fc9cba517283ad6d060d2ab96e0ba34ac EAThread:f3c6c54d19699639a5edcf5237ea8b71aca6842c; do
  name=${spec%%:*}; fc+=("-DFETCHCONTENT_SOURCE_DIR_${name^^}=$DEPS/${name}-${spec#*:}/src")
done
cmake -S "$SRC" -B "$SRC/build-tests" -G Ninja -DCMAKE_BUILD_TYPE=Release -DEASTL_BUILD_TESTS=ON \
  -DFETCHCONTENT_FULLY_DISCONNECTED=ON "${fc[@]}" \
  -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build "$SRC/build-tests" -j"$MAYHEM_JOBS" --target EASTLTest
