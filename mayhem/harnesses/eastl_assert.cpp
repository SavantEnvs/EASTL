// EASTL asserts are on in the fuzz build (build.sh passes -D_DEBUG, as upstream's Debug config
// does, so EASTL_DEBUG -> EASTL_ASSERT_ENABLED). The default handler (source/assert.cpp) prints and
// then hits EASTL_DEBUG_BREAK(), a bare trap; this one prints the expression and abort()s so the
// sanitizer/libFuzzer report it as a real crash. Linked into every fuzz and -standalone binary;
// the standalone driver also calls LLVMFuzzerInitialize.
#include <EASTL/internal/config.h>
#include <stdio.h>
#include <stdlib.h>

static void FuzzAssertionFailure(const char* expr, void*) {
  fprintf(stderr, "EASTL assertion failed: %s\n", expr);
  abort();
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  eastl::SetAssertionFailureFunction(FuzzAssertionFailure, nullptr);
  return 0;
}
