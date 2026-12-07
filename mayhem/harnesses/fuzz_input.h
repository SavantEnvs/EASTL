// Small byte reader shared by the EASTL harnesses: every op/argument comes from the fuzz input,
// and an exhausted input reads as zeros (so the op loop ends on Done()).
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>

struct FuzzInput {
  const uint8_t* p; size_t n;
  FuzzInput(const uint8_t* d, size_t s) : p(d), n(s) {}
  bool Done() const { return n == 0; }
  uint8_t U8() { if (!n) return 0; uint8_t v = *p++; n--; return v; }
  uint16_t U16() { uint16_t a = U8(); return (uint16_t)(a | (U8() << 8)); }
  uint32_t U32() { uint32_t a = U16(); return a | ((uint32_t)U16() << 16); }
  // value in [0, bound]; bound==0 -> 0
  size_t Upto(size_t bound) { return bound ? (size_t)U16() % (bound + 1) : 0; }
};

#define FUZZ_CHECK(c) do { if (!(c)) { fprintf(stderr, "check failed: %s at %s:%d\n", #c, __FILE__, __LINE__); abort(); } } while (0)
