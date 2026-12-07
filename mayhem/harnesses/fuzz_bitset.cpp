// eastl::bitset<N> (word-array shifts, find_first/next/last/prev, flip/set/reset) for several N,
// mirrored in std::bitset, and eastl::bitvector push/insert/erase/resize mirrored in std::vector<bool>.
#include <EASTL/bitset.h>
#include <EASTL/bitvector.h>
#include <bitset>
#include <vector>
#include "fuzz_input.h"

template <size_t N>
static void Same(const eastl::bitset<N>& e, const std::bitset<N>& s) {
  for (size_t i = 0; i < N; i++) FUZZ_CHECK(e.test(i) == s.test(i));
  FUZZ_CHECK(e.count() == s.count());
  FUZZ_CHECK(e.any() == s.any() && e.none() == s.none() && e.all() == s.all());
  // find_first/next must enumerate exactly the set bits, find_last/prev them in reverse
  size_t c = 0;
  for (size_t i = e.find_first(); i < N; i = e.find_next(i)) { FUZZ_CHECK(s.test(i)); c++; }
  FUZZ_CHECK(c == s.count());
  c = 0;
  for (size_t i = e.find_last(); i < N; i = e.find_prev(i)) { FUZZ_CHECK(s.test(i)); c++; }
  FUZZ_CHECK(c == s.count());
}

template <size_t N>
static void RunBitset(FuzzInput& in) {
  eastl::bitset<N> e; std::bitset<N> s;
  for (int ops = 0; ops < 256 && !in.Done(); ops++) {
    uint8_t op = in.U8(); size_t i = in.U16() % N;
    switch (op % 9) {
      case 0: e.set(i); s.set(i); break;
      case 1: e.reset(i); s.reset(i); break;
      case 2: e.flip(i); s.flip(i); break;
      case 3: e.flip(); s.flip(); break;
      case 4: { size_t k = in.U16() % (N + 70); e <<= k; s <<= k; break; }
      case 5: { size_t k = in.U16() % (N + 70); e >>= k; s >>= k; break; }
      case 6: { uint32_t w = in.U32(); eastl::bitset<N> e2(w); std::bitset<N> s2(w); e ^= e2; s ^= s2; break; }
      case 7: { eastl::bitset<N> e2(e); e2 >>= (i % 9); e &= ~e2; std::bitset<N> s2(s); s2 >>= (i % 9); s &= ~s2; break; }
      case 8: { eastl::bitset<N> e2 = e << (i % 65); std::bitset<N> s2 = s << (i % 65); e |= e2; s |= s2; break; }
    }
    Same(e, s);
  }
  if (N <= 32) FUZZ_CHECK(e.to_ulong() == s.to_ulong());
}

static void RunBitvector(FuzzInput& in) {
  eastl::bitvector<> e; std::vector<bool> s;
  for (int ops = 0; ops < 512 && !in.Done(); ops++) {
    uint8_t op = in.U8(); bool b = op & 0x80; size_t pos = in.Upto(s.size());
    switch (op % 6) {
      case 0: e.push_back(b); s.push_back(b); break;
      case 1: if (!s.empty()) { e.pop_back(); s.pop_back(); } break;
      case 2: e.insert(e.begin() + pos, b); s.insert(s.begin() + pos, b); break;
      case 3: if (pos < s.size()) { e.erase(e.begin() + pos); s.erase(s.begin() + pos); } break;
      case 4: { size_t k = in.U16() % 700; e.resize(k, b); s.resize(k, b); break; }
      case 5: if (pos < s.size()) { e.set(pos, b); s[pos] = b; } break;
    }
    FUZZ_CHECK(e.size() == s.size());
  }
  for (size_t i = 0; i < s.size(); i++) FUZZ_CHECK(e[i] == s[i]);
  FUZZ_CHECK(e.validate());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 1) return -1;
  FuzzInput in(d, n);
  switch (in.U8() % 6) {
    case 0: RunBitset<7>(in); break;
    case 1: RunBitset<32>(in); break;
    case 2: RunBitset<64>(in); break;
    case 3: RunBitset<65>(in); break;
    case 4: RunBitset<200>(in); break;
    case 5: RunBitvector(in); break;
  }
  return 0;
}
