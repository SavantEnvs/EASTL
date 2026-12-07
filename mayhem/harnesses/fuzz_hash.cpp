// eastl::hash_map / hash_multiset / string_hash_map (internal/hashtable.h, source/hashtable.cpp
// prime rehash policy) driven by an op stream and mirrored in std::unordered_map/multiset.
#include <EASTL/hash_map.h>
#include <EASTL/hash_set.h>
#include <EASTL/string_hash_map.h>
#include <EASTL/string.h>
#include <unordered_map>
#include <unordered_set>
#include <string>
#include "fuzz_input.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  FuzzInput in(d, n);
  eastl::hash_map<uint16_t, int> em; std::unordered_map<uint16_t, int> sm;
  eastl::hash_multiset<uint8_t> es; std::unordered_multiset<uint8_t> ss;
  eastl::string_hash_map<int> eh; std::unordered_map<std::string, int> sh;
  for (int ops = 0; ops < 2048 && !in.Done(); ops++) {
    uint8_t op = in.U8(); uint16_t k = in.U16() % 1024;
    switch (op % 12) {
      case 0: { int v = in.U8(); FUZZ_CHECK(em.insert(eastl::make_pair(k, v)).second == sm.insert(std::make_pair(k, v)).second); break; }
      case 1: FUZZ_CHECK(em.erase(k) == sm.erase(k)); break;
      case 2: { auto a = em.find(k); auto b = sm.find(k); FUZZ_CHECK((a == em.end()) == (b == sm.end())); if (b != sm.end()) FUZZ_CHECK(a->second == b->second); break; }
      // rehash() hands the count straight to DoRehash, whose contract is nNewBucketCount >= 2
      // (internal/hashtable.h; DoAllocateBuckets asserts n > 1), so the count is clamped to [2, 4095].
      case 3: em.rehash(2 + in.U16() % 4094); break;
      case 4: em.reserve(in.U16() % 4096); break;
      case 5: { float f = 0.25f + (in.U8() % 16) * 0.25f; em.set_max_load_factor(f); break; }
      case 6: { es.insert((uint8_t)k); ss.insert((uint8_t)k); break; }
      case 7: { FUZZ_CHECK(es.erase((uint8_t)k) == ss.erase((uint8_t)k)); break; }
      case 8: { FUZZ_CHECK(es.count((uint8_t)k) == ss.count((uint8_t)k)); break; }
      case 9: { size_t l = in.U8() % 16; if (l > in.n) l = in.n; std::string key((const char*)in.p, l); in.p += l; in.n -= l;
                int v = in.U8(); eh.insert(key.c_str(), v); sh.insert(std::make_pair(std::string(key.c_str()), v));
                auto it = eh.find(key.c_str()); FUZZ_CHECK(it != eh.end()); FUZZ_CHECK(it->second == sh[std::string(key.c_str())]);
                if (v & 1) { eh.erase(key.c_str()); sh.erase(std::string(key.c_str())); } break; }
      case 10: { eastl::hash_map<uint16_t, int> c(em); FUZZ_CHECK(c.size() == em.size()); eastl::hash_map<uint16_t, int> m(eastl::move(c)); em.swap(m); break; }
      case 11: if ((k & 63) == 0) { em.clear(); sm.clear(); } break;
    }
    FUZZ_CHECK(em.size() == sm.size() && es.size() == ss.size() && eh.size() == sh.size());
  }
  FUZZ_CHECK(em.validate() && es.validate());
  for (auto& p : sm) { auto it = em.find(p.first); FUZZ_CHECK(it != em.end() && it->second == p.second); }
  size_t cnt = 0; for (auto it = em.begin(); it != em.end(); ++it) cnt++;
  FUZZ_CHECK(cnt == sm.size());
  return 0;
}
