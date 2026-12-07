// eastl::map / multimap / set / multiset (red-black tree: source/red_black_tree.cpp insert/erase
// rebalance and iterator stepping) driven by an op stream and mirrored in std::map/std::multiset.
#include <EASTL/map.h>
#include <EASTL/set.h>
#include <map>
#include <set>
#include "fuzz_input.h"

template <typename E, typename S>
static void SameKeys(const E& e, const S& s) {
  FUZZ_CHECK(e.size() == s.size());
  auto ei = e.begin(); auto si = s.begin();
  for (; si != s.end(); ++ei, ++si) FUZZ_CHECK(*ei == *si);
  FUZZ_CHECK(ei == e.end());
  FUZZ_CHECK(e.validate());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  FuzzInput in(d, n);
  eastl::map<uint8_t, int> em; std::map<uint8_t, int> sm;
  eastl::multiset<uint8_t> es; std::multiset<uint8_t> ss;
  eastl::multimap<uint8_t, int> emm;
  for (int ops = 0; ops < 2048 && !in.Done(); ops++) {
    uint8_t op = in.U8(); uint8_t k = in.U8();
    switch (op % 14) {
      case 0: { int v = in.U8(); bool a = em.insert(eastl::make_pair(k, v)).second; bool b = sm.insert(std::make_pair(k, v)).second; FUZZ_CHECK(a == b); break; }
      case 1: FUZZ_CHECK(em.erase(k) == sm.erase(k)); break;
      case 2: { auto a = em.find(k); auto b = sm.find(k); FUZZ_CHECK((a == em.end()) == (b == sm.end())); if (b != sm.end()) FUZZ_CHECK(a->second == b->second); break; }
      case 3: { auto a = em.lower_bound(k); auto b = sm.lower_bound(k); FUZZ_CHECK((a == em.end()) == (b == sm.end())); if (b != sm.end()) FUZZ_CHECK(a->first == b->first);
                auto c = em.upper_bound(k); auto e2 = sm.upper_bound(k); FUZZ_CHECK((c == em.end()) == (e2 == sm.end())); break; }
      case 4: { uint8_t k2 = in.U8(); if (k2 < k) { uint8_t t = k; k = k2; k2 = t; }
                em.erase(em.lower_bound(k), em.upper_bound(k2)); sm.erase(sm.lower_bound(k), sm.upper_bound(k2));
                es.erase(es.lower_bound(k), es.upper_bound(k2)); ss.erase(ss.lower_bound(k), ss.upper_bound(k2)); break; }
      case 5: { es.insert(k); ss.insert(k); emm.insert(eastl::make_pair(k, (int)ops)); break; }
      case 6: { auto it = es.find(k); auto jt = ss.find(k); FUZZ_CHECK((it == es.end()) == (jt == ss.end())); if (jt != ss.end()) { es.erase(it); ss.erase(jt); } break; }
      case 7: FUZZ_CHECK(es.erase(k) == ss.erase(k)); FUZZ_CHECK(es.count(k) == 0); emm.erase(k); break;
      case 8: { auto r = es.equal_range(k); auto q = ss.equal_range(k);
                FUZZ_CHECK((size_t)eastl::distance(r.first, r.second) == (size_t)std::distance(q.first, q.second)); break; }
      case 9: { auto h = em.lower_bound(k); int v = in.U8(); em.emplace_hint(h, k, v); sm.emplace_hint(sm.lower_bound(k), k, v); break; }
      case 10: { eastl::map<uint8_t, int> c(em); FUZZ_CHECK(c == em); eastl::map<uint8_t, int> m(eastl::move(c)); em.swap(m); FUZZ_CHECK(em == m); break; }
      case 11: { em[k] += 1; sm[k] += 1; break; }
      case 12: { // walk backwards from the end
                 auto it = es.end(); size_t cnt = 0; while (it != es.begin()) { --it; cnt++; } FUZZ_CHECK(cnt == es.size()); break; }
      case 13: if ((k & 15) == 0) { em.clear(); sm.clear(); } break;
    }
    FUZZ_CHECK(em.size() == sm.size());
  }
  FUZZ_CHECK(em.validate() && es.validate() && emm.validate());
  { auto a = em.begin(); for (auto& p : sm) { FUZZ_CHECK(a->first == p.first && a->second == p.second); ++a; } }
  SameKeys(es, ss);
  return 0;
}
