// Fixed-capacity and adaptor containers: fixed_vector / fixed_string / fixed_list / fixed_map /
// fixed_hash_map with overflow enabled (crossing the fixed-pool / heap boundary; source/fixed_pool.cpp),
// vector_map and ring_buffer, mirrored in std:: containers.
#include <EASTL/fixed_vector.h>
#include <EASTL/fixed_string.h>
#include <EASTL/fixed_list.h>
#include <EASTL/fixed_map.h>
#include <EASTL/fixed_hash_map.h>
#include <EASTL/vector_map.h>
#include <EASTL/bonus/ring_buffer.h>
#include <EASTL/vector.h>
#include <vector>
#include <map>
#include <list>
#include <deque>
#include <string>
#include <unordered_map>
#include "fuzz_input.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  FuzzInput in(d, n);
  eastl::fixed_vector<int, 8, true> fv; std::vector<int> sv;
  eastl::fixed_string<char, 16, true> fs; std::string ss;
  eastl::fixed_list<int, 8, true> fl; std::list<int> sl;
  eastl::fixed_map<uint8_t, int, 8, true> fm; std::map<uint8_t, int> sm;
  eastl::fixed_hash_map<uint8_t, int, 8, 7, true> fh; std::unordered_map<uint8_t, int> sh;
  eastl::vector_map<uint8_t, int> vm; std::map<uint8_t, int> vmr;
  eastl::ring_buffer<int, eastl::vector<int>> rb(4); std::deque<int> rq; size_t cap = 4;
  for (int ops = 0; ops < 2048 && !in.Done(); ops++) {
    uint8_t op = in.U8(); uint8_t v = in.U8();
    switch (op % 18) {
      case 0: fv.push_back(v); sv.push_back(v); break;
      case 1: { size_t pos = in.Upto(sv.size()); size_t k = in.U8() % 12; fv.insert(fv.begin() + pos, k, v); sv.insert(sv.begin() + pos, k, v); break; }
      case 2: { size_t pos = in.Upto(sv.size()); size_t k = in.Upto(sv.size() - pos); fv.erase(fv.begin() + pos, fv.begin() + pos + k); sv.erase(sv.begin() + pos, sv.begin() + pos + k); break; }
      case 3: { size_t k = v % 40; fv.resize(k); sv.resize(k); if (v & 1) { fv.shrink_to_fit(); } break; }
      case 4: { size_t pos = in.Upto(ss.size()); size_t k = in.U8() % 24; fs.insert(pos, k, (char)v); ss.insert(pos, k, (char)v); break; }
      case 5: { size_t pos = in.Upto(ss.size()); size_t k = in.Upto(ss.size() - pos); fs.erase(pos, k); ss.erase(pos, k); break; }
      case 6: fl.push_back(v); sl.push_back(v); break;
      case 7: if (!sl.empty()) { fl.pop_front(); sl.pop_front(); } break;
      case 8: fl.sort(); sl.sort(); fl.unique(); sl.unique(); break;
      case 9: { int x = in.U8(); fm[v] = x; sm[v] = x; break; }
      case 10: FUZZ_CHECK(fm.erase(v) == sm.erase(v)); break;
      case 11: { int x = in.U8(); fh[v] = x; sh[v] = x; break; }
      case 12: FUZZ_CHECK(fh.erase(v) == sh.erase(v)); break;
      case 13: { int x = in.U8(); FUZZ_CHECK(vm.insert(eastl::make_pair(v, x)).second == vmr.insert(std::make_pair(v, x)).second); break; }
      case 14: { FUZZ_CHECK(vm.erase(v) == vmr.erase(v)); auto a = vm.lower_bound(v); auto b = vmr.lower_bound(v);
                 FUZZ_CHECK((a == vm.end()) == (b == vmr.end())); if (b != vmr.end()) FUZZ_CHECK(a->first == b->first); break; }
      case 15: { rb.push_back(v); rq.push_back(v); if (rq.size() > cap) rq.pop_front(); break; }
      case 16: if (!rq.empty()) { rb.pop_front(); rq.pop_front(); } break;
      case 17: { size_t c = 1 + v % 32; rb.set_capacity(c); cap = c; while (rq.size() > cap) rq.pop_front(); /* shrinking keeps the newest */ break; }
    }
    FUZZ_CHECK(fv.size() == sv.size() && fs.size() == ss.size() && fl.size() == sl.size());
    FUZZ_CHECK(fm.size() == sm.size() && fh.size() == sh.size() && vm.size() == vmr.size() && rb.size() == rq.size());
  }
  for (size_t i = 0; i < sv.size(); i++) FUZZ_CHECK(fv[i] == sv[i]);
  FUZZ_CHECK(std::string(fs.c_str(), fs.size()) == ss);
  { auto a = fl.begin(); for (int x : sl) { FUZZ_CHECK(*a == x); ++a; } }
  { auto a = fm.begin(); for (auto& p : sm) { FUZZ_CHECK(a->first == p.first && a->second == p.second); ++a; } }
  for (auto& p : sh) { auto it = fh.find(p.first); FUZZ_CHECK(it != fh.end() && it->second == p.second); }
  { auto a = vm.begin(); for (auto& p : vmr) { FUZZ_CHECK(a->first == p.first && a->second == p.second); ++a; } }
  { auto a = rb.begin(); for (int x : rq) { FUZZ_CHECK(*a == x); ++a; } }
  FUZZ_CHECK(fv.validate() && fs.validate() && fl.validate() && fm.validate() && fh.validate() && vm.validate() && rb.validate());
  return 0;
}
