// eastl algorithms (algorithm.h, heap.h, priority_queue.h): the input is split into two byte ranges
// plus a selector; each algorithm runs in eastl and std and the results must agree.
#include <EASTL/algorithm.h>
#include <EASTL/heap.h>
#include <EASTL/sort.h>
#include <EASTL/priority_queue.h>
#include <EASTL/vector.h>
#include <algorithm>
#include <vector>
#include <queue>
#include "fuzz_input.h"

typedef eastl::vector<uint8_t> EV; typedef std::vector<uint8_t> SV;

static void Same(const EV& e, const SV& s) {
  FUZZ_CHECK(e.size() == s.size());
  for (size_t i = 0; i < s.size(); i++) FUZZ_CHECK(e[i] == s[i]);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 3) return -1;
  uint8_t sel = d[0]; size_t split = d[1]; uint8_t arg = d[2]; d += 3; n -= 3;
  if (n > 4096) n = 4096;
  if (split > n) split = n;
  EV a(d, d + split), b(d + split, d + n);
  SV sa(d, d + split), sb(d + split, d + n);
  switch (sel % 16) {
    case 0: { auto e = eastl::search(a.begin(), a.end(), b.begin(), b.end()); auto s = std::search(sa.begin(), sa.end(), sb.begin(), sb.end());
              FUZZ_CHECK(e - a.begin() == s - sa.begin()); break; }
    case 1: { auto e = eastl::find_end(a.begin(), a.end(), b.begin(), b.end()); auto s = std::find_end(sa.begin(), sa.end(), sb.begin(), sb.end());
              FUZZ_CHECK(e - a.begin() == s - sa.begin()); break; }
    case 2: if (!a.empty()) { size_t m = arg % a.size(); eastl::rotate(a.begin(), a.begin() + m, a.end()); std::rotate(sa.begin(), sa.begin() + m, sa.end()); Same(a, sa); } break;
    case 3: case 4: case 5: {
      eastl::sort(a.begin(), a.end()); eastl::sort(b.begin(), b.end()); std::sort(sa.begin(), sa.end()); std::sort(sb.begin(), sb.end());
      EV eo(a.size() + b.size()); SV so(sa.size() + sb.size());
      EV::iterator ee; SV::iterator se;
      if (sel % 16 == 3) { ee = eastl::set_union(a.begin(), a.end(), b.begin(), b.end(), eo.begin()); se = std::set_union(sa.begin(), sa.end(), sb.begin(), sb.end(), so.begin()); }
      else if (sel % 16 == 4) { ee = eastl::set_intersection(a.begin(), a.end(), b.begin(), b.end(), eo.begin()); se = std::set_intersection(sa.begin(), sa.end(), sb.begin(), sb.end(), so.begin()); }
      else { ee = eastl::set_difference(a.begin(), a.end(), b.begin(), b.end(), eo.begin()); se = std::set_difference(sa.begin(), sa.end(), sb.begin(), sb.end(), so.begin()); }
      eo.erase(ee, eo.end()); so.erase(se, so.end()); Same(eo, so);
      FUZZ_CHECK(eastl::includes(a.begin(), a.end(), b.begin(), b.end()) == std::includes(sa.begin(), sa.end(), sb.begin(), sb.end()));
      break; }
    case 6: if (!a.empty()) { size_t m = arg % a.size(); eastl::nth_element(a.begin(), a.begin() + m, a.end()); std::nth_element(sa.begin(), sa.begin() + m, sa.end()); FUZZ_CHECK(a[m] == sa[m]); } break;
    case 7: if (!a.empty()) { size_t m = arg % (a.size() + 1); eastl::partial_sort(a.begin(), a.begin() + m, a.end()); std::partial_sort(sa.begin(), sa.begin() + m, sa.end());
              for (size_t i = 0; i < m; i++) FUZZ_CHECK(a[i] == sa[i]); } break;
    case 8: { a.erase(eastl::unique(a.begin(), a.end()), a.end()); sa.erase(std::unique(sa.begin(), sa.end()), sa.end()); Same(a, sa); break; }
    case 9: { a.erase(eastl::remove(a.begin(), a.end(), arg), a.end()); sa.erase(std::remove(sa.begin(), sa.end(), arg), sa.end()); Same(a, sa); break; }
    case 10: FUZZ_CHECK(eastl::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end()) == std::lexicographical_compare(sa.begin(), sa.end(), sb.begin(), sb.end())); break;
    case 11: { eastl::make_heap(a.begin(), a.end()); FUZZ_CHECK(eastl::is_heap(a.begin(), a.end()));
               for (uint8_t x : b) { a.push_back(x); eastl::push_heap(a.begin(), a.end()); FUZZ_CHECK(eastl::is_heap(a.begin(), a.end())); }
               SV all(sa); all.insert(all.end(), sb.begin(), sb.end()); std::sort(all.begin(), all.end());
               while (!a.empty()) { FUZZ_CHECK(a.front() == all.back()); eastl::pop_heap(a.begin(), a.end()); a.pop_back(); all.pop_back(); FUZZ_CHECK(eastl::is_heap(a.begin(), a.end())); }
               break; }
    case 12: if (!a.empty()) { eastl::make_heap(a.begin(), a.end()); size_t i = arg % a.size(); a[i] = b.empty() ? 0 : b[0];
               eastl::change_heap(a.begin(), a.size(), i); FUZZ_CHECK(eastl::is_heap(a.begin(), a.end()));
               size_t j = (arg / 3) % a.size(); eastl::remove_heap(a.begin(), a.size(), j); a.pop_back(); FUZZ_CHECK(eastl::is_heap(a.begin(), a.end())); } break;
    case 13: { eastl::priority_queue<uint8_t> e; std::priority_queue<uint8_t> s;
               for (size_t i = 0; i < a.size(); i++) { if (a[i] & 1 && !s.empty()) { FUZZ_CHECK(e.top() == s.top()); e.pop(); s.pop(); } else { e.push(a[i]); s.push(a[i]); } }
               FUZZ_CHECK(e.size() == s.size()); FUZZ_CHECK(e.validate()); break; }
    case 14: { size_t m = a.size() < b.size() ? a.size() : b.size(); auto e = eastl::mismatch(a.begin(), a.begin() + m, b.begin()); auto s = std::mismatch(sa.begin(), sa.begin() + m, sb.begin());
               FUZZ_CHECK(e.first - a.begin() == s.first - sa.begin()); break; }
    case 15: { eastl::stable_partition(a.begin(), a.end(), [&](uint8_t x) { return x < arg; }); std::stable_partition(sa.begin(), sa.end(), [&](uint8_t x) { return x < arg; }); Same(a, sa); break; }
  }
  return 0;
}
