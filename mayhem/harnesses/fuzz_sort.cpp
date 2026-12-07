// EASTL sort family (include/EASTL/sort.h, heap.h) over eastl::vector and over an
// eastl::deque with 4-element subarrays (whose iterator is where an out-of-range step crashes).
// byte0: algorithm, byte1: container; the rest are the elements. The result must be sorted and
// equal to std::sort of the same bytes.
#include <EASTL/sort.h>
#include <EASTL/vector.h>
#include <EASTL/deque.h>
#include <EASTL/heap.h>
#include <EASTL/algorithm.h>
#include <EASTL/allocator.h>
#include <algorithm>
#include <vector>
#include "fuzz_input.h"

template <typename C>
static void RunSort(C& c, uint8_t alg) {
  eastl::vector<uint8_t> buf(c.size() + 1);
  eastl::allocator a;
  switch (alg % 13) {
    case 0: eastl::shell_sort(c.begin(), c.end()); break;
    case 1: eastl::quick_sort(c.begin(), c.end()); break;
    case 2: eastl::heap_sort(c.begin(), c.end()); break;
    case 3: eastl::merge_sort_buffer(c.begin(), c.end(), buf.data()); break;
    case 4: eastl::tim_sort_buffer(c.begin(), c.end(), buf.data()); break;
    case 5: eastl::comb_sort(c.begin(), c.end()); break;
    case 6: eastl::bubble_sort(c.begin(), c.end()); break;
    case 7: eastl::insertion_sort(c.begin(), c.end()); break;
    case 8: eastl::stable_sort(c.begin(), c.end()); break;
    case 9: eastl::merge_sort(c.begin(), c.end(), a); break;
    case 10: eastl::sort(c.begin(), c.end()); break;
    case 11: eastl::shell_sort(c.begin(), c.end(), eastl::greater<uint8_t>()); break;
    case 12: eastl::make_heap(c.begin(), c.end()); FUZZ_CHECK(eastl::is_heap(c.begin(), c.end()));
             eastl::sort_heap(c.begin(), c.end()); break;
  }
  if (alg % 13 == 11) {
    FUZZ_CHECK(eastl::is_sorted(c.begin(), c.end(), eastl::greater<uint8_t>()));
    eastl::reverse(c.begin(), c.end());
  }
  FUZZ_CHECK(eastl::is_sorted(c.begin(), c.end()));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 2) return -1;
  uint8_t alg = d[0], cont = d[1];
  d += 2; n -= 2;
  if (n > 4096) n = 4096;  // bubble/insertion sort are O(n^2)
  std::vector<uint8_t> ref(d, d + n);
  std::sort(ref.begin(), ref.end());
  if (cont & 1) {
    eastl::deque<uint8_t, eastl::allocator, 4> q(d, d + n);
    RunSort(q, alg);
    FUZZ_CHECK(q.validate());
    FUZZ_CHECK(q.size() == n);
    for (size_t i = 0; i < n; i++) FUZZ_CHECK(q[i] == ref[i]);
  } else {
    eastl::vector<uint8_t> v(d, d + n);
    RunSort(v, alg);
    FUZZ_CHECK(v.size() == n);
    for (size_t i = 0; i < n; i++) FUZZ_CHECK(v[i] == ref[i]);
  }
  return 0;
}
