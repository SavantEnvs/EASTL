// eastl::vector / deque / list / slist op streams (insert/erase ranges, resize, push/pop both ends,
// list splice/sort/unique/reverse/remove) mirrored in std::vector / std::deque / std::list.
// byte0 picks the container; elements of the vector are eastl::string (non-trivial moves).
#include <EASTL/vector.h>
#include <EASTL/deque.h>
#include <EASTL/list.h>
#include <EASTL/slist.h>
#include <EASTL/string.h>
#include <vector>
#include <deque>
#include <list>
#include <string>
#include "fuzz_input.h"

static bool Eq(const eastl::string& a, const std::string& b) { return a.size() == b.size() && std::string(a.data(), a.size()) == b; }
static bool Eq(int a, int b) { return a == b; }

template <typename E, typename S>
static void Same(const E& e, const S& s) {
  FUZZ_CHECK(e.size() == s.size());
  auto a = e.begin();
  for (auto& x : s) { FUZZ_CHECK(Eq(*a, x)); ++a; }
  FUZZ_CHECK(a == e.end());
}

template <typename E, typename S, typename MakeE, typename MakeS>
static void RandomAccessOps(FuzzInput& in, E& e, S& s, MakeE me, MakeS ms) {
  for (int ops = 0; ops < 512 && !in.Done(); ops++) {
    uint8_t op = in.U8(); size_t pos = in.Upto(s.size()); uint8_t v = in.U8();
    switch (op % 12) {
      case 0: e.push_back(me(v)); s.push_back(ms(v)); break;
      case 1: if (!s.empty()) { e.pop_back(); s.pop_back(); } break;
      case 2: { size_t k = in.U8() % 32; e.insert(e.begin() + pos, k, me(v)); s.insert(s.begin() + pos, k, ms(v)); break; }
      case 3: e.insert(e.begin() + pos, me(v)); s.insert(s.begin() + pos, ms(v)); break;
      case 4: { size_t k = in.Upto(s.size() - pos); e.erase(e.begin() + pos, e.begin() + pos + k); s.erase(s.begin() + pos, s.begin() + pos + k); break; }
      case 5: if (pos < s.size()) { e.erase(e.begin() + pos); s.erase(s.begin() + pos); } break;
      case 6: { size_t k = in.U16() % 600; e.resize(k, me(v)); s.resize(k, ms(v)); break; }
      case 7: e.shrink_to_fit(); break;
      case 8: { size_t k = in.Upto(s.size() - pos); E t(e.begin() + pos, e.begin() + pos + k); S u(s.begin() + pos, s.begin() + pos + k);
                size_t at = in.Upto(s.size()); e.insert(e.begin() + at, t.begin(), t.end()); s.insert(s.begin() + at, u.begin(), u.end()); break; }
      case 9: { size_t k = in.U8() % 64; e.assign(k, me(v)); s.assign(k, ms(v)); break; }
      case 10: { E c(e); e = eastl::move(c); break; }
      case 11: if (pos < s.size()) { FUZZ_CHECK(Eq(e[pos], s[pos])); FUZZ_CHECK(Eq(e.at(pos), s.at(pos))); } break;
    }
    FUZZ_CHECK(e.size() == s.size());
  }
  FUZZ_CHECK(e.validate());
  Same(e, s);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 1) return -1;
  FuzzInput in(d, n);
  uint8_t which = in.U8();
  switch (which % 4) {
    case 0: {
      eastl::vector<eastl::string> e; std::vector<std::string> s;
      RandomAccessOps(in, e, s, [](uint8_t v) { return eastl::string(v % 40, (char)('a' + v % 26)); },
                                [](uint8_t v) { return std::string(v % 40, (char)('a' + v % 26)); });
      break;
    }
    case 1: {
      eastl::deque<int, eastl::allocator, 8> e; std::deque<int> s;
      // deque-only: push/pop at the front interleaved with the random-access ops
      for (int i = 0, k = in.U8() % 64; i < k; i++) { int v = in.U8(); if (v & 1) { e.push_front(v); s.push_front(v); } else if (!s.empty()) { e.pop_front(); s.pop_front(); } }
      RandomAccessOps(in, e, s, [](uint8_t v) { return (int)v; }, [](uint8_t v) { return (int)v; });
      break;
    }
    case 2: {
      eastl::list<int> e, e2; std::list<int> s, s2;
      for (int ops = 0; ops < 512 && !in.Done(); ops++) {
        uint8_t op = in.U8(); int v = in.U8();
        switch (op % 12) {
          case 0: e.push_back(v); s.push_back(v); break;
          case 1: e.push_front(v); s.push_front(v); break;
          case 2: if (!s.empty()) { e.pop_back(); s.pop_back(); } break;
          case 3: if (!s.empty()) { e.pop_front(); s.pop_front(); } break;
          case 4: e.sort(); s.sort(); break;
          case 5: e.unique(); s.unique(); break;
          case 6: e.reverse(); s.reverse(); break;
          case 7: e.remove(v); s.remove(v); break;
          case 8: e2.push_back(v); s2.push_back(v); break;
          case 9: { size_t pos = in.Upto(s.size()); auto ei = e.begin(); auto si = s.begin(); eastl::advance(ei, pos); std::advance(si, pos);
                    e.splice(ei, e2); s.splice(si, s2); break; }
          case 10: { e.sort(); s.sort(); e2.sort(); s2.sort(); e.merge(e2); s.merge(s2); break; }
          case 11: { size_t pos = in.Upto(s.size()); size_t k = in.U8() % 16; auto ei = e.begin(); auto si = s.begin(); eastl::advance(ei, pos); std::advance(si, pos);
                     e.insert(ei, k, v); s.insert(si, k, v); break; }
        }
      }
      FUZZ_CHECK(e.validate() && e2.validate());
      Same(e, s); Same(e2, s2);
      break;
    }
    case 3: {
      eastl::slist<int> e; std::list<int> s;
      for (int ops = 0; ops < 512 && !in.Done(); ops++) {
        uint8_t op = in.U8(); int v = in.U8();
        switch (op % 7) {
          case 0: e.push_front(v); s.push_front(v); break;
          case 1: if (!s.empty()) { e.pop_front(); s.pop_front(); } break;
          case 2: e.sort(); s.sort(); break;
          case 3: e.reverse(); s.reverse(); break;
          case 4: e.remove(v); s.remove(v); break;
          case 5: { size_t pos = in.Upto(s.size()); auto ei = e.begin(); auto si = s.begin(); eastl::advance(ei, pos); std::advance(si, pos);
                    e.insert(ei, (size_t)(v % 8), v); s.insert(si, (size_t)(v % 8), v); break; }
          case 6: { size_t k = in.U8() % 300; e.resize(k, v); s.resize(k, v); break; }
        }
      }
      FUZZ_CHECK(e.validate());
      Same(e, s);
      break;
    }
  }
  return 0;
}
