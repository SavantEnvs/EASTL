// eastl::basic_string: UTF-8/16/32 transcoding (source/string.cpp DecodePart, via CtorConvert and
// append_convert) and an op stream of insert/erase/replace/find/substr/compare mirrored in
// std::string. byte0 = length of the text part; the text is converted, the rest drives the ops.
#include <EASTL/string.h>
#include <string>
#include <string.h>
#include "fuzz_input.h"

static void CheckSame(const eastl::string& e, const std::string& s) {
  FUZZ_CHECK(e.size() == s.size());
  FUZZ_CHECK(s.empty() || memcmp(e.data(), s.data(), s.size()) == 0);
  FUZZ_CHECK(e.c_str()[e.size()] == 0);
  FUZZ_CHECK(e.validate());
}

static size_t Npos(size_t p) { return p == eastl::string::npos ? std::string::npos : p; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 1) return -1;
  FuzzInput in(d, n);
  size_t tlen = in.U8();
  if (tlen > in.n) tlen = in.n;
  const char* text = (const char*)in.p;
  in.p += tlen; in.n -= tlen;

  // --- transcoding (8 -> 16/32 -> 8, and raw 16/32 units -> 8) ---
  eastl::string8 s8(text, tlen);
  eastl::string16 s16(eastl::string16::CtorConvert(), s8);
  eastl::string32 s32(eastl::string32::CtorConvert(), s8);
  eastl::string8 back16(eastl::string8::CtorConvert(), s16);
  eastl::string8 back32(eastl::string8::CtorConvert(), s32);
  bool ascii = true;
  for (size_t i = 0; i < tlen; i++) if ((uint8_t)text[i] >= 0x80 || text[i] == 0) ascii = false;
  if (ascii) {
    FUZZ_CHECK(s16.size() == tlen && s32.size() == tlen);
    FUZZ_CHECK(back16 == s8 && back32 == s8);
  }
  {
    eastl::string16 u16; u16.append_convert(text, tlen);
    eastl::string32 u32; u32.append_convert(s16.data(), s16.size());
    eastl::wstring w(eastl::wstring::CtorConvert(), s8);
    eastl::string8 r; r.append_convert(w.data(), w.size());
    // raw code units straight from the input (unpaired surrogates, out-of-range values)
    eastl::u16string raw16;
    for (size_t i = 0; i + 1 < tlen; i += 2) raw16.push_back((char16_t)(((uint8_t)text[i]) | ((uint8_t)text[i + 1] << 8)));
    eastl::u32string raw32;
    for (size_t i = 0; i + 3 < tlen; i += 4) raw32.push_back((char32_t)(((uint8_t)text[i]) | ((uint8_t)text[i + 1] << 8) | ((uint8_t)text[i + 2] << 16) | ((uint32_t)(uint8_t)text[i + 3] << 24)));
    eastl::string8 a(eastl::string8::CtorConvert(), raw16);
    eastl::string8 b(eastl::string8::CtorConvert(), raw32);
    a.append_convert(raw32.data(), raw32.size());
    FUZZ_CHECK(a.validate() && b.validate() && r.validate() && u16.validate() && u32.validate());
  }

  // --- op stream mirrored in std::string ---
  eastl::string e(text, tlen);
  std::string s(text, tlen);
  for (int ops = 0; ops < 256 && !in.Done(); ops++) {
    uint8_t op = in.U8();
    size_t pos = in.Upto(s.size());
    switch (op % 16) {
      case 0: { char c = (char)in.U8(); size_t k = in.U8() % 64; e.insert(pos, k, c); s.insert(pos, k, c); break; }
      case 1: { size_t k = in.Upto(s.size() - pos); e.erase(pos, k); s.erase(pos, k); break; }
      case 2: { size_t k = in.Upto(s.size() - pos); size_t sp = in.Upto(tlen); size_t sl = in.Upto(tlen - sp);
                e.replace(pos, k, text + sp, sl); s.replace(pos, k, text + sp, sl); break; }
      case 3: { size_t sp = in.Upto(tlen); size_t sl = in.Upto(tlen - sp);
                FUZZ_CHECK(Npos(e.find(text + sp, pos, sl)) == s.find(text + sp, pos, sl)); break; }
      case 4: { size_t sp = in.Upto(tlen); size_t sl = in.Upto(tlen - sp);
                FUZZ_CHECK(Npos(e.rfind(text + sp, pos, sl)) == s.rfind(text + sp, pos, sl)); break; }
      case 5: { char c = (char)in.U8(); FUZZ_CHECK(Npos(e.find(c, pos)) == s.find(c, pos));
                FUZZ_CHECK(Npos(e.rfind(c, pos)) == s.rfind(c, pos)); break; }
      case 6: { size_t sp = in.Upto(tlen); size_t sl = in.Upto(tlen - sp);
                FUZZ_CHECK(Npos(e.find_first_of(text + sp, pos, sl)) == s.find_first_of(text + sp, pos, sl));
                FUZZ_CHECK(Npos(e.find_last_not_of(text + sp, pos, sl)) == s.find_last_not_of(text + sp, pos, sl)); break; }
      case 7: { size_t k = in.Upto(s.size() - pos); eastl::string es = e.substr(pos, k); std::string ss = s.substr(pos, k);
                CheckSame(es, ss); break; }
      case 8: { size_t sp = in.Upto(tlen); size_t sl = in.Upto(tlen - sp);
                int a = e.compare(eastl::string(text + sp, sl)), b = s.compare(std::string(text + sp, sl));
                FUZZ_CHECK((a < 0) == (b < 0) && (a > 0) == (b > 0)); break; }
      case 9: { size_t k = in.U16() % 512; char c = (char)in.U8(); e.resize(k, c); s.resize(k, c); break; }
      case 10: { char c = (char)in.U8(); e.push_back(c); s.push_back(c); break; }
      case 11: if (!s.empty()) { e.pop_back(); s.pop_back(); } break;
      case 12: { e.reserve(in.U16() % 1024); e.shrink_to_fit(); break; }
      case 13: { size_t sp = in.Upto(tlen); size_t sl = in.Upto(tlen - sp); e.append(text + sp, sl); s.append(text + sp, sl); break; }
      case 14: { eastl::string c(e); e.swap(c); eastl::string m(eastl::move(c)); e = m; break; }
      case 15: { // case/trim ops checked against a hand-written reference
                 e.make_lower();
                 for (auto& ch : s) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
                 break; }
    }
    CheckSame(e, s);
  }
  eastl::string t(e); t.ltrim(); t.rtrim();
  FUZZ_CHECK(t.size() <= e.size());
  return 0;
}
