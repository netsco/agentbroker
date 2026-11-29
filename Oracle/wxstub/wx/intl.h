// Minimal wxWidgets stand-in for building the Password Safe core without wx.
// core_st is std::map<int, const char *> holding UTF-8 narrow literals, and
// StringX.cpp does `s = wxGetTranslation(core_st[id])` where s is StringX or
// stringT (both wide, different allocators). Returning a stable
// `const wchar_t *` lets the assignment work for both. No translation is done.
#ifndef PWSORACLE_WXSTUB_INTL_H
#define PWSORACLE_WXSTUB_INTL_H

#include <map>
#include <mutex>
#include <string>

#define wxTRANSLATE(s) s

namespace wxstub {
inline std::wstring utf8_to_wide(const char *s)
{
  std::wstring out;
  const unsigned char *p = reinterpret_cast<const unsigned char *>(s);
  while (*p) {
    unsigned cp = *p++;
    int extra = 0;
    if (cp >= 0xF0) { cp &= 0x07; extra = 3; }
    else if (cp >= 0xE0) { cp &= 0x0F; extra = 2; }
    else if (cp >= 0xC0) { cp &= 0x1F; extra = 1; }
    for (; extra > 0 && (*p & 0xC0) == 0x80; --extra)
      cp = (cp << 6) | (*p++ & 0x3F);
    out.push_back(static_cast<wchar_t>(cp));
  }
  return out;
}
} // namespace wxstub

// Identity "translation": decode the UTF-8 literal once, cache it for the
// life of the process and hand back a stable wide pointer.
inline const wchar_t *wxGetTranslation(const char *s)
{
  static std::mutex mtx;
  static std::map<const char *, std::wstring> cache;
  if (s == nullptr) return L"";
  std::lock_guard<std::mutex> lock(mtx);
  auto it = cache.find(s);
  if (it == cache.end())
    it = cache.emplace(s, wxstub::utf8_to_wide(s)).first;
  return it->second.c_str();
}

inline const wchar_t *wxGetTranslation(const wchar_t *s) { return s; }

#endif
