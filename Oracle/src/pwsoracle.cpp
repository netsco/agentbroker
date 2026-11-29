// pwsoracle: a small JSON front end to the upstream Password Safe core, used
// as a reference ("oracle") when cross-checking another psafe3
// implementation.
//
//   pwsoracle dump   <file.psafe3> <passphrase>
//   pwsoracle create <out.psafe3>  <passphrase> <input.json>
//   pwsoracle totp   <file.psafe3> <passphrase> <entry-uuid> <unix-time>
//   pwsoracle create <out.psafe4>  <passphrase> <input.json> --v4
//   pwsoracle exportv12 <db> <passphrase> <out.dat> 1|2
//
// dump reads whatever format the file is (PWScore::ReadFile detects it). For a
// file other than V3 it adds "format" and, for V4, the attachments.
//
// See ../README.md for the JSON contract.

#include "core/PWScore.h"
#include "core/ItemData.h"
#include "core/ItemAtt.h"
#include "core/crypto/sha256.h"
#include "core/Command.h"
#include "core/PWSprefs.h"
#include "core/PWSrand.h"
#include "core/PWSLog.h"
#include "core/PWSversion.h"
#include "core/SysInfo.h"
#include "core/TotpCore.h"
#include "core/UTF8Conv.h"
#include "core/Report.h"
#include "core/core.h"
#include "core/crypto/totp.h"
#include "core/crypto/hmac.h"
#include "core/crypto/sha1.h"
#include "core/crypto/RFC4648_Base32Decoder.h"
#include "os/UUID.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <ftw.h>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

using json = nlohmann::ordered_json;
using pws_os::CUUID;

namespace {

// ---------------------------------------------------------------------------
// UTF-8 <-> UTF-32 (wchar_t is 32-bit on macOS). Explicit, locale-independent.

std::wstring FromUTF8(const std::string &s)
{
  std::wstring out;
  size_t i = 0, n = s.size();
  while (i < n) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    uint32_t cp; int extra;
    if (c < 0x80) { cp = c; extra = 0; }
    else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
    else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
    else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
    else throw std::runtime_error("invalid UTF-8 input");
    for (int k = 1; k <= extra; k++) {
      if (i + k >= n) throw std::runtime_error("truncated UTF-8 input");
      unsigned char cc = static_cast<unsigned char>(s[i + k]);
      if ((cc & 0xC0) != 0x80) throw std::runtime_error("invalid UTF-8 input");
      cp = (cp << 6) | (cc & 0x3F);
    }
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
      throw std::runtime_error("invalid code point in UTF-8 input");
    i += extra + 1;
    out.push_back(static_cast<wchar_t>(cp));
  }
  return out;
}

template <class S> std::string ToUTF8(const S &w)
{
  std::string out;
  for (wchar_t wc : w) {
    uint32_t cp = static_cast<uint32_t>(wc);
    if (cp < 0x80) out.push_back(static_cast<char>(cp));
    else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x110000) {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out += "\xEF\xBF\xBD"; // U+FFFD for out-of-range values
    }
  }
  return out;
}

StringX SX(const std::string &utf8) { const std::wstring w = FromUTF8(utf8); return StringX(w.begin(), w.end()); }
std::string U8(const StringX &s) { return ToUTF8(s); }

std::string Hex(const CUUID &u) { return U8(static_cast<StringX>(u)); }

bool IsHex32(const std::string &s)
{
  return s.size() == 32 && s.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
}

CUUID ParseUUID(const std::string &s)
{
  std::string t;
  for (char c : s) if (c != '-') t.push_back(static_cast<char>(tolower(static_cast<unsigned char>(c))));
  if (!IsHex32(t)) throw std::runtime_error("bad UUID: " + s);
  return CUUID(SX(t));
}

// ---------------------------------------------------------------------------
// Hermetic prefs: PWSprefs reads its config from PWS_PREFSDIR (else
// ~/.pwsafe). Point it at a private empty temp dir so output never depends on
// the user's real preferences, and remove the dir afterwards.

std::string g_prefsDir;

int RmEntry(const char *path, const struct stat *, int, struct FTW *) { return ::remove(path); }

void SetupPrefsDir()
{
  const char *tmp = getenv("TMPDIR");
  std::string templ = std::string(tmp && *tmp ? tmp : "/tmp") + "/pwsoracle-prefs-XXXXXX";
  std::vector<char> buf(templ.begin(), templ.end());
  buf.push_back('\0');
  if (mkdtemp(buf.data()) == nullptr) {
    perror("mkdtemp");
    exit(2);
  }
  g_prefsDir = buf.data();
  setenv("PWS_PREFSDIR", g_prefsDir.c_str(), 1);
}

void Cleanup()
{
  PWSprefs::GetInstance()->DeleteInstance();
  PWSLog::GetLog()->DeleteLog();
  PWSrand::GetInstance()->DeleteInstance();
  if (!g_prefsDir.empty())
    nftw(g_prefsDir.c_str(), RmEntry, 8, FTW_DEPTH | FTW_PHYS);
}

// ---------------------------------------------------------------------------

std::string StatusName(int s)
{
  switch (s) {
    case PWScore::SUCCESS: return "SUCCESS";
    case PWScore::FAILURE: return "FAILURE";
    case PWScore::USER_DECLINED_SAVE: return "USER_DECLINED_SAVE";
    case PWScore::CANT_GET_LOCK: return "CANT_GET_LOCK";
    case PWScore::DB_HAS_CHANGED: return "DB_HAS_CHANGED";
    case PWScore::CANT_OPEN_FILE: return "CANT_OPEN_FILE";
    case PWScore::USER_CANCEL: return "USER_CANCEL";
    case PWScore::WRONG_PASSWORD: return "WRONG_PASSWORD";
    case PWScore::BAD_DIGEST: return "BAD_DIGEST";
    case PWScore::TRUNCATED_FILE: return "TRUNCATED_FILE";
    case PWScore::READ_FAIL: return "READ_FAIL";
    case PWScore::WRITE_FAIL: return "WRITE_FAIL";
    case PWScore::UNKNOWN_VERSION: return "UNKNOWN_VERSION";
    case PWScore::NOT_SUCCESS: return "NOT_SUCCESS";
    case PWScore::ALREADY_OPEN: return "ALREADY_OPEN";
    case PWScore::INVALID_FORMAT: return "INVALID_FORMAT";
    case PWScore::USER_EXIT: return "USER_EXIT";
    case PWScore::XML_FAILED_VALIDATION: return "XML_FAILED_VALIDATION";
    case PWScore::XML_FAILED_IMPORT: return "XML_FAILED_IMPORT";
    case PWScore::LIMIT_REACHED: return "LIMIT_REACHED";
    case PWScore::UNIMPLEMENTED: return "UNIMPLEMENTED";
    case PWScore::NO_ENTRIES_EXPORTED: return "NO_ENTRIES_EXPORTED";
    case PWScore::DB_HAS_DUPLICATES: return "DB_HAS_DUPLICATES";
    case PWScore::OK_WITH_ERRORS: return "OK_WITH_ERRORS";
    case PWScore::OK_WITH_VALIDATION_ERRORS: return "OK_WITH_VALIDATION_ERRORS";
    case PWScore::OPEN_NODB: return "OPEN_NODB";
    case PWScore::MAX_SIZE_EXCEEDED: return "MAX_SIZE_EXCEEDED";
    default: return "UNKNOWN_STATUS_" + std::to_string(s);
  }
}

std::string EntryTypeName(CItemData::EntryType et)
{
  switch (et) {
    case CItemData::ET_NORMAL: return "normal";
    case CItemData::ET_ALIAS: return "alias";
    case CItemData::ET_SHORTCUT: return "shortcut";
    case CItemData::ET_ALIASBASE: return "aliasbase";
    case CItemData::ET_SHORTCUTBASE: return "shortcutbase";
    default: return "invalid";
  }
}

void PrintJSON(const json &j)
{
  // ensure_ascii=false: emit raw UTF-8; nlohmann escapes ", \ and all
  // control characters (\n, \r, \t, \u00XX). Invalid sequences (e.g. a lone
  // surrogate read from a damaged file) become U+FFFD rather than aborting.
  std::cout << j.dump(2, ' ', false, json::error_handler_t::replace) << std::endl;
}

// Read without locking and without PWScore's optional Validate() pass, so
// the oracle reports what is in the file. Note that ReadFile itself still
// replaces null/duplicate entry UUIDs (status becomes
// OK_WITH_VALIDATION_ERRORS) and raises hash iterations below the minimum.
// ---------------------------------------------------------------------------
// YubiKey (software key). With --yubi-secret HEX, every passphrase given on
// the command line is turned into the passkey upstream would get from a
// YubiKey whose slot 2 holds that 20-byte secret, and `create` also stores
// the secret in the header (HDR_YUBI_SK), as YubiCfgDlg does.
//
// The challenge is built by a literal copy of the non-"old" branch of
// src/ui/wxWidgets/YubiMixin.cpp PerformChallengeResponse (this oracle is a
// Unix build, so TCHAR is a 32-bit wchar_t). PWYubi::RequestHMacSHA1 then
// hands (chalBuf, chalLength) to ykcore's yk_write_to_key, which copies it
// into a zeroed 64-byte frame payload; the key, programmed with HMAC_LT64,
// drops trailing bytes equal to the last payload byte and returns
// HMAC-SHA1(secret, message). That device step is the only mocked part.
// Bin2Hex is copied from YubiMixin.

std::vector<unsigned char> g_yubiSecret; // empty = no YubiKey

enum { YK_SHA1_MAX_BLOCK_SIZE = 64, YK_RESPLEN = 20 };

void MockYubiHMacSHA1(const unsigned char *challenge, unsigned int len, unsigned char resp[YK_RESPLEN])
{
  unsigned char payload[YK_SHA1_MAX_BLOCK_SIZE];
  memset(payload, 0, sizeof(payload));
  memcpy(payload, challenge, len);
  unsigned int n = YK_SHA1_MAX_BLOCK_SIZE;
  const unsigned char last = payload[YK_SHA1_MAX_BLOCK_SIZE - 1];
  while (n > 0 && payload[n - 1] == last) n--;
  HMAC<SHA1, SHA1::HASHLEN, SHA1::BLOCKSIZE> hmac(g_yubiSecret.data(), static_cast<unsigned long>(g_yubiSecret.size()));
  hmac.Update(payload, n);
  hmac.Final(resp);
}

StringX YubiBin2Hex(const unsigned char *buf, int len)
{
  std::wostringstream os;
  os << std::setw(2);
  os << std::setfill(L'0');
  for (int i = 0; i < len; i++) {
    os << std::hex << std::setw(2) << int(buf[i]);
  }
  return StringX(os.str().c_str());
}

StringX YubiPasskey(const StringX &challenge, std::string *chalHex = nullptr)
{
  BYTE chalBuf[YK_SHA1_MAX_BLOCK_SIZE];
  memset(chalBuf, 0, YK_SHA1_MAX_BLOCK_SIZE);
  BYTE chalLength;
  { // emulate Windows challenge
    chalLength = BYTE(challenge.length() * 2);
    if (chalLength > YK_SHA1_MAX_BLOCK_SIZE)
      chalLength = YK_SHA1_MAX_BLOCK_SIZE;
    const BYTE *b = reinterpret_cast<const BYTE *>(challenge.c_str());
    for (BYTE i = 0; i < chalLength; i+=2, b+=sizeof(TCHAR)) {
      chalBuf[i] = *b; chalBuf[i+1] = *(b+1);
    }
  }
  if (chalHex) {
    std::ostringstream os;
    for (int i = 0; i < chalLength; i++) os << std::hex << std::setw(2) << std::setfill('0') << int(chalBuf[i]);
    *chalHex = os.str();
  }
  unsigned char hmac[YK_RESPLEN];
  MockYubiHMacSHA1(chalBuf, chalLength, hmac);
  // The returned hash is the passkey
  return YubiBin2Hex(hmac, YK_RESPLEN);
}

std::vector<unsigned char> ParseHexBytes(const std::string &h)
{
  if (h.size() % 2) throw std::runtime_error("odd-length hex");
  std::vector<unsigned char> out;
  for (size_t i = 0; i < h.size(); i += 2) out.push_back(static_cast<unsigned char>(std::stoul(h.substr(i, 2), nullptr, 16)));
  return out;
}

// The passkey to use for a command-line passphrase.
StringX PK(const std::string &pass) { return g_yubiSecret.empty() ? SX(pass) : YubiPasskey(SX(pass)); }

std::string HexBytes(const unsigned char *p, size_t n)
{
  std::ostringstream os;
  for (size_t i = 0; i < n; i++) os << std::hex << std::setw(2) << std::setfill('0') << int(p[i]);
  return os.str();
}

int OpenDB(PWScore &core, const std::string &path, const std::string &pass)
{
  core.SetReadOnly(true);
  return core.ReadFile(SX(path), PK(pass), false);
}

time_t T(const CItemData &ci, int which) { time_t t = 0; ci.GetAnyTimeField(which, t); return t; }

json EntryToJSON(const CItemData &ci)
{
  json e;
  e["uuid"] = Hex(ci.GetUUID());
  e["group"] = U8(ci.GetGroup());
  e["title"] = U8(ci.GetTitle());
  e["user"] = U8(ci.GetUser());
  e["password"] = U8(ci.GetPassword());
  e["notes"] = U8(ci.GetNotes());
  e["url"] = U8(ci.GetURL());
  e["email"] = U8(ci.GetEmail());
  e["autotype"] = U8(ci.GetAutoType());
  e["runCommand"] = U8(ci.GetRunCommand());
  e["symbols"] = U8(ci.GetSymbols());
  e["policyName"] = U8(ci.GetPolicyName());
  e["pwHistory"] = U8(ci.GetPWHistory());
  e["pwPolicy"] = U8(ci.GetPWPolicy());
  e["ctime"] = static_cast<int64_t>(T(ci, CItemData::CTIME));
  e["pmtime"] = static_cast<int64_t>(T(ci, CItemData::PMTIME));
  e["atime"] = static_cast<int64_t>(T(ci, CItemData::ATIME));
  e["xtime"] = static_cast<int64_t>(T(ci, CItemData::XTIME));
  e["rmtime"] = static_cast<int64_t>(T(ci, CItemData::RMTIME));
  int32 xint = 0; ci.GetXTimeInt(xint);
  e["xtimeInt"] = xint;
  e["protected"] = ci.IsProtected();
  int16 dca = -1, sdca = -1;
  ci.GetDCA(dca); ci.GetShiftDCA(sdca);
  e["dca"] = dca;
  e["shiftDca"] = sdca;
  e["twoFactorKey"] = U8(ci.GetTwoFactorKey()); // base32 text, as stored
  e["totpLength"] = ci.GetTotpLengthAsByte();
  e["totpTimeStep"] = ci.GetTotpTimeStepSecondsAsByte();
  e["totpStartTime"] = static_cast<int64_t>(ci.GetTotpStartTimeAsTimeT());
  e["entryType"] = EntryTypeName(ci.GetEntryType());
  if (ci.IsDependent())
    e["baseUUID"] = Hex(ci.GetBaseUUID());
  e["unknownFieldCount"] = ci.NumberUnknownFields();
  if (ci.HasAttRef())
    e["attRef"] = Hex(ci.GetAttUUID());
  return e;
}

json AttToJSON(const CItemAtt &att)
{
  json a;
  a["uuid"] = Hex(att.GetUUID());
  a["title"] = U8(att.GetTitle());
  a["mediaType"] = U8(att.GetMediaType());
  a["fileName"] = U8(att.GetFileName());
  a["filePath"] = U8(att.GetFilePath());
  time_t t = 0;
  a["ctime"] = static_cast<int64_t>(att.GetCTime(t));
  t = 0; a["fileCTime"] = static_cast<int64_t>(att.GetFileCTime(t));
  t = 0; a["fileMTime"] = static_cast<int64_t>(att.GetFileMTime(t));
  t = 0; a["fileATime"] = static_cast<int64_t>(att.GetFileATime(t));
  const size_t len = att.GetContentLength();
  std::vector<unsigned char> buf(att.GetContentSize() + 16);
  if (len > 0) att.GetContent(buf.data(), buf.size());
  unsigned char digest[SHA256::HASHLEN];
  SHA256 h;
  h.Update(buf.data(), len);
  h.Final(digest);
  a["size"] = len;
  a["sha256"] = HexBytes(digest, sizeof(digest));
  return a;
}

std::string FormatName(PWSfile::VERSION v)
{
  switch (v) {
    case PWSfile::V17: return "V1";
    case PWSfile::V20: return "V2";
    case PWSfile::V30: return "V3";
    case PWSfile::V40: return "V4";
    default: return "unknown";
  }
}

int CmdDump(const std::string &file, const std::string &pass)
{
  PWScore core;
  const int status = OpenDB(core, file, pass);
  json out;
  out["status"] = status;
  out["statusName"] = StatusName(status);
  const bool ok = status == PWScore::SUCCESS || status == PWScore::OK_WITH_VALIDATION_ERRORS;
  if (ok) {
    const PWSfileHeader &h = core.GetHeader();
    json hdr;
    hdr["dbName"] = U8(h.m_DB_Name);
    hdr["dbDescription"] = U8(h.m_DB_Description);
    hdr["versionMajor"] = h.m_nCurrentMajorVersion;
    hdr["versionMinor"] = h.m_nCurrentMinorVersion;
    hdr["fileUUID"] = Hex(h.m_file_uuid);
    json eg = json::array();
    for (const auto &g : core.GetEmptyGroups()) eg.push_back(U8(g));
    hdr["emptyGroups"] = eg;
    hdr["whatLastSaved"] = U8(h.m_whatlastsaved);
    hdr["lastSavedBy"] = U8(h.m_lastsavedby);
    hdr["lastSavedOn"] = U8(h.m_lastsavedon);
    hdr["whenLastSaved"] = static_cast<int64_t>(h.m_whenlastsaved);
    hdr["hashIterations"] = core.GetHashIters();
    if (core.GetYubiSK() != nullptr) hdr["yubiSK"] = HexBytes(core.GetYubiSK(), PWSfileHeader::YUBI_SK_LEN);
    out["header"] = hdr;

    std::vector<const CItemData *> items;
    for (auto it = core.GetEntryIter(); it != core.GetEntryEndIter(); ++it)
      items.push_back(&core.GetEntry(it));
    // Sort by title (UTF-32 code point order), then by uuid hex string.
    std::sort(items.begin(), items.end(), [](const CItemData *a, const CItemData *b) {
      const StringX ta = a->GetTitle(), tb = b->GetTitle();
      if (ta != tb) return ta < tb;
      return Hex(a->GetUUID()) < Hex(b->GetUUID());
    });
    json entries = json::array();
    for (const CItemData *ci : items) entries.push_back(EntryToJSON(*ci));
    out["entries"] = entries;

    // Not V3: say which format, and list V4 attachments. PWScore has no
    // public iterator over its attachments, so they're found through the
    // entries' ATTREFs; "attachmentCount" also counts unreferenced ones.
    const PWSfile::VERSION ver = core.GetReadFileVersion();
    if (ver != PWSfile::V30) {
      out["format"] = FormatName(ver);
      if (ver == PWSfile::V40) {
        std::map<std::string, json> atts;
        for (const CItemData *ci : items)
          if (ci->HasAttRef() && core.HasAtt(ci->GetAttUUID()))
            atts[Hex(ci->GetAttUUID())] = AttToJSON(core.GetAtt(ci->GetAttUUID()));
        json arr = json::array();
        for (auto &a : atts) arr.push_back(a.second);
        out["attachments"] = arr;
        out["attachmentCount"] = core.GetNumAtts();
      }
    }
  }
  PrintJSON(out);
  // OK_WITH_VALIDATION_ERRORS still dumps header and entries, but exits 1.
  return status == PWScore::SUCCESS ? 0 : 1;
}

// ---------------------------------------------------------------------------

std::string GetStr(const json &e, const char *k)
{
  if (!e.contains(k) || e[k].is_null()) return "";
  if (!e[k].is_string()) throw std::runtime_error(std::string("field '") + k + "' must be a string");
  return e[k].get<std::string>();
}
bool Has(const json &e, const char *k) { return e.contains(k) && !e[k].is_null(); }
int64_t GetInt(const json &e, const char *k)
{
  if (!e[k].is_number_integer()) throw std::runtime_error(std::string("field '") + k + "' must be an integer");
  return e[k].get<int64_t>();
}

CItemData EntryFromJSON(const json &e)
{
  CItemData ci;
  if (Has(e, "uuid")) ci.SetUUID(ParseUUID(GetStr(e, "uuid")));
  else ci.CreateUUID();

  // Text fields: CItem::SetField drops empty strings (field absent).
  ci.SetGroup(SX(GetStr(e, "group")));
  ci.SetTitle(SX(GetStr(e, "title")));
  ci.SetUser(SX(GetStr(e, "user")));
  ci.SetPassword(SX(GetStr(e, "password")));
  ci.SetNotes(SX(GetStr(e, "notes")));
  ci.SetURL(SX(GetStr(e, "url")));
  ci.SetEmail(SX(GetStr(e, "email")));
  ci.SetAutoType(SX(GetStr(e, "autotype")));
  ci.SetRunCommand(SX(GetStr(e, "runCommand")));
  ci.SetSymbols(SX(GetStr(e, "symbols")));
  ci.SetPolicyName(SX(GetStr(e, "policyName")));
  if (Has(e, "pwHistory")) ci.SetPWHistory(SX(GetStr(e, "pwHistory")));
  if (Has(e, "pwPolicy") && !GetStr(e, "pwPolicy").empty()) {
    const std::wstring p = FromUTF8(GetStr(e, "pwPolicy"));
    if (!ci.SetPWPolicy(stringT(p.begin(), p.end())))
      throw std::runtime_error("pwPolicy rejected by CItemData::SetPWPolicy: " + GetStr(e, "pwPolicy"));
  }
  const std::pair<const char *, int> times[] = {
    {"ctime", CItemData::CTIME}, {"pmtime", CItemData::PMTIME}, {"atime", CItemData::ATIME},
    {"xtime", CItemData::XTIME}, {"rmtime", CItemData::RMTIME}};
  for (const auto &t : times) {
    if (!Has(e, t.first)) continue;
    const time_t v = static_cast<time_t>(GetInt(e, t.first));
    if (v == 0) continue;
    switch (t.second) {
      case CItemData::CTIME: ci.SetCTime(v); break;
      case CItemData::PMTIME: ci.SetPMTime(v); break;
      case CItemData::ATIME: ci.SetATime(v); break;
      case CItemData::XTIME: ci.SetXTime(v); break;
      case CItemData::RMTIME: ci.SetRMTime(v); break;
    }
  }
  if (Has(e, "xtimeInt") && GetInt(e, "xtimeInt") != 0) ci.SetXTimeInt(static_cast<int32>(GetInt(e, "xtimeInt")));
  if (Has(e, "protected")) ci.SetProtected(e["protected"].get<bool>());
  if (Has(e, "dca") && GetInt(e, "dca") != -1) ci.SetDCA(static_cast<int16>(GetInt(e, "dca")));
  if (Has(e, "shiftDca") && GetInt(e, "shiftDca") != -1) ci.SetShiftDCA(static_cast<int16>(GetInt(e, "shiftDca")));
  // TOTP config (algorithm) is left absent: upstream defaults it to HMAC-SHA1.
  // totpLength/totpTimeStep equal to upstream's defaults (6/30) are skipped,
  // mirroring dump (which reports defaults for absent fields), so that
  // dump -> create -> dump is stable. SetFieldAsByte would otherwise store
  // the default value explicitly as a 1-byte field.
  if (Has(e, "twoFactorKey") && !GetStr(e, "twoFactorKey").empty())
    ci.SetTwoFactorKey(SX(GetStr(e, "twoFactorKey")));
  if (Has(e, "totpLength") && GetInt(e, "totpLength") != PWSTotp::TOTP_DEFAULT_AUTH_CODE_LENGTH &&
      !ci.SetTotpLength(std::to_wstring(GetInt(e, "totpLength")).c_str()))
    throw std::runtime_error("totpLength rejected");
  if (Has(e, "totpTimeStep") && GetInt(e, "totpTimeStep") != PWSTotp::TOTP_DEFAULT_TIME_STEP_SECONDS &&
      !ci.SetTotpTimeStep(std::to_wstring(GetInt(e, "totpTimeStep")).c_str()))
    throw std::runtime_error("totpTimeStep rejected");
  if (Has(e, "totpStartTime") && GetInt(e, "totpStartTime") != 0)
    ci.SetTotpStartTime(static_cast<time_t>(GetInt(e, "totpStartTime")));
  return ci;
}

// An entry's "attachment" object (create --v4 only).
CItemAtt AttFromJSON(const json &a)
{
  CItemAtt att;
  if (Has(a, "uuid")) att.SetUUID(ParseUUID(GetStr(a, "uuid")));
  else att.CreateUUID();
  if (!GetStr(a, "title").empty()) att.SetTitle(SX(GetStr(a, "title")));
  if (!GetStr(a, "mediaType").empty()) att.SetMediaType(SX(GetStr(a, "mediaType")));
  if (!GetStr(a, "fileName").empty()) att.SetFileName(SX(GetStr(a, "fileName")));
  if (!GetStr(a, "filePath").empty()) att.SetFilePath(SX(GetStr(a, "filePath")));
  if (Has(a, "ctime") && GetInt(a, "ctime") != 0) att.SetCTime(static_cast<time_t>(GetInt(a, "ctime")));
  if (Has(a, "fileCTime") && GetInt(a, "fileCTime") != 0) att.SetFileCTime(static_cast<time_t>(GetInt(a, "fileCTime")));
  if (Has(a, "fileMTime") && GetInt(a, "fileMTime") != 0) att.SetFileMTime(static_cast<time_t>(GetInt(a, "fileMTime")));
  if (Has(a, "fileATime") && GetInt(a, "fileATime") != 0) att.SetFileATime(static_cast<time_t>(GetInt(a, "fileATime")));
  std::vector<unsigned char> content;
  if (Has(a, "contentText")) { const std::string t = GetStr(a, "contentText"); content.assign(t.begin(), t.end()); }
  if (Has(a, "contentLength")) { // bytes i % 251
    const int64_t n = GetInt(a, "contentLength");
    for (int64_t i = 0; i < n; i++) content.push_back(static_cast<unsigned char>(i % 251));
  }
  if (!content.empty()) att.SetContent(content.data(), content.size());
  return att;
}

int CmdCreate(const std::string &file, const std::string &pass, const std::string &jsonPath, bool v4 = false)
{
  std::ifstream in(jsonPath, std::ios::binary);
  if (!in) { std::cerr << "cannot read " << jsonPath << std::endl; return 2; }
  json j = json::parse(in);

  PWScore core;
  core.SetApplicationNameAndVersion(L"pwsoracle",
      MAKELONG(PWSversion::GetInstance()->GetMinor(), PWSversion::GetInstance()->GetMajor()),
      MAKELONG(0, PWSversion::GetInstance()->GetBuild()));
  core.SetCurFile(SX(file));
  core.NewFile(PK(pass));
  if (!g_yubiSecret.empty() && !core.SetYubiSK(g_yubiSecret.data(), g_yubiSecret.size()))
    throw std::runtime_error("--yubi-secret must be 20 bytes");

  const json hdr = j.value("header", json::object());
  if (Has(hdr, "fileUUID")) core.SetFileUUID(ParseUUID(GetStr(hdr, "fileUUID")));
  if (Has(hdr, "hashIterations")) core.SetHashIters(static_cast<uint32>(GetInt(hdr, "hashIterations")));

  MultiCommands *pmulti = MultiCommands::Create(&core);
  if (!GetStr(hdr, "dbName").empty())
    pmulti->Add(ChangeDBHeaderCommand::Create(&core, SX(GetStr(hdr, "dbName")), PWSfile::HDR_DBNAME));
  if (!GetStr(hdr, "dbDescription").empty())
    pmulti->Add(ChangeDBHeaderCommand::Create(&core, SX(GetStr(hdr, "dbDescription")), PWSfile::HDR_DBDESC));
  if (Has(hdr, "emptyGroups")) {
    std::vector<StringX> eg;
    for (const auto &g : hdr["emptyGroups"]) eg.push_back(SX(g.get<std::string>()));
    if (!eg.empty())
      pmulti->Add(DBEmptyGroupsCommand::Create(&core, eg, DBEmptyGroupsCommand::EG_REPLACEALL));
  }

  // Two passes: normal entries (including future bases) first, then
  // aliases/shortcuts, which AddEntryCommand links to their base.
  const json entries = j.value("entries", json::array());
  std::vector<std::pair<CItemData, CUUID>> dependents;
  for (const auto &e : entries) {
    CItemData ci = EntryFromJSON(e);
    const std::string et = GetStr(e, "entryType");
    if (et == "alias" || et == "shortcut") {
      if (!Has(e, "baseUUID")) throw std::runtime_error(et + " entry needs baseUUID");
      if (et == "alias") ci.SetAlias(); else ci.SetShortcut();
      dependents.emplace_back(ci, ParseUUID(GetStr(e, "baseUUID")));
    } else if (v4 && Has(e, "attachment")) {
      const CItemAtt att = AttFromJSON(e["attachment"]);
      ci.SetAttUUID(att.GetUUID());
      pmulti->Add(AddEntryCommand::Create(&core, ci, CUUID::NullUUID(), &att));
    } else {
      pmulti->Add(AddEntryCommand::Create(&core, ci));
    }
  }
  for (auto &d : dependents)
    pmulti->Add(AddEntryCommand::Create(&core, d.first, d.second));
  core.Execute(pmulti);

  const int status = core.WriteFile(SX(file), v4 ? PWSfile::V40 : PWSfile::V30);
  json out;
  out["status"] = status;
  out["statusName"] = StatusName(status);
  out["entriesWritten"] = core.GetNumEntries();
  if (v4) out["attachmentsWritten"] = core.GetNumAtts();
  PrintJSON(out);
  return status == PWScore::SUCCESS ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Upstream PWSTotp::GetNextTotpAuthCode always uses the current clock, so
// this replicates it step for step (same key validation, same base32
// decoder, same TOTP_SHA1 class, same TotpCodeToString formatting) with the
// supplied time substituted for "now". For an alias without its own key and
// for shortcuts, the base entry's TOTP settings are used (CItemData::UseBaseTotp).

int CmdTotp(const std::string &file, const std::string &pass, const std::string &uuidStr, const std::string &timeStr)
{
  PWScore core;
  int status = OpenDB(core, file, pass);
  json out;
  out["status"] = status;
  out["statusName"] = StatusName(status);
  if (status != PWScore::SUCCESS && status != PWScore::OK_WITH_VALIDATION_ERRORS) {
    PrintJSON(out);
    return 1;
  }
  auto it = core.Find(ParseUUID(uuidStr));
  if (it == core.GetEntryEndIter()) {
    out["error"] = "entry not found";
    PrintJSON(out);
    return 1;
  }
  const CItemData *pci = &core.GetEntry(it);
  bool usedBase = false;
  if (pci->UseBaseTotp()) {
    const CItemData *pbase = core.GetBaseEntry(pci);
    if (pbase != nullptr) { pci = pbase; usedBase = true; }
  }
  const CItemData &data = *pci;
  const time_t when = static_cast<time_t>(std::stoll(timeStr));

  PWSTotp::TOTP_Result r = PWSTotp::Success;
  if (data.GetTotpAlgorithmAsByte() != PWSTotp::TOTP_CONFIG_ALGORITHM_HMAC_SHA1)
    r = PWSTotp::InvalidTotpConfiguration;
  const StringX key = data.GetTwoFactorKey();
  if (r == PWSTotp::Success && key.empty()) r = PWSTotp::TotpKeyNotFound;
  const StringX valid = L"abcdefghijklmonpqrstuvwxyzABCDEFGHIJKLOMNOPQRSTUVWXYZ234567 -"; // as upstream
  CUTF8Conv conv;
  const unsigned char *utf8 = nullptr;
  size_t utf8Len = 0;
  if (r == PWSTotp::Success &&
      (!std::all_of(key.begin(), key.end(), [&](wchar_t c) { return valid.find(c) != StringX::npos; }) ||
       !conv.ToUTF8(key, utf8, utf8Len)))
    r = PWSTotp::InvalidCharactersInKey;
  std::string code;
  if (r == PWSTotp::Success) {
    RFC4648_Base32Decoder b32(reinterpret_cast<const char *>(utf8));
    if (!b32.is_decoding_successful()) r = PWSTotp::KeyBase32DecodingFailure;
    else {
      TOTP_SHA1 totp(b32, data.GetTotpLengthAsByte(), data.GetTotpTimeStepSecondsAsByte(),
                     data.GetTotpStartTimeAsTimeT());
      code = U8(PWSTotp::TotpCodeToString(data, totp.Generate(when)));
      // Sanity check: upstream's own clock-based function must agree with
      // this replication at the time upstream picked.
      uint32_t upCode = 0; time_t upNow = 0;
      if (PWSTotp::GetNextTotpAuthCode(data, upCode, &upNow) == PWSTotp::Success)
        out["matchesUpstreamAtNow"] = (upCode == totp.Generate(upNow));
    }
  }
  out["uuid"] = Hex(core.GetEntry(it).GetUUID());
  out["time"] = static_cast<int64_t>(when);
  out["usedBaseEntry"] = usedBase;
  out["totpResult"] = static_cast<int>(r);
  if (r == PWSTotp::Success) out["code"] = code;
  else out["error"] = ToUTF8(PWSTotp::GetTotpErrorString(r));
  PrintJSON(out);
  return r == PWSTotp::Success ? 0 : 1;
}

// Read with PWScore (as pwsafe does) and write straight back: used to check
// that fields written by another implementation survive upstream's round trip.
int CmdResave(const std::string &path, const std::string &pass)
{
  PWScore core;
  core.SetReadOnly(false);
  int status = core.ReadFile(SX(path), PK(pass), false);
  if (status == PWScore::SUCCESS || status == PWScore::OK_WITH_VALIDATION_ERRORS) {
    core.SetPassKey(PK(pass));
    // A V4 file is written back as V4 (anything else as V3, as before).
    status = core.WriteFile(SX(path), core.GetReadFileVersion() == PWSfile::V40 ? PWSfile::V40 : PWSfile::V30);
  }
  json out;
  out["status"] = status;
  out["statusName"] = StatusName(status);
  PrintJSON(out);
  return status == PWScore::SUCCESS ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Import / export through the upstream core (CoreImpExp.cpp + Pugi XML).
//
//   exporttext <db> <pass> <out.txt> [delim] [fields] [object function text]
//   exportxml  <db> <pass> <out.xml> [delim] [fields] [object function text]
//   importtext <out.psafe3> <pass> <in.txt> [sep] [delim] [prefix] [pwonly] [base.psafe3]
//   importxml  <out.psafe3> <pass> <in.xml> [prefix] [pwonly] [base.psafe3]
//   importkpcsv|importkptxt <out.psafe3> <pass> <in> [base.psafe3]
//
// delim/sep: one character (UTF-8); "-" means the default (U+00BB / tab).
// fields: "all", or comma-separated hex CItemData::FieldType codes
// (GROUPTITLE, UUID and RESERVED are always added, as WZAdvanced does).
// object/function: subset rule as in WritePlaintextFile (function < 0 means
// case sensitive). Whole-database exports use upstream's own (UUID) order.
// A base DB, if given, is opened with the same passphrase before importing.

wchar_t OneChar(const std::string &s, wchar_t def)
{
  if (s.empty() || s == "-") return def;
  const std::wstring w = FromUTF8(s);
  return w.empty() ? def : w[0];
}

CItemData::FieldBits ParseFields(const std::string &spec)
{
  CItemData::FieldBits bs;
  if (spec.empty() || spec == "all" || spec == "-") { bs.set(); return bs; }
  std::stringstream ss(spec);
  std::string tok;
  while (std::getline(ss, tok, ',')) if (!tok.empty()) bs.set(std::stoi(tok, nullptr, 16));
  bs.set(CItemData::GROUPTITLE); bs.set(CItemData::UUID); bs.set(CItemData::RESERVED);
  return bs;
}

void SetOracleApp(PWScore &core)
{
  core.SetApplicationNameAndVersion(L"pwsoracle",
      MAKELONG(PWSversion::GetInstance()->GetMinor(), PWSversion::GetInstance()->GetMajor()),
      MAKELONG(0, PWSversion::GetInstance()->GetBuild()));
}

int CmdExport(bool xml, int argc, char **argv)
{
  // argv[2]=db argv[3]=pass argv[4]=out [5]=delim [6]=fields [7..9]=subset
  PWScore core;
  int status = OpenDB(core, argv[2], argv[3]);
  json out;
  if (status != PWScore::SUCCESS && status != PWScore::OK_WITH_VALIDATION_ERRORS) {
    out["status"] = status; out["statusName"] = StatusName(status); PrintJSON(out); return 1;
  }
  const wchar_t delim = OneChar(argc > 5 ? argv[5] : "", L'\xbb');
  const CItemData::FieldBits bs = ParseFields(argc > 6 ? argv[6] : "all");
  stringT subName;
  int subObj = CItemData::GROUP, subFn = 0;
  if (argc > 9) { subObj = std::stoi(argv[7]); subFn = std::stoi(argv[8]); subName = FromUTF8(argv[9]); }
  int numExported = 0;
  CReport rpt;
  rpt.StartReport(xml ? IDSC_RPTEXPORTXML : IDSC_RPTEXPORTTEXT, core.GetCurFile().c_str(), false);
  if (xml)
    status = core.WriteXMLFile(SX(argv[4]), bs, subName, subObj, subFn, delim, L"", numExported,
                               nullptr, false, &rpt);
  else
    status = core.WritePlaintextFile(SX(argv[4]), bs, subName, subObj, subFn, delim, numExported,
                                     nullptr, &rpt);
  out["status"] = status;
  out["statusName"] = StatusName(status);
  out["numExported"] = numExported;
  out["report"] = U8(rpt.GetString());
  PrintJSON(out);
  return (status == PWScore::SUCCESS || status == PWScore::OK_WITH_ERRORS) ? 0 : 1;
}

// Opens base (if any) or starts a new DB, ready for an import.
int PrepareImportCore(PWScore &core, const std::string &outPath, const std::string &pass,
                      const std::string &base)
{
  SetOracleApp(core);
  core.SetReadOnly(false);
  if (!base.empty() && base != "-") {
    int st = core.ReadFile(SX(base), SX(pass), false);
    if (st != PWScore::SUCCESS && st != PWScore::OK_WITH_VALIDATION_ERRORS) return st;
    core.SetPassKey(SX(pass));
  } else {
    core.NewFile(SX(pass));
  }
  core.SetCurFile(SX(outPath));
  return PWScore::SUCCESS;
}

int FinishImport(PWScore &core, const std::string &outPath, int status, Command *pcmd,
                 CReport &rpt, json &out)
{
  int warnings = 0;
  if (pcmd != nullptr && (status == PWScore::SUCCESS || status == PWScore::OK_WITH_ERRORS)) {
    core.Execute(pcmd);
    const size_t n = static_cast<MultiCommands *>(pcmd)->GetSize();
    for (size_t i = 0; i < n; i++) {
      int iw;
      if (static_cast<MultiCommands *>(pcmd)->GetRC(i, iw)) warnings += iw;
    }
  }
  out["status"] = status;
  out["statusName"] = StatusName(status);
  out["numWarnings"] = warnings;
  out["report"] = U8(rpt.GetString());
  int wst = core.WriteFile(SX(outPath), PWSfile::V30);
  out["writeStatus"] = wst;
  PrintJSON(out);
  return (wst == PWScore::SUCCESS && (status == PWScore::SUCCESS || status == PWScore::OK_WITH_ERRORS)) ? 0 : 1;
}

int CmdImportText(int argc, char **argv)
{
  // [2]=out [3]=pass [4]=in [5]=sep [6]=delim [7]=prefix [8]=pwonly [9]=base
  PWScore core;
  json out;
  int st = PrepareImportCore(core, argv[2], argv[3], argc > 9 ? argv[9] : "");
  if (st != PWScore::SUCCESS) { out["status"] = st; out["statusName"] = StatusName(st); PrintJSON(out); return 1; }
  const wchar_t sep = OneChar(argc > 5 ? argv[5] : "", L'\t');
  const wchar_t delim = OneChar(argc > 6 ? argv[6] : "", L'\xbb');
  const std::string prefix = (argc > 7 && std::string(argv[7]) != "-") ? argv[7] : "";
  const bool pwonly = argc > 8 && std::string(argv[8]) == "1";
  stringT err;
  int numImported = 0, numSkipped = 0, numPWHErrors = 0, numRenamed = 0, numNoPolicy = 0;
  CReport rpt;
  rpt.StartReport(IDSC_RPTIMPORTTEXT, core.GetCurFile().c_str(), false);
  Command *pcmd = nullptr;
  st = core.ImportPlaintextFile(SX(prefix), SX(argv[4]), sep, delim, pwonly, err,
                                numImported, numSkipped, numPWHErrors, numRenamed, numNoPolicy, rpt, pcmd);
  out["numImported"] = numImported; out["numSkipped"] = numSkipped;
  out["numPWHErrors"] = numPWHErrors; out["numRenamed"] = numRenamed; out["numNoPolicy"] = numNoPolicy;
  out["error"] = ToUTF8(err);
  return FinishImport(core, argv[2], st, pcmd, rpt, out);
}

int CmdImportXML(int argc, char **argv)
{
  // [2]=out [3]=pass [4]=in [5]=prefix [6]=pwonly [7]=base
  PWScore core;
  json out;
  int st = PrepareImportCore(core, argv[2], argv[3], argc > 7 ? argv[7] : "");
  if (st != PWScore::SUCCESS) { out["status"] = st; out["statusName"] = StatusName(st); PrintJSON(out); return 1; }
  const std::string prefix = (argc > 5 && std::string(argv[5]) != "-") ? argv[5] : "";
  const bool pwonly = argc > 6 && std::string(argv[6]) == "1";
  stringT xmlErrors, skipped, pwhErrors, renamed;
  int numValidated = 0, numImported = 0, numSkipped = 0, numPWHErrors = 0, numRenamed = 0;
  int numNoPolicy = 0, numRenamedPolicies = 0, numShortcutsRemoved = 0, numEmptyGroups = 0;
  CReport rpt;
  rpt.StartReport(IDSC_RPTIMPORTXML, core.GetCurFile().c_str(), false);
  Command *pcmd = nullptr;
  st = core.ImportXMLFile(FromUTF8(prefix), FromUTF8(argv[4]), L"", pwonly,
                          xmlErrors, skipped, pwhErrors, renamed,
                          numValidated, numImported, numSkipped, numPWHErrors, numRenamed,
                          numNoPolicy, numRenamedPolicies, numShortcutsRemoved, numEmptyGroups,
                          rpt, pcmd);
  out["numValidated"] = numValidated; out["numImported"] = numImported; out["numSkipped"] = numSkipped;
  out["numPWHErrors"] = numPWHErrors; out["numRenamed"] = numRenamed; out["numNoPolicy"] = numNoPolicy;
  out["numRenamedPolicies"] = numRenamedPolicies; out["numShortcutsRemoved"] = numShortcutsRemoved;
  out["numEmptyGroupsImported"] = numEmptyGroups;
  out["xmlErrors"] = ToUTF8(xmlErrors); out["skippedList"] = ToUTF8(skipped);
  out["pwhErrorList"] = ToUTF8(pwhErrors); out["renameList"] = ToUTF8(renamed);
  return FinishImport(core, argv[2], st, pcmd, rpt, out);
}

int CmdImportKeePass(bool csv, int argc, char **argv)
{
  // [2]=out [3]=pass [4]=in [5]=base
  PWScore core;
  json out;
  int st = PrepareImportCore(core, argv[2], argv[3], argc > 5 ? argv[5] : "");
  if (st != PWScore::SUCCESS) { out["status"] = st; out["statusName"] = StatusName(st); PrintJSON(out); return 1; }
  int numImported = 0, numSkipped = 0, numRenamed = 0;
  UINT reason = 0;
  CReport rpt;
  rpt.StartReport(csv ? IDSC_RPTIMPORTKPV1CSV : IDSC_RPTIMPORTKPV1TXT, core.GetCurFile().c_str(), false);
  Command *pcmd = nullptr;
  st = csv ? core.ImportKeePassV1CSVFile(SX(argv[4]), numImported, numSkipped, numRenamed, reason, rpt, pcmd)
           : core.ImportKeePassV1TXTFile(SX(argv[4]), numImported, numSkipped, numRenamed, reason, rpt, pcmd);
  out["numImported"] = numImported; out["numSkipped"] = numSkipped; out["numRenamed"] = numRenamed;
  out["reasonCode"] = reason;
  return FinishImport(core, argv[2], st, pcmd, rpt, out);
}

int CmdYubiPass(const std::string &pass)
{
  json out;
  std::string chal;
  out["passkey"] = U8(YubiPasskey(SX(pass), &chal));
  out["challenge"] = chal;
  PrintJSON(out);
  return 0;
}

// File > Export To > V1.x / V2 (DboxMain::OnExportVx): PWScore::WriteFile in
// the old format, with the database's own passphrase.
int CmdExportV12(const std::string &db, const std::string &pass, const std::string &out, const std::string &which)
{
  PWScore core;
  int status = OpenDB(core, db, pass);
  if (status == PWScore::SUCCESS || status == PWScore::OK_WITH_VALIDATION_ERRORS) {
    core.SetPassKey(SX(pass));
    status = core.WriteFile(SX(out), which == "1" ? PWSfile::V17 : PWSfile::V20, false);
  }
  json j;
  j["status"] = status;
  j["statusName"] = StatusName(status);
  PrintJSON(j);
  return status == PWScore::SUCCESS ? 0 : 1;
}

void Usage(const char *argv0)
{
  std::cerr << "usage:\n"
            << "  " << argv0 << " dump   <file.psafe3> <passphrase>\n"
            << "  " << argv0 << " create <out.psafe3> <passphrase> <input.json> [--v4]\n"
            << "  " << argv0 << " exportv12 <db> <passphrase> <out.dat> 1|2\n"
            << "  " << argv0 << " totp   <file.psafe3> <passphrase> <entry-uuid> <unix-time>\n"
            << "  " << argv0 << " exporttext|exportxml <db> <pass> <out> [delim] [fields] [object function text]\n"
            << "  " << argv0 << " importtext <out.psafe3> <pass> <in> [sep] [delim] [prefix] [pwonly] [base]\n"
            << "  " << argv0 << " importxml  <out.psafe3> <pass> <in> [prefix] [pwonly] [base]\n"
            << "  " << argv0 << " importkpcsv|importkptxt <out.psafe3> <pass> <in> [base]\n"
            << "  " << argv0 << " yubipass <passphrase> --yubi-secret HEX\n"
            << "  dump, create, resave and totp take --yubi-secret HEX (20 bytes): software YubiKey\n";
}

} // namespace

int main(int argc, char **argv)
{
  // Upstream's own conversions go through CoreFoundation, but some paths use
  // the C library's multibyte functions; make sure they are UTF-8 too.
  if (setlocale(LC_ALL, "en_US.UTF-8") == nullptr) setlocale(LC_ALL, "C.UTF-8");
  if (argc < 2) { Usage(argv[0]); return 2; }
  SetupPrefsDir();
  int rc = 2;
  try {
    // --yubi-secret HEX may appear anywhere; remove it before dispatching.
    for (int i = 1; i + 1 < argc; i++) {
      if (std::string(argv[i]) == "--yubi-secret") {
        g_yubiSecret = ParseHexBytes(argv[i + 1]);
        if (g_yubiSecret.size() != PWSfileHeader::YUBI_SK_LEN) throw std::runtime_error("--yubi-secret must be 20 bytes");
        for (int j = i; j + 2 <= argc; j++) argv[j] = argv[j + 2];
        argc -= 2;
        break;
      }
    }
    const std::string cmd = argv[1];
    if (cmd == "dump" && argc == 4) rc = CmdDump(argv[2], argv[3]);
    else if (cmd == "create" && argc == 5) rc = CmdCreate(argv[2], argv[3], argv[4]);
    else if (cmd == "create" && argc == 6 && std::string(argv[5]) == "--v4") rc = CmdCreate(argv[2], argv[3], argv[4], true);
    else if (cmd == "exportv12" && argc == 6) rc = CmdExportV12(argv[2], argv[3], argv[4], argv[5]);
    else if (cmd == "resave" && argc == 4) rc = CmdResave(argv[2], argv[3]);
    else if (cmd == "totp" && argc == 6) rc = CmdTotp(argv[2], argv[3], argv[4], argv[5]);
    else if ((cmd == "exporttext" || cmd == "exportxml") && argc >= 5 && argc <= 10)
      rc = CmdExport(cmd == "exportxml", argc, argv);
    else if (cmd == "importtext" && argc >= 5 && argc <= 10) rc = CmdImportText(argc, argv);
    else if (cmd == "importxml" && argc >= 5 && argc <= 8) rc = CmdImportXML(argc, argv);
    else if ((cmd == "importkpcsv" || cmd == "importkptxt") && argc >= 5 && argc <= 6)
      rc = CmdImportKeePass(cmd == "importkpcsv", argc, argv);
    else if (cmd == "yubipass" && argc == 3 && !g_yubiSecret.empty()) rc = CmdYubiPass(argv[2]);
    else Usage(argv[0]);
  } catch (const std::exception &e) {
    json out;
    out["status"] = -1;
    out["statusName"] = "ORACLE_ERROR";
    out["error"] = e.what();
    PrintJSON(out);
    rc = 2;
  }
  Cleanup();
  return rc;
}
