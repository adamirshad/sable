// SPDX-License-Identifier: GPL-3.0-or-later
// Emulated xgameruntime.dll: the Xbox GDK runtime.
//
// Titles link a small loader that LoadLibrary()s xgameruntime.dll, looks up
// the entry points below, calls InitializeApiImplEx2, and then obtains every
// GDK API (XUser, XTaskQueue, XGameSave...) as an interface through
// QueryApiImpl(provider GUID, interface GUID, &object).
//
// For now QueryApiImpl answers REGDB_E_CLASSNOTREG for everything - the
// title's loader turns that into a reported, non-fatal error - and records
// each request, so the run report lists exactly which interfaces to build next.
#include <cstdio>
#include <iostream>
#include <string>
#include <unordered_map>

#include "kernel/hle_kernel.h"

namespace sable {
namespace {

uint64_t arg(X64Interpreter& c, int n) {
  static const Reg regs[] = {RCX, RDX, R8, R9};
  return c.state().gpr[regs[n]];
}

std::string read_guid(Memory& m, uint64_t p) {
  if (!p) return "{null}";
  uint8_t b[16];
  m.read(p, b, 16);
  char s[48];
  std::snprintf(s, sizeof s, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                b[0] | b[1] << 8 | b[2] << 16 | static_cast<uint32_t>(b[3]) << 24, b[4] | b[5] << 8, b[6] | b[7] << 8,
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
  return s;
}

// Versions are packed as (build << 32) | 10000+minor-ish values; log them raw.
uint64_t initialize(Kernel& k, X64Interpreter& c, const char* which) {
  if (!k.gdk_initialized) {
    char line[160];
    std::snprintf(line, sizeof line, "[gdk] %s(sdk=0x%llx, os=0x%llx, flags=0x%llx): S_OK\n", which,
                  static_cast<unsigned long long>(arg(c, 0)), static_cast<unsigned long long>(arg(c, 1)),
                  static_cast<unsigned long long>(arg(c, 2)));
    std::cerr << line;
  }
  k.gdk_initialized = true;
  return 0;  // S_OK
}
uint64_t hle_InitializeApiImpl(Kernel& k, X64Interpreter& c) { return initialize(k, c, "InitializeApiImpl"); }
uint64_t hle_InitializeApiImplEx(Kernel& k, X64Interpreter& c) { return initialize(k, c, "InitializeApiImplEx"); }
uint64_t hle_InitializeApiImplEx2(Kernel& k, X64Interpreter& c) { return initialize(k, c, "InitializeApiImplEx2"); }
uint64_t hle_UninitializeApiImpl(Kernel& k, X64Interpreter&) {
  k.gdk_initialized = false;
  return 0;
}

constexpr uint64_t kClassNotRegistered = 0x80040154;  // REGDB_E_CLASSNOTREG

// QueryApiImpl(const GUID* provider, const GUID* interface, void** object)
uint64_t hle_QueryApiImpl(Kernel& k, X64Interpreter& c) {
  const std::string ids = read_guid(k.memory(), arg(c, 0)) + " " + read_guid(k.memory(), arg(c, 1));
  if (k.gdk_requests[ids]++ == 0) std::cerr << "[gdk] QueryApiImpl " << ids << ": not implemented yet\n";
  if (arg(c, 2)) k.memory().write<uint64_t>(arg(c, 2), 0);
  return kClassNotRegistered;
}

// XErrorReport(HRESULT, const char* message)
uint64_t hle_XErrorReport(Kernel& k, X64Interpreter& c) {
  char hr[16];
  std::snprintf(hr, sizeof hr, "0x%08X", static_cast<uint32_t>(arg(c, 0)));
  std::cerr << "[gdk] XErrorReport " << hr;
  if (arg(c, 1)) std::cerr << ": " << k.memory().read_cstring(arg(c, 1), 512);
  std::cerr << "\n";
  return 0;
}

}  // namespace

void register_gdk_hle(std::unordered_map<std::string, HleFn>& t) {
  t["InitializeApiImpl"] = hle_InitializeApiImpl;
  t["InitializeApiImplEx"] = hle_InitializeApiImplEx;
  t["InitializeApiImplEx2"] = hle_InitializeApiImplEx2;
  t["UninitializeApiImpl"] = hle_UninitializeApiImpl;
  t["QueryApiImpl"] = hle_QueryApiImpl;
  t["XErrorReport"] = hle_XErrorReport;
}

}  // namespace sable
