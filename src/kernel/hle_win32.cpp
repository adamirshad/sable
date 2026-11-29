// SPDX-License-Identifier: GPL-3.0-or-later
// HLE of the Win32 / GDK user-mode layer that every title touches during
// start-up: C runtime initialisation, heaps and virtual memory, last-error,
// critical sections and SRW locks, TLS/FLS, interlocked SLists, module
// lookups, and a few system queries.
//
// Threading is not emulated yet: everything runs on one guest thread, so
// locks are no-ops and TLS/FLS have a single set of slots.
#include <cstdlib>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

#include "kernel/hle_kernel.h"

namespace sable {
namespace {

// Windows x64 ABI: RCX, RDX, R8, R9, then the stack above the 32-byte shadow space.
uint64_t arg(X64Interpreter& c, int n) {
  static const Reg regs[] = {RCX, RDX, R8, R9};
  if (n < 4) return c.state().gpr[regs[n]];
  return c.memory().read<uint64_t>(c.state().gpr[RSP] + 8 + 8ull * n);
}

constexpr uint64_t kTebLastError = 0x68;
constexpr uint64_t kTebTlsSlots = 0x1480;
constexpr uint64_t kTebStackBase = 0x08, kTebStackLimit = 0x10;

void set_last_error(Kernel& k, uint32_t v) { k.memory().write<uint32_t>(k.host.teb + kTebLastError, v); }

// ---------------------------------------------------------------- C runtime start-up

void ensure_crt_args(Kernel& k) {
  if (k.argv_ptr) return;
  auto& h = k.heap();
  auto& m = k.memory();
  const uint64_t name = k.alloc_string(k.host.exe_name), wname = k.alloc_wstring(k.host.exe_name);
  const uint64_t argv = h.alloc(16, true), wargv = h.alloc(16, true);
  m.write<uint64_t>(argv, name);
  m.write<uint64_t>(wargv, wname);
  k.argv_ptr = h.alloc(8, true);
  m.write<uint64_t>(k.argv_ptr, argv);
  k.wargv_ptr = h.alloc(8, true);
  m.write<uint64_t>(k.wargv_ptr, wargv);
  k.argc_ptr = h.alloc(4, true);
  m.write<uint32_t>(k.argc_ptr, 1);
  k.env_ptr = h.alloc(8, true);   // empty, NULL-terminated environment
  k.wenv_ptr = h.alloc(8, true);
  k.commode_ptr = h.alloc(4, true);
}

uint64_t hle_p_argc(Kernel& k, X64Interpreter&) { ensure_crt_args(k); return k.argc_ptr; }
uint64_t hle_p_argv(Kernel& k, X64Interpreter&) { ensure_crt_args(k); return k.argv_ptr; }
uint64_t hle_p_wargv(Kernel& k, X64Interpreter&) { ensure_crt_args(k); return k.wargv_ptr; }
uint64_t hle_p_commode(Kernel& k, X64Interpreter&) { ensure_crt_args(k); return k.commode_ptr; }
uint64_t hle_initial_env(Kernel& k, X64Interpreter&) { ensure_crt_args(k); return k.env_ptr; }
uint64_t hle_initial_wenv(Kernel& k, X64Interpreter&) { ensure_crt_args(k); return k.wenv_ptr; }

uint64_t hle_initialize_onexit_table(Kernel& k, X64Interpreter& c) {
  if (arg(c, 0)) {
    const uint8_t zeros[24] = {};
    k.memory().write(arg(c, 0), zeros, sizeof zeros);
  }
  return 0;
}

// _initterm(begin, end): call every non-null function pointer in [begin, end).
uint64_t hle_initterm(Kernel& k, X64Interpreter& c) {
  const uint64_t begin = arg(c, 0), end = arg(c, 1);
  for (uint64_t p = begin; p < end; p += 8) {
    const uint64_t fn = k.memory().read<uint64_t>(p);
    if (fn && !k.host.call(fn, {}, nullptr)) break;
  }
  return 0;
}

// _initterm_e: like _initterm, but stops at the first initialiser returning non-zero.
uint64_t hle_initterm_e(Kernel& k, X64Interpreter& c) {
  const uint64_t begin = arg(c, 0), end = arg(c, 1);
  for (uint64_t p = begin; p < end; p += 8) {
    const uint64_t fn = k.memory().read<uint64_t>(p);
    if (!fn) continue;
    uint64_t r = 0;
    if (!k.host.call(fn, {}, &r)) return 1;
    if (static_cast<uint32_t>(r)) return static_cast<uint32_t>(r);
  }
  return 0;
}

uint64_t hle_exit(Kernel& k, X64Interpreter& c) {
  k.request_exit(static_cast<int>(arg(c, 0)));
  return 0;
}
uint64_t hle_abort(Kernel& k, X64Interpreter&) {
  std::cerr << "[hle] guest called abort()/terminate()\n";
  k.request_exit(3);
  return 0;
}

uint64_t hle_errno(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["errno"];
  if (!p) p = k.heap().alloc(4, true);
  return p;
}

// ---------------------------------------------------------------- memory

uint64_t hle_malloc(Kernel& k, X64Interpreter& c) { return k.heap().alloc(arg(c, 0), false); }
uint64_t hle_calloc(Kernel& k, X64Interpreter& c) { return k.heap().alloc(arg(c, 0) * arg(c, 1), true); }
uint64_t hle_free(Kernel& k, X64Interpreter& c) { k.heap().free(arg(c, 0)); return 0; }
uint64_t hle_realloc(Kernel& k, X64Interpreter& c) { return k.heap().realloc(arg(c, 0), arg(c, 1)); }

uint64_t hle_GetProcessHeap(Kernel& k, X64Interpreter&) { return k.process_heap; }
uint64_t hle_HeapAlloc(Kernel& k, X64Interpreter& c) { return k.heap().alloc(arg(c, 2), (arg(c, 1) & 0x8) != 0); }
uint64_t hle_HeapFree(Kernel& k, X64Interpreter& c) { k.heap().free(arg(c, 2)); return 1; }
uint64_t hle_HeapReAlloc(Kernel& k, X64Interpreter& c) { return k.heap().realloc(arg(c, 2), arg(c, 3)); }
uint64_t hle_HeapSize(Kernel& k, X64Interpreter& c) { return k.heap().size_of(arg(c, 2)); }
uint64_t hle_HeapCreate(Kernel& k, X64Interpreter&) { return k.process_heap; }
uint64_t hle_LocalAlloc(Kernel& k, X64Interpreter& c) { return k.heap().alloc(arg(c, 1), (arg(c, 0) & 0x40) != 0); }
uint64_t hle_LocalFree(Kernel& k, X64Interpreter& c) { k.heap().free(arg(c, 0)); return 0; }

uint64_t hle_VirtualAlloc(Kernel& k, X64Interpreter& c) {
  const uint64_t addr = arg(c, 0), size = arg(c, 1);
  if (!size) {
    set_last_error(k, 87);  // ERROR_INVALID_PARAMETER
    return 0;
  }
  if (!addr) return k.heap().alloc_pages(size);
  k.memory().map(addr & ~0xFFFull, size + (addr & 0xFFF));
  return addr;
}
uint64_t hle_VirtualProtect(Kernel& k, X64Interpreter& c) {
  if (arg(c, 3)) k.memory().write<uint32_t>(arg(c, 3), 0x04);  // old protection: PAGE_READWRITE
  return 1;
}

// Host-speed versions of the hottest C runtime routines.
uint64_t hle_memset(Kernel& k, X64Interpreter& c) {
  std::vector<uint8_t> buf(arg(c, 2), static_cast<uint8_t>(arg(c, 1)));
  if (!buf.empty()) k.memory().write(arg(c, 0), buf.data(), buf.size());
  return arg(c, 0);
}
uint64_t hle_memmove(Kernel& k, X64Interpreter& c) {
  std::vector<uint8_t> buf(arg(c, 2));
  if (!buf.empty()) {
    k.memory().read(arg(c, 1), buf.data(), buf.size());
    k.memory().write(arg(c, 0), buf.data(), buf.size());
  }
  return arg(c, 0);
}
uint64_t hle_memcmp(Kernel& k, X64Interpreter& c) {
  const size_t n = arg(c, 2);
  std::vector<uint8_t> a(n), b(n);
  if (n) {
    k.memory().read(arg(c, 0), a.data(), n);
    k.memory().read(arg(c, 1), b.data(), n);
  }
  const int r = n ? std::memcmp(a.data(), b.data(), n) : 0;
  return static_cast<uint64_t>(static_cast<int64_t>(r < 0 ? -1 : r > 0 ? 1 : 0));
}
uint64_t hle_strlen(Kernel& k, X64Interpreter& c) { return k.memory().read_cstring(arg(c, 0), 1u << 30).size(); }
uint64_t hle_wcslen(Kernel& k, X64Interpreter& c) {
  uint64_t n = 0;
  while (k.memory().read<uint16_t>(arg(c, 0) + 2 * n)) ++n;
  return n;
}
uint64_t hle_strcmp(Kernel& k, X64Interpreter& c) {
  const int r = std::strcmp(k.memory().read_cstring(arg(c, 0), 1u << 30).c_str(),
                            k.memory().read_cstring(arg(c, 1), 1u << 30).c_str());
  return static_cast<uint64_t>(static_cast<int64_t>(r < 0 ? -1 : r > 0 ? 1 : 0));
}
uint64_t hle_strncmp(Kernel& k, X64Interpreter& c) {
  const size_t n = arg(c, 2);
  const int r = std::strncmp(k.memory().read_cstring(arg(c, 0), n).c_str(),
                             k.memory().read_cstring(arg(c, 1), n).c_str(), n);
  return static_cast<uint64_t>(static_cast<int64_t>(r < 0 ? -1 : r > 0 ? 1 : 0));
}

// ---------------------------------------------------------------- errors, locks, misc

uint64_t hle_GetLastError(Kernel& k, X64Interpreter&) { return k.memory().read<uint32_t>(k.host.teb + kTebLastError); }
uint64_t hle_SetLastError(Kernel& k, X64Interpreter& c) {
  set_last_error(k, static_cast<uint32_t>(arg(c, 0)));
  return 0;
}

uint64_t hle_InitializeCriticalSection(Kernel& k, X64Interpreter& c) {
  const uint8_t zeros[40] = {};
  if (arg(c, 0)) k.memory().write(arg(c, 0), zeros, sizeof zeros);
  return 1;
}

uint64_t hle_InitializeSListHead(Kernel& k, X64Interpreter& c) {
  k.memory().write<uint64_t>(arg(c, 0), 0);
  k.memory().write<uint64_t>(arg(c, 0) + 8, 0);
  return 0;
}
// Header layout used by these HLE functions: [depth][first entry].
uint64_t hle_InterlockedPushEntrySList(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t head = arg(c, 0), entry = arg(c, 1);
  const uint64_t old = m.read<uint64_t>(head + 8);
  m.write<uint64_t>(entry, old);
  m.write<uint64_t>(head + 8, entry);
  m.write<uint64_t>(head, m.read<uint64_t>(head) + 1);
  return old;
}
uint64_t hle_InterlockedPopEntrySList(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t head = arg(c, 0), first = m.read<uint64_t>(head + 8);
  if (first) {
    m.write<uint64_t>(head + 8, m.read<uint64_t>(first));
    m.write<uint64_t>(head, m.read<uint64_t>(head) - 1);
  }
  return first;
}
uint64_t hle_InterlockedFlushSList(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t first = m.read<uint64_t>(arg(c, 0) + 8);
  m.write<uint64_t>(arg(c, 0), 0);
  m.write<uint64_t>(arg(c, 0) + 8, 0);
  return first;
}

uint64_t hle_identity(Kernel&, X64Interpreter& c) { return arg(c, 0); }  // Encode/DecodePointer

uint64_t hle_IsProcessorFeaturePresent(Kernel&, X64Interpreter& c) {
  switch (arg(c, 0)) {
    case 2:   // PF_COMPARE_EXCHANGE_DOUBLE
    case 6:   // PF_XMMI_INSTRUCTIONS_AVAILABLE (SSE)
    case 8:   // PF_RDTSC_INSTRUCTION_AVAILABLE
    case 10:  // PF_XMMI64_INSTRUCTIONS_AVAILABLE (SSE2)
    case 12:  // PF_NX_ENABLED
    case 14:  // PF_COMPARE_EXCHANGE128
      return 1;
    default: return 0;
  }
}

uint64_t hle_GetCurrentProcess(Kernel&, X64Interpreter&) { return ~0ull; }      // (HANDLE)-1
uint64_t hle_GetCurrentThread(Kernel&, X64Interpreter&) { return ~0ull - 1; }   // (HANDLE)-2

uint64_t hle_GetSystemInfo(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t p = arg(c, 0);
  const uint8_t zeros[48] = {};
  m.write(p, zeros, sizeof zeros);
  m.write<uint16_t>(p + 0, 9);  // PROCESSOR_ARCHITECTURE_AMD64
  m.write<uint32_t>(p + 4, 0x1000);
  m.write<uint64_t>(p + 8, 0x10000);
  m.write<uint64_t>(p + 16, 0x7FFFFFFEFFFFull);
  m.write<uint64_t>(p + 24, 0xFF);
  m.write<uint32_t>(p + 32, 8);
  m.write<uint32_t>(p + 36, 8664);
  m.write<uint32_t>(p + 40, 0x10000);
  m.write<uint16_t>(p + 44, 0x17);
  return 0;
}

uint64_t hle_GetCurrentThreadStackLimits(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  m.write<uint64_t>(arg(c, 0), m.read<uint64_t>(k.host.teb + kTebStackLimit));
  m.write<uint64_t>(arg(c, 1), m.read<uint64_t>(k.host.teb + kTebStackBase));
  return 0;
}

uint64_t hle_GetStartupInfoW(Kernel& k, X64Interpreter& c) {
  const uint8_t zeros[104] = {};
  k.memory().write(arg(c, 0), zeros, sizeof zeros);
  k.memory().write<uint32_t>(arg(c, 0), 104);
  return 0;
}

uint64_t hle_GetCommandLineA(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["cmdline_a"];
  if (!p) p = k.alloc_string(k.host.exe_name);
  return p;
}
uint64_t hle_GetCommandLineW(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["cmdline_w"];
  if (!p) p = k.alloc_wstring(k.host.exe_name);
  return p;
}

// ---------------------------------------------------------------- TLS / FLS

uint64_t hle_TlsAlloc(Kernel& k, X64Interpreter&) {
  for (int i = 0; i < 64; ++i)
    if (!(k.tls_used & (1ull << i))) {
      k.tls_used |= 1ull << i;
      k.memory().write<uint64_t>(k.host.teb + kTebTlsSlots + 8ull * i, 0);
      return static_cast<uint64_t>(i);
    }
  return 0xFFFFFFFFu;  // TLS_OUT_OF_INDEXES
}
uint64_t hle_TlsFree(Kernel& k, X64Interpreter& c) {
  if (arg(c, 0) < 64) k.tls_used &= ~(1ull << arg(c, 0));
  return 1;
}
uint64_t hle_TlsGetValue(Kernel& k, X64Interpreter& c) {
  if (arg(c, 0) >= 64) return 0;
  set_last_error(k, 0);
  return k.memory().read<uint64_t>(k.host.teb + kTebTlsSlots + 8 * arg(c, 0));
}
uint64_t hle_TlsSetValue(Kernel& k, X64Interpreter& c) {
  if (arg(c, 0) >= 64) return 0;
  k.memory().write<uint64_t>(k.host.teb + kTebTlsSlots + 8 * arg(c, 0), arg(c, 1));
  return 1;
}

uint64_t hle_FlsAlloc(Kernel& k, X64Interpreter&) {
  k.fls_slots.push_back(0);
  k.fls_used.push_back(true);
  return k.fls_slots.size() - 1;
}
uint64_t hle_FlsFree(Kernel& k, X64Interpreter& c) {
  if (arg(c, 0) < k.fls_used.size()) k.fls_used[arg(c, 0)] = false;
  return 1;
}
uint64_t hle_FlsGetValue(Kernel& k, X64Interpreter& c) {
  return arg(c, 0) < k.fls_slots.size() ? k.fls_slots[arg(c, 0)] : 0;
}
uint64_t hle_FlsSetValue(Kernel& k, X64Interpreter& c) {
  if (arg(c, 0) >= k.fls_slots.size()) return 0;
  k.fls_slots[arg(c, 0)] = arg(c, 1);
  return 1;
}

// ---------------------------------------------------------------- modules

std::string name_arg(Kernel& k, uint64_t p, bool wide) {
  if (!p) return {};
  return wide ? k.read_wstring(p) : k.memory().read_cstring(p);
}

uint64_t module_handle(Kernel& k, X64Interpreter& c, bool wide) {
  const uint64_t h = k.host.module_handle(name_arg(k, arg(c, 0), wide));
  if (!h) set_last_error(k, 126);  // ERROR_MOD_NOT_FOUND
  return h;
}
uint64_t hle_GetModuleHandleA(Kernel& k, X64Interpreter& c) { return module_handle(k, c, false); }
uint64_t hle_GetModuleHandleW(Kernel& k, X64Interpreter& c) { return module_handle(k, c, true); }
uint64_t hle_GetModuleHandleExW(Kernel& k, X64Interpreter& c) {
  // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS (4) isn't supported yet: report the main module.
  const uint64_t h = (arg(c, 0) & 4) ? k.host.module_handle("") : k.host.module_handle(name_arg(k, arg(c, 1), true));
  if (arg(c, 2)) k.memory().write<uint64_t>(arg(c, 2), h);
  return h ? 1 : 0;
}

uint64_t load_library(Kernel& k, X64Interpreter& c, bool wide) {
  const uint64_t h = k.host.load_library(name_arg(k, arg(c, 0), wide));
  if (!h) set_last_error(k, 126);
  return h;
}
uint64_t hle_LoadLibraryA(Kernel& k, X64Interpreter& c) { return load_library(k, c, false); }
uint64_t hle_LoadLibraryW(Kernel& k, X64Interpreter& c) { return load_library(k, c, true); }

uint64_t hle_GetProcAddress(Kernel& k, X64Interpreter& c) {
  const uint64_t name = arg(c, 1);
  if (name < 0x10000) {  // import by ordinal: not supported yet
    set_last_error(k, 127);
    return 0;
  }
  const uint64_t p = k.host.proc_address(arg(c, 0), k.memory().read_cstring(name));
  if (!p) set_last_error(k, 127);  // ERROR_PROC_NOT_FOUND
  return p;
}

uint64_t module_file_name(Kernel& k, X64Interpreter& c, bool wide) {
  const std::string path = "G:\\" + k.host.exe_name;
  const uint64_t buf = arg(c, 1), size = arg(c, 2);
  if (!size) return 0;
  const size_t n = std::min<size_t>(path.size(), size - 1);
  for (size_t i = 0; i <= n; ++i) {
    const char ch = i < n ? path[i] : 0;
    if (wide) k.memory().write<uint16_t>(buf + 2 * i, static_cast<unsigned char>(ch));
    else k.memory().write<uint8_t>(buf + i, static_cast<uint8_t>(ch));
  }
  return n;
}
uint64_t hle_GetModuleFileNameA(Kernel& k, X64Interpreter& c) { return module_file_name(k, c, false); }
uint64_t hle_GetModuleFileNameW(Kernel& k, X64Interpreter& c) { return module_file_name(k, c, true); }

// ---------------------------------------------------------------- console output

constexpr uint64_t kStdHandleBase = 0xF0000000;

// Guest console output, with a "[guest] " prefix at the start of each line.
void guest_out(Kernel& k, const std::string& s) {
  bool& at_start = k.output_at_line_start;
  std::string out;
  for (char ch : s) {
    if (at_start) out += "[guest] ";
    out += ch;
    at_start = ch == '\n';
  }
  std::cout << out << std::flush;
}
uint64_t hle_GetStdHandle(Kernel&, X64Interpreter& c) { return kStdHandleBase | (arg(c, 0) & 0xFF); }
uint64_t hle_WriteFile(Kernel& k, X64Interpreter& c) {
  const uint64_t h = arg(c, 0), buf = arg(c, 1), n = arg(c, 2), written = arg(c, 3);
  if ((h & ~0xFFull) != kStdHandleBase) {
    set_last_error(k, 6);  // ERROR_INVALID_HANDLE: real file I/O isn't emulated yet
    return 0;
  }
  std::string s(n, '\0');
  if (n) k.memory().read(buf, s.data(), n);
  guest_out(k, s);
  if (written) k.memory().write<uint32_t>(written, static_cast<uint32_t>(n));
  return 1;
}

bool is_std_handle(uint64_t h) { return (h & ~0xFFull) == kStdHandleBase; }

// NtWriteFile(handle, event, apc, apc_ctx, iosb, buffer, length, offset, key)
uint64_t hle_NtWriteFile(Kernel& k, X64Interpreter& c) {
  const uint64_t h = arg(c, 0), iosb = arg(c, 4), buf = arg(c, 5), n = arg(c, 6) & 0xFFFFFFFF;
  if (!is_std_handle(h)) return 0xC0000008;  // STATUS_INVALID_HANDLE
  std::string s(n, '\0');
  if (n) k.memory().read(buf, s.data(), n);
  guest_out(k, s);
  if (iosb) {
    k.memory().write<uint64_t>(iosb, 0);      // Status = STATUS_SUCCESS
    k.memory().write<uint64_t>(iosb + 8, n);  // Information = bytes written
  }
  return 0;
}

uint64_t hle_WriteConsoleW(Kernel& k, X64Interpreter& c) {
  const uint64_t buf = arg(c, 1), n = arg(c, 2) & 0xFFFFFFFF, written = arg(c, 3);
  std::string s;
  for (uint64_t i = 0; i < n; ++i) {
    const uint16_t ch = k.memory().read<uint16_t>(buf + 2 * i);
    s.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
  }
  guest_out(k, s);
  if (written) k.memory().write<uint32_t>(written, static_cast<uint32_t>(n));
  return 1;
}

uint64_t hle_GetFileType(Kernel& k, X64Interpreter& c) {
  if (is_std_handle(arg(c, 0))) return 2;  // FILE_TYPE_CHAR
  set_last_error(k, 6);
  return 0;  // FILE_TYPE_UNKNOWN
}

// Not a console: programs then fall back to WriteFile/NtWriteFile for output.
uint64_t hle_GetConsoleMode(Kernel& k, X64Interpreter&) {
  set_last_error(k, 6);
  return 0;
}

uint64_t hle_GetEnvironmentVariable(Kernel& k, X64Interpreter&) {
  set_last_error(k, 203);  // ERROR_ENVVAR_NOT_FOUND: the guest environment is empty
  return 0;
}

// ProcessPrng(buffer, length) / BCryptGenRandom(alg, buffer, length, flags)
void fill_random(Kernel& k, uint64_t buf, uint64_t n) {
  std::vector<uint8_t> bytes(n);
  arc4random_buf(bytes.data(), bytes.size());
  if (n) k.memory().write(buf, bytes.data(), n);
}
uint64_t hle_ProcessPrng(Kernel& k, X64Interpreter& c) {
  fill_random(k, arg(c, 0), arg(c, 1));
  return 1;
}
uint64_t hle_BCryptGenRandom(Kernel& k, X64Interpreter& c) {
  fill_random(k, arg(c, 1), arg(c, 2) & 0xFFFFFFFF);
  return 0;  // STATUS_SUCCESS
}

uint64_t hle_AddVectoredExceptionHandler(Kernel&, X64Interpreter& c) { return arg(c, 1) ? arg(c, 1) : 1; }

// ---------------------------------------------------------------- C locale

// Classification table for the "C" locale, as returned by __pctype_func.
// One extra leading entry so that index -1 (EOF) is valid, as in the CRT.
uint64_t hle_pctype(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["pctype"];
  if (!p) {
    enum : uint16_t { U = 0x1, L = 0x2, D = 0x4, S = 0x8, P = 0x10, C = 0x20, B = 0x40, H = 0x80, A = 0x100 };
    const uint64_t t = k.heap().alloc(257 * 2, true);
    for (int ch = 0; ch < 256; ++ch) {
      uint16_t f = 0;
      if (ch < 0x20 || ch == 0x7F) f |= C;
      if ((ch >= 9 && ch <= 13) || ch == ' ') f |= S;
      if (ch == ' ' || ch == '\t') f |= B;
      if (ch >= 'A' && ch <= 'Z') f |= U | A;
      if (ch >= 'a' && ch <= 'z') f |= L | A;
      if (ch >= '0' && ch <= '9') f |= D | H;
      if ((ch >= 'A' && ch <= 'F') || (ch >= 'a' && ch <= 'f')) f |= H;
      if (ch > 0x20 && ch < 0x7F && !(f & (U | L | D))) f |= P;
      k.memory().write<uint16_t>(t + 2 + 2ull * ch, f);
    }
    p = t + 2;
  }
  return p;
}

uint64_t hle_setlocale(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["locale_C"];
  if (!p) p = k.alloc_string("C");
  return p;  // every request is answered with the "C" locale
}
uint64_t hle_wsetlocale(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["locale_wC"];
  if (!p) p = k.alloc_wstring("C");
  return p;
}

// struct lconv: 10 char*, 8 chars, then 10 wchar_t* (UCRT layout).
uint64_t hle_localeconv(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["lconv"];
  if (!p) {
    auto& m = k.memory();
    p = k.heap().alloc(0xA8, true);
    const uint64_t dot = k.alloc_string("."), empty = k.alloc_string("");
    const uint64_t wdot = k.alloc_wstring("."), wempty = k.alloc_wstring("");
    for (int i = 0; i < 10; ++i) {
      m.write<uint64_t>(p + 8ull * i, i == 0 ? dot : empty);
      m.write<uint64_t>(p + 0x58 + 8ull * i, i == 0 ? wdot : wempty);
    }
    for (int i = 0; i < 8; ++i) m.write<uint8_t>(p + 0x50 + i, 127);  // CHAR_MAX: "not available"
  }
  return p;
}

uint64_t hle_lc_locale_name(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["lc_locale_name"];
  if (!p) p = k.heap().alloc(6 * 8, true);  // all NULL: the "C" locale
  return p;
}

uint64_t hle_mb_cur_max(Kernel&, X64Interpreter&) { return 1; }

// ---------------------------------------------------------------- stdio

// FILE objects for stdin/stdout/stderr (UCRT __crt_stdio_stream_data, 0x58 bytes each).
uint64_t hle_acrt_iob_func(Kernel& k, X64Interpreter& c) {
  auto& p = k.named_statics["iob"];
  if (!p) {
    p = k.heap().alloc(3 * 0x58, true);
    for (int i = 0; i < 3; ++i) {
      k.memory().write<int32_t>(p + 0x58ull * i + 0x14, i == 0 ? 0x1 : 0x2);  // _flags: read / write
      k.memory().write<int32_t>(p + 0x58ull * i + 0x18, i);                    // _file
    }
  }
  return p + 0x58 * std::min<uint64_t>(arg(c, 0) & 0xFFFFFFFF, 2);
}

// ---------------------------------------------------------------- kernel objects
// Single guest thread: a wait could never be satisfied by another thread, so
// waits report "signalled" immediately. Real threads are on the roadmap.

uint64_t hle_new_handle(Kernel& k, X64Interpreter&) {
  k.next_handle += 4;
  return k.next_handle;
}
uint64_t hle_wait_signalled(Kernel&, X64Interpreter&) { return 0; }  // WAIT_OBJECT_0

// ---------------------------------------------------------------- exception support

// RtlCaptureContext(CONTEXT*): the caller's registers, as if it had just returned.
uint64_t hle_RtlCaptureContext(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const auto& s = c.state();
  const uint64_t ctx = arg(c, 0);
  std::vector<uint8_t> zeros(0x4D0, 0);
  m.write(ctx, zeros.data(), zeros.size());
  m.write<uint32_t>(ctx + 0x30, 0x10000B);  // ContextFlags: CONTEXT_FULL
  m.write<uint32_t>(ctx + 0x34, s.mxcsr);
  m.write<uint16_t>(ctx + 0x38, 0x33);      // SegCs
  m.write<uint16_t>(ctx + 0x42, 0x2B);      // SegSs
  m.write<uint32_t>(ctx + 0x44, static_cast<uint32_t>(s.rflags));
  for (int r = 0; r < 16; ++r) m.write<uint64_t>(ctx + 0x78 + 8ull * r, s.gpr[r]);
  const uint64_t ret = m.read<uint64_t>(s.gpr[RSP]);
  m.write<uint64_t>(ctx + 0x78 + 8ull * RSP, s.gpr[RSP] + 8);
  m.write<uint64_t>(ctx + 0xF8, ret);       // Rip
  m.write<uint32_t>(ctx + 0x100 + 0x18, s.mxcsr);  // FltSave.MxCsr
  for (int x = 0; x < 16; ++x) m.write(ctx + 0x1A0 + 16ull * x, s.ymm[x].b, 16);
  return 0;
}

// RtlLookupFunctionEntry(pc, &image_base, history): binary search of the image's .pdata.
uint64_t hle_RtlLookupFunctionEntry(Kernel& k, X64Interpreter& c) {
  const uint64_t pc = arg(c, 0), base_out = arg(c, 1);
  uint64_t base = 0, pdata = 0;
  uint32_t size = 0;
  if (!k.host.image_for_pc || !k.host.image_for_pc(pc, &base, &pdata, &size) || !pdata) return 0;
  if (base_out) k.memory().write<uint64_t>(base_out, base);
  const uint32_t rva = static_cast<uint32_t>(pc - base);
  int64_t lo = 0, hi = static_cast<int64_t>(size / 12) - 1;
  while (lo <= hi) {
    const int64_t mid = (lo + hi) / 2;
    const uint64_t e = pdata + 12ull * mid;
    const uint32_t begin = k.memory().read<uint32_t>(e), end = k.memory().read<uint32_t>(e + 4);
    if (rva < begin) hi = mid - 1;
    else if (rva >= end) lo = mid + 1;
    else return e;
  }
  return 0;  // leaf function: no unwind data
}

uint64_t hle_winmain_cmdline(Kernel& k, X64Interpreter&) {
  auto& p = k.named_statics["winmain_cmdline"];
  if (!p) p = k.alloc_string("");  // no arguments after the program name
  return p;
}

// _get_stream_buffer_pointers(FILE*, char*** base, char*** ptr, int** count)
uint64_t hle_get_stream_buffer_pointers(Kernel& k, X64Interpreter& c) {
  const uint64_t f = arg(c, 0);
  if (arg(c, 1)) k.memory().write<uint64_t>(arg(c, 1), f + 0x08);  // _base
  if (arg(c, 2)) k.memory().write<uint64_t>(arg(c, 2), f + 0x00);  // _ptr
  if (arg(c, 3)) k.memory().write<uint64_t>(arg(c, 3), f + 0x10);  // _cnt
  return 0;
}

// wcscat_s(dst, size_in_chars, src)
uint64_t hle_wcscat_s(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t dst = arg(c, 0), size = arg(c, 1), src = arg(c, 2);
  if (!dst || !src || !size) return 22;  // EINVAL
  uint64_t n = 0;
  while (n < size && m.read<uint16_t>(dst + 2 * n)) ++n;
  for (uint64_t i = 0;; ++i) {
    if (n + i >= size) {
      m.write<uint16_t>(dst, 0);
      return 34;  // ERANGE
    }
    const uint16_t ch = m.read<uint16_t>(src + 2 * i);
    m.write<uint16_t>(dst + 2 * (n + i), ch);
    if (!ch) return 0;
  }
}

// RtlPcToFileHeader(pc, &base): the image containing pc.
uint64_t hle_RtlPcToFileHeader(Kernel& k, X64Interpreter& c) {
  uint64_t base = 0, pdata = 0;
  uint32_t size = 0;
  if (!k.host.image_for_pc || !k.host.image_for_pc(arg(c, 0), &base, &pdata, &size)) base = 0;
  if (arg(c, 1)) k.memory().write<uint64_t>(arg(c, 1), base);
  return base;
}

// Registry: the guest sees an empty registry for now.
uint64_t hle_reg_not_found(Kernel&, X64Interpreter&) { return 2; }  // ERROR_FILE_NOT_FOUND

// File attributes for paths on the game drive (G:\ = the game folder); anything else "not found".
uint64_t file_attributes(Kernel& k, X64Interpreter& c, bool wide) {
  const std::string guest = wide ? k.read_wstring(arg(c, 0)) : k.memory().read_cstring(arg(c, 0));
  const std::string host = k.host.host_path ? k.host.host_path(guest) : std::string{};
  std::error_code ec;
  if (!host.empty() && std::filesystem::exists(host, ec))
    return std::filesystem::is_directory(host, ec) ? 0x10 : 0x80;  // DIRECTORY / NORMAL
  set_last_error(k, 2);  // ERROR_FILE_NOT_FOUND
  return 0xFFFFFFFFu;    // INVALID_FILE_ATTRIBUTES
}
uint64_t hle_GetFileAttributesW(Kernel& k, X64Interpreter& c) { return file_attributes(k, c, true); }
uint64_t hle_GetFileAttributesA(Kernel& k, X64Interpreter& c) { return file_attributes(k, c, false); }
uint64_t hle_CreateFile(Kernel& k, X64Interpreter&) {
  set_last_error(k, 2);
  return ~0ull;  // INVALID_HANDLE_VALUE
}

// ---------------------------------------------------------------- Xbox memory (xmem.dll)
// XMemAlloc(size, attributes) / XMemFree(p, attributes) and the default variants.
uint64_t hle_XMemAlloc(Kernel& k, X64Interpreter& c) { return k.heap().alloc(arg(c, 0), false); }
uint64_t hle_XMemFree(Kernel& k, X64Interpreter& c) {
  k.heap().free(arg(c, 0));
  return 0;
}

uint64_t ret0(Kernel&, X64Interpreter&) { return 0; }
uint64_t ret1(Kernel&, X64Interpreter&) { return 1; }

}  // namespace

void register_win32_hle(std::unordered_map<std::string, HleFn>& t) {
  // C runtime start-up (api-ms-win-crt-runtime / ucrtbase)
  t["__p___argc"] = hle_p_argc;
  t["__p___argv"] = hle_p_argv;
  t["__p___wargv"] = hle_p_wargv;
  t["__p__commode"] = hle_p_commode;
  t["_get_initial_narrow_environment"] = hle_initial_env;
  t["_get_initial_wide_environment"] = hle_initial_wenv;
  t["_initialize_onexit_table"] = hle_initialize_onexit_table;
  t["_initterm"] = hle_initterm;
  t["_initterm_e"] = hle_initterm_e;
  t["exit"] = hle_exit;
  t["_exit"] = hle_exit;
  t["abort"] = hle_abort;
  t["terminate"] = hle_abort;
  t["_errno"] = hle_errno;
  for (const char* n : {"_configure_narrow_argv", "_configure_wide_argv", "_initialize_narrow_environment",
                        "_initialize_wide_environment", "_set_app_type", "__setusermatherr", "_set_fmode",
                        "_configthreadlocale", "_set_new_mode", "_seh_filter_exe", "_crt_atexit",
                        "_register_onexit_function", "_register_thread_local_exe_atexit_callback", "_cexit",
                        "_c_exit", "_set_invalid_parameter_handler", "_set_purecall_handler"})
    t[n] = ret0;

  // Memory
  t["malloc"] = hle_malloc;
  t["calloc"] = hle_calloc;
  t["free"] = hle_free;
  t["realloc"] = hle_realloc;
  t["GetProcessHeap"] = hle_GetProcessHeap;
  t["HeapAlloc"] = hle_HeapAlloc;
  t["HeapFree"] = hle_HeapFree;
  t["HeapReAlloc"] = hle_HeapReAlloc;
  t["HeapSize"] = hle_HeapSize;
  t["HeapCreate"] = hle_HeapCreate;
  t["HeapDestroy"] = ret1;
  t["HeapSetInformation"] = ret1;
  t["LocalAlloc"] = hle_LocalAlloc;
  t["LocalFree"] = hle_LocalFree;
  t["VirtualAlloc"] = hle_VirtualAlloc;
  t["VirtualFree"] = ret1;
  t["VirtualProtect"] = hle_VirtualProtect;
  t["memset"] = hle_memset;
  t["memcpy"] = hle_memmove;
  t["memmove"] = hle_memmove;
  t["memcmp"] = hle_memcmp;
  t["strlen"] = hle_strlen;
  t["wcslen"] = hle_wcslen;
  t["strcmp"] = hle_strcmp;
  t["strncmp"] = hle_strncmp;

  // Errors, synchronisation (single-threaded: locks always succeed)
  t["GetLastError"] = hle_GetLastError;
  t["SetLastError"] = hle_SetLastError;
  t["InitializeCriticalSection"] = hle_InitializeCriticalSection;
  t["InitializeCriticalSectionAndSpinCount"] = hle_InitializeCriticalSection;
  t["InitializeCriticalSectionEx"] = hle_InitializeCriticalSection;
  t["TryEnterCriticalSection"] = ret1;
  t["TryAcquireSRWLockExclusive"] = ret1;
  t["TryAcquireSRWLockShared"] = ret1;
  for (const char* n : {"EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection", "InitializeSRWLock",
                        "AcquireSRWLockExclusive", "AcquireSRWLockShared", "ReleaseSRWLockExclusive",
                        "ReleaseSRWLockShared"})
    t[n] = ret0;
  t["InitializeSListHead"] = hle_InitializeSListHead;
  t["InterlockedPushEntrySList"] = hle_InterlockedPushEntrySList;
  t["InterlockedPopEntrySList"] = hle_InterlockedPopEntrySList;
  t["InterlockedFlushSList"] = hle_InterlockedFlushSList;
  t["EncodePointer"] = hle_identity;
  t["DecodePointer"] = hle_identity;

  // System / process queries
  t["IsProcessorFeaturePresent"] = hle_IsProcessorFeaturePresent;
  t["IsDebuggerPresent"] = ret0;
  t["GetCurrentProcess"] = hle_GetCurrentProcess;
  t["GetCurrentThread"] = hle_GetCurrentThread;
  t["GetCurrentProcessorNumber"] = ret0;
  t["GetSystemInfo"] = hle_GetSystemInfo;
  t["GetCurrentThreadStackLimits"] = hle_GetCurrentThreadStackLimits;
  t["GetStartupInfoW"] = hle_GetStartupInfoW;
  t["GetCommandLineA"] = hle_GetCommandLineA;
  t["GetCommandLineW"] = hle_GetCommandLineW;
  t["SetUnhandledExceptionFilter"] = ret0;
  t["UnhandledExceptionFilter"] = ret0;
  t["DisableThreadLibraryCalls"] = ret1;

  // TLS / FLS
  t["TlsAlloc"] = hle_TlsAlloc;
  t["TlsFree"] = hle_TlsFree;
  t["TlsGetValue"] = hle_TlsGetValue;
  t["TlsSetValue"] = hle_TlsSetValue;
  t["FlsAlloc"] = hle_FlsAlloc;
  t["FlsFree"] = hle_FlsFree;
  t["FlsGetValue"] = hle_FlsGetValue;
  t["FlsSetValue"] = hle_FlsSetValue;

  // Modules
  t["GetModuleHandleA"] = hle_GetModuleHandleA;
  t["GetModuleHandleW"] = hle_GetModuleHandleW;
  t["GetModuleHandleExW"] = hle_GetModuleHandleExW;
  t["LoadLibraryA"] = hle_LoadLibraryA;
  t["LoadLibraryExA"] = hle_LoadLibraryA;
  t["LoadLibraryW"] = hle_LoadLibraryW;
  t["LoadLibraryExW"] = hle_LoadLibraryW;
  t["FreeLibrary"] = ret1;
  t["GetProcAddress"] = hle_GetProcAddress;
  t["GetModuleFileNameA"] = hle_GetModuleFileNameA;
  t["GetModuleFileNameW"] = hle_GetModuleFileNameW;

  // C locale and stdio
  t["__pctype_func"] = hle_pctype;
  t["setlocale"] = hle_setlocale;
  t["_wsetlocale"] = hle_wsetlocale;
  t["localeconv"] = hle_localeconv;
  t["___lc_locale_name_func"] = hle_lc_locale_name;
  t["___mb_cur_max_func"] = hle_mb_cur_max;
  for (const char* n : {"___lc_codepage_func", "___lc_collate_cp_func", "_lock_locales", "_unlock_locales"})
    t[n] = ret0;
  t["__acrt_iob_func"] = hle_acrt_iob_func;

  // Kernel objects
  for (const char* n : {"CreateEventA", "CreateEventW", "CreateEventExA", "CreateEventExW", "CreateMutexA",
                        "CreateMutexW", "CreateMutexExW", "CreateSemaphoreW", "CreateSemaphoreExW",
                        "CreateWaitableTimerExW"})
    t[n] = hle_new_handle;
  for (const char* n : {"SetEvent", "ResetEvent", "ReleaseMutex", "ReleaseSemaphore", "CloseHandle", "SetWaitableTimer"})
    t[n] = ret1;
  for (const char* n : {"WaitForSingleObject", "WaitForSingleObjectEx", "WaitForMultipleObjects",
                        "WaitForMultipleObjectsEx"})
    t[n] = hle_wait_signalled;

  t["_get_narrow_winmain_command_line"] = hle_winmain_cmdline;
  t["_get_stream_buffer_pointers"] = hle_get_stream_buffer_pointers;
  t["wcscat_s"] = hle_wcscat_s;
  t["RtlPcToFileHeader"] = hle_RtlPcToFileHeader;
  for (const char* n : {"RegOpenKeyW", "RegOpenKeyExW", "RegOpenKeyExA", "RegQueryValueExW", "RegQueryValueExA",
                        "RegGetValueW", "RegGetValueA"})
    t[n] = hle_reg_not_found;
  t["RegCloseKey"] = ret0;
  t["GetFileAttributesW"] = hle_GetFileAttributesW;
  t["GetFileAttributesA"] = hle_GetFileAttributesA;
  for (const char* n : {"CreateFileW", "CreateFileA", "CreateFile2"}) t[n] = hle_CreateFile;

  // Xbox memory: XMemVirtualAlloc has VirtualAlloc's leading arguments
  t["XMemVirtualAlloc"] = hle_VirtualAlloc;
  t["XMemVirtualFree"] = ret1;
  t["XMemVirtualProtect"] = hle_VirtualProtect;
  t["XMemAlloc"] = hle_XMemAlloc;
  t["XMemAllocDefault"] = hle_XMemAlloc;
  t["XMemFree"] = hle_XMemFree;
  t["XMemFreeDefault"] = hle_XMemFree;
  t["D3D12ConfigureVirtualMemoryX"] = ret0;  // S_OK: no GPU address-space limits to configure yet

  // Exception support
  t["RtlCaptureContext"] = hle_RtlCaptureContext;
  t["RtlLookupFunctionEntry"] = hle_RtlLookupFunctionEntry;

  // Console
  t["GetStdHandle"] = hle_GetStdHandle;
  t["WriteFile"] = hle_WriteFile;
  t["NtWriteFile"] = hle_NtWriteFile;
  t["WriteConsoleW"] = hle_WriteConsoleW;
  t["GetFileType"] = hle_GetFileType;
  t["GetConsoleMode"] = hle_GetConsoleMode;
  t["GetEnvironmentVariableW"] = hle_GetEnvironmentVariable;
  t["GetEnvironmentVariableA"] = hle_GetEnvironmentVariable;
  t["ProcessPrng"] = hle_ProcessPrng;
  t["BCryptGenRandom"] = hle_BCryptGenRandom;
  t["AddVectoredExceptionHandler"] = hle_AddVectoredExceptionHandler;
  t["RemoveVectoredExceptionHandler"] = ret1;
  t["SetThreadStackGuarantee"] = ret1;
}

}  // namespace sable
