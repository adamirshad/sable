// SPDX-License-Identifier: GPL-3.0-or-later
#include "kernel/hle_kernel.h"

#include <chrono>
#include <iostream>
#include <map>
#include <unordered_map>

namespace sable {

void register_win32_hle(std::unordered_map<std::string, HleFn>& table);
void register_gdk_hle(std::unordered_map<std::string, HleFn>& table);
void register_file_hle(std::unordered_map<std::string, HleFn>& table);
void register_thread_hle(std::unordered_map<std::string, HleFn>& table);
void register_crt_math_hle(std::unordered_map<std::string, HleFn>& table);

namespace {

using Clock = std::chrono::steady_clock;
const Clock::time_point g_boot = Clock::now();

uint64_t arg(X64Interpreter& c, int n) {
  static const Reg regs[] = {RCX, RDX, R8, R9};
  return c.state().gpr[regs[n]];
}

// ---- Handlers. Add new ones here and register them in table() below. -------

uint64_t hle_ExitProcess(Kernel& k, X64Interpreter& c) {
  k.request_exit(static_cast<int>(arg(c, 0)));
  return 0;
}

uint64_t hle_OutputDebugStringA(Kernel& k, X64Interpreter& c) {
  std::string s = k.memory().read_cstring(arg(c, 0));
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
  std::cout << "[guest] " << s << "\n";
  k.debug_output().push_back(s);
  return 0;
}

uint64_t hle_GetTickCount64(Kernel&, X64Interpreter&) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - g_boot).count();
}

uint64_t hle_QueryPerformanceCounter(Kernel& k, X64Interpreter& c) {
  auto ticks = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - g_boot).count() / 100;
  k.memory().write<uint64_t>(arg(c, 0), static_cast<uint64_t>(ticks));
  return 1;
}

uint64_t hle_QueryPerformanceFrequency(Kernel& k, X64Interpreter& c) {
  k.memory().write<uint64_t>(arg(c, 0), 10'000'000);  // 100 ns units
  return 1;
}

// FILETIME: 100 ns intervals since 1601-01-01 UTC.
uint64_t hle_GetSystemTimeAsFileTime(Kernel& k, X64Interpreter& c) {
  constexpr uint64_t kUnixEpochAsFileTime = 116444736000000000ull;
  const auto since_unix = std::chrono::duration_cast<std::chrono::nanoseconds>(
                              std::chrono::system_clock::now().time_since_epoch())
                              .count();
  k.memory().write<uint64_t>(arg(c, 0), kUnixEpochAsFileTime + static_cast<uint64_t>(since_unix / 100));
  return 0;
}

uint64_t hle_return_one(Kernel&, X64Interpreter&) { return 1; }

const std::unordered_map<std::string, HleFn>& table() {
  static const std::unordered_map<std::string, HleFn> t = [] {
    std::unordered_map<std::string, HleFn> m = {
      {"ExitProcess", hle_ExitProcess},
      {"OutputDebugStringA", hle_OutputDebugStringA},
      {"GetTickCount64", hle_GetTickCount64},
      {"GetSystemTimeAsFileTime", hle_GetSystemTimeAsFileTime},
      {"GetSystemTimePreciseAsFileTime", hle_GetSystemTimeAsFileTime},
      {"QueryPerformanceCounter", hle_QueryPerformanceCounter},
      {"QueryPerformanceFrequency", hle_QueryPerformanceFrequency},
      {"GetCurrentProcessId", hle_return_one},
    };
    register_win32_hle(m);  // hle_win32.cpp
    register_file_hle(m);   // hle_file.cpp
    register_gdk_hle(m);    // hle_gdk.cpp
    register_thread_hle(m); // hle_threads.cpp
    register_crt_math_hle(m);  // hle_crt_math.cpp
    return m;
  }();
  return t;
}

}  // namespace

Kernel::Kernel(Memory& mem) : mem_(mem) {
  thunks_.push_back({"<sable>", "<return from entry point>", nullptr, 0});
  thunks_.push_back({"<sable>", "<return from host call>", nullptr, 0});
  thunks_.push_back({"<sable>", "<return from thread start routine>", nullptr, 0});
  thunks_.push_back({"<sable>", "<continuation>", nullptr, 0});
}

bool Kernel::is_implemented(const std::string& name) { return table().count(name) != 0; }

uint64_t Kernel::alloc_string(const std::string& s) {
  const uint64_t p = heap_.alloc(s.size() + 1, true);
  mem_.write(p, s.data(), s.size());
  return p;
}

uint64_t Kernel::alloc_wstring(const std::string& s) {
  const uint64_t p = heap_.alloc((s.size() + 1) * 2, true);
  for (size_t k = 0; k < s.size(); ++k) mem_.write<uint16_t>(p + 2 * k, static_cast<unsigned char>(s[k]));
  return p;
}

std::string Kernel::read_wstring(uint64_t addr, size_t max_len) const {
  std::string s;
  for (size_t k = 0; k < max_len; ++k) {
    const uint16_t c = mem_.read<uint16_t>(addr + 2 * k);
    if (!c) break;
    uint32_t cp = c;
    if (c >= 0xD800 && c < 0xDC00 && k + 1 < max_len) {  // surrogate pair
      const uint16_t lo = mem_.read<uint16_t>(addr + 2 * (k + 1));
      if (lo >= 0xDC00 && lo < 0xE000) {
        cp = 0x10000 + ((c - 0xD800u) << 10) + (lo - 0xDC00u);
        ++k;
      }
    }
    if (cp < 0x80) {
      s.push_back(static_cast<char>(cp));
      continue;
    }
    const int extra = cp < 0x800 ? 1 : cp < 0x10000 ? 2 : 3;
    static constexpr uint8_t kLead[] = {0, 0xC0, 0xE0, 0xF0};
    s.push_back(static_cast<char>(kLead[extra] | (cp >> (6 * extra))));
    for (int i = extra - 1; i >= 0; --i) s.push_back(static_cast<char>(0x80 | ((cp >> (6 * i)) & 0x3F)));
  }
  return s;
}

uint64_t Kernel::run_guest(X64Interpreter& cpu, uint64_t fn, const std::vector<uint64_t>& args, Then then) {
  static const Reg kArgRegs[] = {RCX, RDX, R8, R9};
  auto& s = cpu.state();
  const uint64_t original = s.gpr[RSP];
  const uint64_t frame = (original - 0x20) & ~0xFull;  // aligned, with shadow space
  threads_.current()->continuations.push_back({frame, original, std::move(then)});
  for (size_t k = 0; k < args.size() && k < 4; ++k) s.gpr[kArgRegs[k]] = args[k];
  s.gpr[RSP] = frame;
  cpu.push64(kContinuationThunk);  // where `fn` returns to
  cpu.push64(fn);                  // where this handler "returns" to
  return 0;
}

uint64_t Kernel::block_then(X64Interpreter& cpu, Wait wait, Then then) {
  if (host_call_depth > 0) return then(0);  // DllMain, CRT initialisers: can't be parked
  const uint64_t rsp = cpu.state().gpr[RSP];
  threads_.current()->continuations.push_back({rsp, rsp, std::move(then)});
  cpu.push64(kContinuationThunk);
  threads_.block(std::move(wait));
  return 0;
}

uint64_t Kernel::bind_import(const std::string& dll, const std::string& name) {
  if (thunks_.size() >= kMaxThunks) throw std::runtime_error("too many imports");
  auto it = table().find(name);
  thunks_.push_back({dll, name, it == table().end() ? nullptr : it->second, 0});
  return kThunkBase + (thunks_.size() - 1) * kThunkStride;
}

bool Kernel::handle_trap(X64Interpreter& cpu) {
  auto& s = cpu.state();
  const uint64_t idx = (s.rip - kThunkBase) / kThunkStride;
  if (idx == 0) {  // the entry point returned
    request_exit(static_cast<int>(s.gpr[RAX]));
    return false;
  }
  if (idx == 1) {  // a host-initiated call (e.g. DllMain) returned
    call_returned_ = true;
    return false;
  }
  if (idx == 2) {  // a thread's start routine returned: its return value is the exit code
    threads_.exit_current(static_cast<uint32_t>(s.gpr[RAX]));
    return true;
  }
  if (idx == 3) {  // a guest callback returned, or a wait finished
    auto& stack = threads_.current()->continuations;
    // Frames that don't match belong to callbacks the guest unwound past (longjmp, exceptions).
    while (!stack.empty() && stack.back().resume_rsp != s.gpr[RSP]) stack.pop_back();
    if (stack.empty()) {
      std::cerr << "[hle] continuation without a frame\n";
      return false;
    }
    Continuation f = std::move(stack.back());
    stack.pop_back();
    s.gpr[RSP] = f.original_rsp;
    s.gpr[RAX] = f.fn(s.gpr[RAX]);
    if (exited_) return false;
    s.rip = cpu.pop64();
    return true;
  }
  if (idx >= thunks_.size()) {
    std::cerr << "[hle] jump to unbound thunk slot " << idx << "\n";
    return false;
  }
  Thunk& t = thunks_[idx];
  ++t.calls;
  if (verbose) std::cerr << "[hle] " << t.dll << "!" << t.name << "\n";
  if (t.fn) {
    s.gpr[RAX] = t.fn(*this, cpu);
  } else {
    if (t.calls == 1) std::cerr << "[hle] unimplemented: " << t.dll << "!" << t.name << " (returning 0)\n";
    s.gpr[RAX] = 0;
  }
  if (exited_) return false;
  s.rip = cpu.pop64();  // emulate the `ret` back into guest code
  return true;
}

size_t Kernel::missing_imports_called() const {
  size_t n = 0;
  for (size_t k = kFirstImportThunk; k < thunks_.size(); ++k)
    if (!thunks_[k].fn && thunks_[k].calls) ++n;
  return n;
}

void Kernel::print_report(std::ostream& os) const {
  size_t implemented = 0, missing = 0;
  std::map<std::string, std::vector<const Thunk*>> by_dll;
  for (size_t k = kFirstImportThunk; k < thunks_.size(); ++k) {
    (thunks_[k].fn ? implemented : missing)++;
    by_dll[thunks_[k].dll].push_back(&thunks_[k]);
  }
  os << "Imports: " << (implemented + missing) << " bound, " << implemented << " implemented, "
     << missing << " missing\n";
  if (threads_created) os << "Threads: " << threads_created << " created\n" << threads_.describe();
  if (!gdk_requests.empty()) {
    os << "GDK runtime interfaces requested but not implemented yet: " << gdk_requests.size() << "\n";
    for (const auto& [ids, n] : gdk_requests) os << "  " << ids << "  (" << n << "x)\n";
  }
  for (const auto& [dll, list] : by_dll) {
    os << "  " << dll << "\n";
    for (const Thunk* t : list)
      os << "    " << (t->fn ? "[ok]   " : "[todo] ") << t->name << "  (called " << t->calls << "x)\n";
  }
}

}  // namespace sable
