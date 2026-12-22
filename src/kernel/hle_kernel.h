// SPDX-License-Identifier: GPL-3.0-or-later
// High-level emulation (HLE) of the console OS layer.
//
// Instead of booting the console OS, every function a game imports is bound
// to a "thunk" address. When the CPU jumps to a thunk, the matching C++
// handler runs on the host and returns to the game (Windows x64 ABI: args in
// RCX, RDX, R8, R9, return value in RAX).
//
// Unknown imports are logged and return 0 so execution can continue; the
// compatibility report lists them so contributors know what to implement next.
#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <ostream>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/memory.h"
#include "cpu/x64_interpreter.h"
#include "kernel/guest_heap.h"
#include "kernel/threads.h"

namespace sable {

class Kernel;
struct OpenFile;   // hle_file.cpp
struct FindState;  // hle_file.cpp
struct GdkState;   // hle_gdk.cpp
using HleFn = uint64_t (*)(Kernel&, X64Interpreter&);

// Services the kernel needs from the runtime that owns it.
struct KernelHost {
  // Call guest code (Windows x64 ABI); false if it didn't return normally.
  std::function<bool(uint64_t fn, std::vector<uint64_t> args, uint64_t* result)> call;
  std::function<uint64_t(const std::string& name)> module_handle;  // "" = main executable
  std::function<uint64_t(const std::string& name)> load_library;   // loads + runs DllMain; 0 if missing
  std::function<uint64_t(uint64_t module, const std::string& name)> proc_address;
  // Image containing `pc`: returns false if none. Fills base and its .pdata table.
  std::function<bool(uint64_t pc, uint64_t* base, uint64_t* pdata, uint32_t* pdata_size)> image_for_pc;
  // Guest path -> host path ("" if outside the emulated file system). G:\ is the game folder.
  std::function<std::string(const std::string& guest_path)> host_path;
  uint64_t teb = 0;
  std::string exe_name = "game.exe";
  uint32_t title_id = 0;  // from MicrosoftGame.config; 0 if unknown
};

class Kernel {
 public:
  static constexpr uint64_t kThunkBase = 0x7FFE0000;
  static constexpr uint64_t kThunkStride = 16;
  static constexpr uint64_t kMaxThunks = 8192;
  static constexpr uint64_t kExitThunk = kThunkBase;                         // return address of the entry point
  static constexpr uint64_t kCallReturnThunk = kThunkBase + kThunkStride;   // return address of host->guest calls
  static constexpr uint64_t kThreadExitThunk = kThunkBase + 2 * kThunkStride;  // return address of thread start routines
  static constexpr uint64_t kContinuationThunk = kThunkBase + 3 * kThunkStride;  // resumes GuestThread::continuations
  static constexpr size_t kFirstImportThunk = 4;

  explicit Kernel(Memory& mem);

  // Returns the guest address the game should call for this import.
  uint64_t bind_import(const std::string& dll, const std::string& name);
  static bool is_implemented(const std::string& name);

  bool handle_trap(X64Interpreter& cpu);  // false => stop execution

  void request_exit(int code) {
    exited_ = true;
    exit_code_ = code;
  }
  bool exited() const { return exited_; }
  bool call_returned() const { return call_returned_; }
  void clear_call_returned() { call_returned_ = false; }
  int exit_code() const { return exit_code_; }

  Memory& memory() { return mem_; }
  std::vector<std::string>& debug_output() { return debug_output_; }
  void print_report(std::ostream& os) const;
  size_t missing_imports_called() const;  // distinct unimplemented imports the guest actually called

  bool verbose = false;

  // ---- state used by the HLE handlers
  KernelHost host;
  GuestHeap& heap() { return heap_; }
  ThreadManager& threads() { return threads_; }
  uint64_t current_teb() { return threads_.current() ? threads_.current()->teb : host.teb; }
  std::vector<TlsTemplate> tls_templates;  // static TLS of every loaded module, by TLS index
  int host_call_depth = 0;                 // >0 while the host is calling into the guest (DllMain...)
  uint64_t threads_created = 0;
  uint64_t process_heap = 0x7FFD0000;  // pseudo handle returned by GetProcessHeap
  uint64_t argc_ptr = 0, argv_ptr = 0, env_ptr = 0, wenv_ptr = 0, commode_ptr = 0, wargv_ptr = 0;
  uint64_t tls_used = 0;              // bitmap of TlsAlloc slots (64)
  std::vector<bool> fls_used;        // FlsAlloc indices (values live per thread)
  std::unordered_map<std::string, uint64_t> named_statics;  // lazily allocated guest globals
  bool output_at_line_start = true;
  uint64_t next_handle = 0x1000;  // kernel object handles (events, mutexes...)
  // GDK runtime: interfaces the title asked QueryApiImpl for ("{provider} {interface}" -> count)
  std::map<std::string, uint64_t> gdk_requests;
  bool gdk_initialized = false;
  std::shared_ptr<GdkState> gdk;
  std::unordered_map<uint64_t, std::shared_ptr<OpenFile>> files;  // by handle, or by guest FILE*
  std::unordered_map<uint64_t, std::shared_ptr<FindState>> finds;  // FindFirstFile handles

  // Both are for use as `return k.run_guest(...)` from a handler. The calling
  // guest thread runs normally meanwhile (it can block and be switched away
  // from), and the handler's caller gets what `then` returns.
  using Then = std::function<uint64_t(uint64_t rax)>;
  uint64_t run_guest(X64Interpreter& cpu, uint64_t fn, const std::vector<uint64_t>& args, Then then);  // max 4 args
  uint64_t block_then(X64Interpreter& cpu, Wait wait, Then then);
  uint64_t alloc_string(const std::string& s);      // NUL-terminated, on the guest heap
  uint64_t alloc_wstring(const std::string& s);     // UTF-16LE (ASCII input)
  std::string read_wstring(uint64_t addr, size_t max_len = 4096) const;  // as UTF-8

 private:
  struct Thunk {
    std::string dll, name;
    HleFn fn = nullptr;
    uint64_t calls = 0;
  };
  Memory& mem_;
  GuestHeap heap_{mem_};
  ThreadManager threads_{mem_, heap_};
  std::vector<Thunk> thunks_;
  std::vector<std::string> debug_output_;
  bool exited_ = false;
  bool call_returned_ = false;
  int exit_code_ = 0;
};

}  // namespace sable
