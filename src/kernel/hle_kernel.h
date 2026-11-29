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
#include <ostream>
#include <string>
#include <vector>

#include "core/memory.h"
#include "cpu/x64_interpreter.h"

namespace sable {

class Kernel;
using HleFn = uint64_t (*)(Kernel&, X64Interpreter&);

class Kernel {
 public:
  static constexpr uint64_t kThunkBase = 0x7FFE0000;
  static constexpr uint64_t kThunkStride = 16;
  static constexpr uint64_t kMaxThunks = 8192;
  static constexpr uint64_t kExitThunk = kThunkBase;                         // return address of the entry point
  static constexpr uint64_t kCallReturnThunk = kThunkBase + kThunkStride;   // return address of host->guest calls
  static constexpr size_t kFirstImportThunk = 2;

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

 private:
  struct Thunk {
    std::string dll, name;
    HleFn fn = nullptr;
    uint64_t calls = 0;
  };
  Memory& mem_;
  std::vector<Thunk> thunks_;
  std::vector<std::string> debug_output_;
  bool exited_ = false;
  bool call_returned_ = false;
  int exit_code_ = 0;
};

}  // namespace sable
