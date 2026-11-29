// SPDX-License-Identifier: GPL-3.0-or-later
// Reference x86-64 interpreter: integer core (x64_interpreter.cpp) plus
// SSE/SSE2, common SSSE3/SSE4.1 and their AVX/AVX2 VEX forms (x64_simd.cpp).
//
// This is the correctness baseline: every instruction is decoded and executed
// one at a time. A JIT (x86-64 -> ARM64) is planned on top of it and will be
// validated against this interpreter. See docs/ROADMAP.md.
#pragma once
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>

#include "core/memory.h"

namespace sable {

enum Reg : int { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };

// One 256-bit YMM register; XMM is its low 128 bits.
struct Vec256 {
  alignas(32) uint8_t b[32]{};
};

struct CpuState {
  uint64_t gpr[16]{};
  uint64_t rip = 0;
  uint64_t rflags = 0x202;  // IF set, reserved bit 1 set
  uint64_t fs_base = 0;
  uint64_t gs_base = 0;  // Windows x64: GS points at the thread environment block (TEB)
  Vec256 ymm[16]{};
  uint32_t mxcsr = 0x1F80;  // all exceptions masked, round-to-nearest
};

enum class StepResult { Ok, Halt, Breakpoint, Fault };

struct CpuFault : std::runtime_error {
  using std::runtime_error::runtime_error;
};

class X64Interpreter {
 public:
  // Called instead of fetching when RIP lands in the trap range (used for
  // high-level emulation of OS imports). Return false to stop execution.
  using TrapHandler = std::function<bool(X64Interpreter&)>;

  explicit X64Interpreter(Memory& mem) : mem_(mem) {}

  CpuState& state() { return s_; }
  const CpuState& state() const { return s_; }
  Memory& memory() { return mem_; }

  void set_trap_range(uint64_t base, uint64_t size, TrapHandler h) {
    trap_base_ = base;
    trap_size_ = size;
    trap_ = std::move(h);
  }

  StepResult step();
  uint64_t steps() const { return steps_; }
  const std::string& last_error() const { return last_error_; }

  void push64(uint64_t v);
  uint64_t pop64();

 private:
  struct Insn;

  StepResult execute(Insn& i);
  StepResult execute_0f(Insn& i);
  // map: 1 = 0F, 2 = 0F 38, 3 = 0F 3A. Handles legacy SSE and VEX encodings.
  StepResult execute_simd(Insn& i, int map, uint8_t op);
  void decode_vex(Insn& i, uint8_t first);

  uint8_t peek8(const Insn& i) const;
  uint8_t fetch8(Insn& i);
  uint16_t fetch16(Insn& i);
  uint32_t fetch32(Insn& i);
  uint64_t fetch64(Insn& i);
  uint64_t fetch_imm(Insn& i, int bytes);  // sign-extended to 64 bits

  void decode_modrm(Insn& i, int trailing_imm_bytes);

  uint64_t get_reg(const Insn& i, int r, int bytes) const;
  void set_reg(const Insn& i, int r, int bytes, uint64_t v);
  uint64_t read_mem(uint64_t addr, int bytes) const;
  void write_mem(uint64_t addr, int bytes, uint64_t v);
  uint64_t read_rm(const Insn& i, int bytes) const;
  void write_rm(const Insn& i, int bytes, uint64_t v);

  void set_flag(uint64_t bit, bool v) { s_.rflags = v ? (s_.rflags | bit) : (s_.rflags & ~bit); }
  bool flag(uint64_t bit) const { return (s_.rflags & bit) != 0; }
  void set_szp(uint64_t r, int bytes);
  bool cond(int cc) const;
  uint64_t alu(int op, uint64_t a, uint64_t b, int bytes);
  uint64_t imul_trunc(uint64_t a, uint64_t b, int bytes);
  void shift_group(Insn& i, int bytes, unsigned count);
  void group3(Insn& i, int bytes);
  void string_op(Insn& i, uint8_t op, int bytes);
  void bit_test(Insn& i, int kind, uint64_t offset, bool offset_from_reg);
  void cpuid();

  Memory& mem_;
  CpuState s_;
  uint64_t steps_ = 0;
  std::string last_error_;
  uint64_t trap_base_ = 0, trap_size_ = 0;
  TrapHandler trap_;
};

}  // namespace sable
