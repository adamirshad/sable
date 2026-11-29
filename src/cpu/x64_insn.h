// SPDX-License-Identifier: GPL-3.0-or-later
// Per-instruction decode state shared by the integer and SIMD halves of the
// interpreter. Private to src/cpu.
#pragma once
#include <cstdint>

#include "cpu/x64_interpreter.h"

namespace sable {

struct X64Interpreter::Insn {
  uint64_t start = 0, pc = 0;
  uint8_t rex = 0;
  bool rex_w = false;
  int rex_r = 0, rex_x = 0, rex_b = 0;
  bool opsize16 = false, rep = false;
  bool p66 = false;
  uint8_t rep_pfx = 0;  // last F2/F3 prefix seen
  uint64_t seg_base = 0;

  // VEX (AVX) encoding
  bool vex = false;
  bool vex_l = false;  // 256-bit
  int vvvv = 0;        // extra source register
  uint8_t vex_pp = 0;  // implied 0x66 / 0xF3 / 0xF2 or 0
  int vex_map = 1;     // 1 = 0F, 2 = 0F38, 3 = 0F3A

  // ModRM
  int reg = 0;     // reg field incl. REX.R
  int reg_op = 0;  // raw 3-bit reg field (group opcode extension)
  int rm = 0;      // register operand incl. REX.B when is_reg
  bool is_reg = false;
  uint64_t ea = 0;  // effective address (without segment base)

  int osz() const { return rex_w ? 8 : (opsize16 ? 2 : 4); }

  // The "mandatory prefix" that selects between ps/pd/ss/sd forms.
  uint8_t simd_prefix() const {
    if (vex) return vex_pp;
    if (rep_pfx) return rep_pfx;
    return p66 ? 0x66 : 0;
  }
};

}  // namespace sable
