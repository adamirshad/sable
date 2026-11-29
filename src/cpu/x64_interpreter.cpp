// SPDX-License-Identifier: GPL-3.0-or-later
#include "cpu/x64_interpreter.h"

#include "cpu/x64_insn.h"

#include <cstdio>

namespace sable {
namespace {

constexpr uint64_t kCF = 1ull << 0, kPF = 1ull << 2, kZF = 1ull << 6, kSF = 1ull << 7,
                   kDF = 1ull << 10, kOF = 1ull << 11;

inline uint64_t size_mask(int b) { return b == 8 ? ~0ull : ((1ull << (b * 8)) - 1); }
inline uint64_t sign_bit(int b) { return 1ull << (b * 8 - 1); }
inline int64_t sext(uint64_t v, int b) {
  int s = 64 - b * 8;
  return static_cast<int64_t>(v << s) >> s;
}
inline bool even_parity(uint8_t v) { return (__builtin_popcount(v) & 1) == 0; }

std::string hex(uint64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

}  // namespace

// Insn is defined in cpu/x64_insn.h (shared with x64_simd.cpp).

// ---------------------------------------------------------------- fetch/decode

uint8_t X64Interpreter::peek8(const Insn& i) const { return mem_.read<uint8_t>(i.pc); }
uint8_t X64Interpreter::fetch8(Insn& i) { return mem_.read<uint8_t>(i.pc++); }
uint16_t X64Interpreter::fetch16(Insn& i) {
  auto v = mem_.read<uint16_t>(i.pc);
  i.pc += 2;
  return v;
}
uint32_t X64Interpreter::fetch32(Insn& i) {
  auto v = mem_.read<uint32_t>(i.pc);
  i.pc += 4;
  return v;
}
uint64_t X64Interpreter::fetch64(Insn& i) {
  auto v = mem_.read<uint64_t>(i.pc);
  i.pc += 8;
  return v;
}
uint64_t X64Interpreter::fetch_imm(Insn& i, int bytes) {
  switch (bytes) {
    case 1: return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(fetch8(i))));
    case 2: return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(fetch16(i))));
    default: return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(fetch32(i))));
  }
}

// trailing_imm_bytes: size of any immediate that follows the ModRM/SIB/disp
// bytes. Needed because RIP-relative addresses are relative to the *end* of
// the instruction.
void X64Interpreter::decode_modrm(Insn& i, int trailing_imm_bytes) {
  uint8_t m = fetch8(i);
  int mod = m >> 6;
  int rm_raw = m & 7;
  i.reg_op = (m >> 3) & 7;
  i.reg = i.reg_op | (i.rex_r << 3);
  if (mod == 3) {
    i.is_reg = true;
    i.rm = rm_raw | (i.rex_b << 3);
    return;
  }
  i.is_reg = false;
  uint64_t addr = 0;
  bool rip_rel = false;
  int64_t rip_disp = 0;
  if (rm_raw == 4) {
    uint8_t sib = fetch8(i);
    int scale = sib >> 6;
    int idx = ((sib >> 3) & 7) | (i.rex_x << 3);
    int base_raw = sib & 7;
    if (idx != 4) addr += s_.gpr[idx] << scale;  // index 4 (no REX.X) means "none"
    if (base_raw == 5 && mod == 0)
      addr += fetch_imm(i, 4);
    else
      addr += s_.gpr[base_raw | (i.rex_b << 3)];
  } else if (rm_raw == 5 && mod == 0) {
    rip_rel = true;
    rip_disp = static_cast<int64_t>(fetch_imm(i, 4));
  } else {
    addr = s_.gpr[rm_raw | (i.rex_b << 3)];
  }
  if (mod == 1) addr += fetch_imm(i, 1);
  if (mod == 2) addr += fetch_imm(i, 4);
  if (rip_rel) addr = i.pc + trailing_imm_bytes + rip_disp;
  i.ea = addr;
}

// ---------------------------------------------------------------- operands

uint64_t X64Interpreter::get_reg(const Insn& i, int r, int b) const {
  if (b == 1) {
    if (!i.rex && r >= 4 && r < 8) return (s_.gpr[r - 4] >> 8) & 0xFF;  // AH/CH/DH/BH
    return s_.gpr[r] & 0xFF;
  }
  return s_.gpr[r] & size_mask(b);
}

void X64Interpreter::set_reg(const Insn& i, int r, int b, uint64_t v) {
  switch (b) {
    case 8: s_.gpr[r] = v; break;
    case 4: s_.gpr[r] = static_cast<uint32_t>(v); break;  // 32-bit writes zero-extend
    case 2: s_.gpr[r] = (s_.gpr[r] & ~0xFFFFull) | (v & 0xFFFF); break;
    case 1:
      if (!i.rex && r >= 4 && r < 8)
        s_.gpr[r - 4] = (s_.gpr[r - 4] & ~0xFF00ull) | ((v & 0xFF) << 8);
      else
        s_.gpr[r] = (s_.gpr[r] & ~0xFFull) | (v & 0xFF);
      break;
  }
}

uint64_t X64Interpreter::read_mem(uint64_t a, int b) const {
  switch (b) {
    case 1: return mem_.read<uint8_t>(a);
    case 2: return mem_.read<uint16_t>(a);
    case 4: return mem_.read<uint32_t>(a);
    default: return mem_.read<uint64_t>(a);
  }
}

void X64Interpreter::write_mem(uint64_t a, int b, uint64_t v) {
  switch (b) {
    case 1: mem_.write<uint8_t>(a, static_cast<uint8_t>(v)); break;
    case 2: mem_.write<uint16_t>(a, static_cast<uint16_t>(v)); break;
    case 4: mem_.write<uint32_t>(a, static_cast<uint32_t>(v)); break;
    default: mem_.write<uint64_t>(a, v); break;
  }
}

uint64_t X64Interpreter::read_rm(const Insn& i, int b) const {
  return i.is_reg ? get_reg(i, i.rm, b) : read_mem(i.ea + i.seg_base, b);
}

void X64Interpreter::write_rm(const Insn& i, int b, uint64_t v) {
  if (i.is_reg)
    set_reg(i, i.rm, b, v);
  else
    write_mem(i.ea + i.seg_base, b, v);
}

void X64Interpreter::push64(uint64_t v) {
  s_.gpr[RSP] -= 8;
  mem_.write<uint64_t>(s_.gpr[RSP], v);
}

uint64_t X64Interpreter::pop64() {
  uint64_t v = mem_.read<uint64_t>(s_.gpr[RSP]);
  s_.gpr[RSP] += 8;
  return v;
}

// ---------------------------------------------------------------- flags / ALU

void X64Interpreter::set_szp(uint64_t r, int b) {
  r &= size_mask(b);
  set_flag(kZF, r == 0);
  set_flag(kSF, (r & sign_bit(b)) != 0);
  set_flag(kPF, even_parity(static_cast<uint8_t>(r)));
}

bool X64Interpreter::cond(int cc) const {
  bool r = false;
  switch (cc >> 1) {
    case 0: r = flag(kOF); break;
    case 1: r = flag(kCF); break;
    case 2: r = flag(kZF); break;
    case 3: r = flag(kCF) || flag(kZF); break;
    case 4: r = flag(kSF); break;
    case 5: r = flag(kPF); break;
    case 6: r = flag(kSF) != flag(kOF); break;
    case 7: r = flag(kZF) || (flag(kSF) != flag(kOF)); break;
  }
  return (cc & 1) ? !r : r;
}

// op: 0 add, 1 or, 2 adc, 3 sbb, 4 and, 5 sub, 6 xor, 7 cmp
uint64_t X64Interpreter::alu(int op, uint64_t a, uint64_t b, int sz) {
  const uint64_t m = size_mask(sz), sb = sign_bit(sz);
  a &= m;
  b &= m;
  uint64_t r = 0;
  bool cf = false, of = false;
  switch (op) {
    case 0:
    case 2: {
      uint64_t c = (op == 2 && flag(kCF)) ? 1 : 0;
      unsigned __int128 full = static_cast<unsigned __int128>(a) + b + c;
      r = static_cast<uint64_t>(full) & m;
      cf = full > m;
      of = ((a ^ r) & (b ^ r) & sb) != 0;
      break;
    }
    case 3:
    case 5:
    case 7: {
      uint64_t c = (op == 3 && flag(kCF)) ? 1 : 0;
      r = (a - b - c) & m;
      cf = static_cast<unsigned __int128>(a) < static_cast<unsigned __int128>(b) + c;
      of = ((a ^ b) & (a ^ r) & sb) != 0;
      break;
    }
    case 1: r = a | b; break;
    case 4: r = a & b; break;
    case 6: r = a ^ b; break;
  }
  set_flag(kCF, cf);
  set_flag(kOF, of);
  set_szp(r, sz);
  return r;
}

uint64_t X64Interpreter::imul_trunc(uint64_t a, uint64_t b, int sz) {
  __int128 p = static_cast<__int128>(sext(a, sz)) * static_cast<__int128>(sext(b, sz));
  uint64_t r = static_cast<uint64_t>(p) & size_mask(sz);
  bool overflow = p != static_cast<__int128>(sext(r, sz));
  set_flag(kCF, overflow);
  set_flag(kOF, overflow);
  set_szp(r, sz);
  return r;
}

void X64Interpreter::shift_group(Insn& i, int sz, unsigned count) {
  const int bits = sz * 8;
  const uint64_t m = size_mask(sz), sb = sign_bit(sz);
  unsigned cnt = count & (sz == 8 ? 63u : 31u);
  if (cnt == 0) return;  // flags unaffected
  uint64_t a = read_rm(i, sz) & m, r = 0;
  bool cf = false;
  switch (i.reg_op) {
    case 0: {  // rol
      unsigned c = cnt % bits;
      r = c ? ((a << c) | (a >> (bits - c))) & m : a;
      cf = r & 1;
      set_flag(kOF, ((r & sb) != 0) != cf);
      break;
    }
    case 1: {  // ror
      unsigned c = cnt % bits;
      r = c ? ((a >> c) | (a << (bits - c))) & m : a;
      cf = (r & sb) != 0;
      set_flag(kOF, cf != ((r & (sb >> 1)) != 0));
      break;
    }
    case 4:
    case 6:  // shl/sal
      cf = cnt <= static_cast<unsigned>(bits) ? ((a >> (bits - cnt)) & 1) : false;
      r = (a << cnt) & m;
      set_szp(r, sz);
      set_flag(kOF, ((r & sb) != 0) != cf);
      break;
    case 5:  // shr
      cf = (a >> (cnt - 1)) & 1;
      r = cnt >= 64 ? 0 : (a >> cnt);
      set_szp(r, sz);
      set_flag(kOF, (a & sb) != 0);
      break;
    case 7: {  // sar
      int64_t sa = sext(a, sz);
      cf = (sa >> (cnt - 1)) & 1;
      r = static_cast<uint64_t>(sa >> cnt) & m;
      set_szp(r, sz);
      set_flag(kOF, false);
      break;
    }
    case 2:
    case 3: {  // rcl / rcr: rotate through carry (count is modulo bits+1)
      unsigned c = sz < 4 ? cnt % (bits + 1) : cnt;
      bool carry = flag(kCF);
      r = a;
      for (unsigned k = 0; k < c; ++k) {
        bool out;
        if (i.reg_op == 2) {
          out = (r & sb) != 0;
          r = ((r << 1) | (carry ? 1 : 0)) & m;
        } else {
          out = r & 1;
          r = (r >> 1) | (carry ? sb : 0);
        }
        carry = out;
      }
      cf = carry;
      if (i.reg_op == 2) set_flag(kOF, ((r & sb) != 0) != cf);
      else set_flag(kOF, ((r & sb) != 0) != ((r & (sb >> 1)) != 0));
      break;
    }
    default: throw CpuFault("#UD invalid shift group encoding");
  }
  set_flag(kCF, cf);
  write_rm(i, sz, r);
}

void X64Interpreter::group3(Insn& i, int sz) {
  const int sub = (peek8(i) >> 3) & 7;
  const int imm_bytes = sub < 2 ? (sz == 1 ? 1 : (sz == 2 ? 2 : 4)) : 0;
  decode_modrm(i, imm_bytes);
  const uint64_t m = size_mask(sz);
  switch (sub) {
    case 0:
    case 1: alu(4, read_rm(i, sz), fetch_imm(i, imm_bytes), sz); return;
    case 2: write_rm(i, sz, ~read_rm(i, sz) & m); return;
    case 3: {
      uint64_t a = read_rm(i, sz);
      uint64_t r = alu(5, 0, a, sz);
      set_flag(kCF, (a & m) != 0);
      write_rm(i, sz, r);
      return;
    }
    default: break;
  }
  if (sz == 1 || sz == 2) {  // 8-bit: AX = AL op src;  16-bit: DX:AX
    const uint64_t src = read_rm(i, sz), m = size_mask(sz);
    const int bits = sz * 8;
    const uint64_t a = get_reg(i, RAX, sz), d = sz == 2 ? get_reg(i, RDX, 2) : 0;
    auto put_pair = [&](uint64_t lo, uint64_t hi) {
      if (sz == 1) set_reg(i, RAX, 2, (lo & 0xFF) | ((hi & 0xFF) << 8));
      else {
        set_reg(i, RAX, 2, lo);
        set_reg(i, RDX, 2, hi);
      }
    };
    switch (sub) {
      case 4: {
        const uint64_t p = a * src;
        put_pair(p & m, (p >> bits) & m);
        set_flag(kCF, (p >> bits) != 0);
        set_flag(kOF, (p >> bits) != 0);
        return;
      }
      case 5: {
        const int64_t p = sext(a, sz) * sext(src, sz);
        put_pair(static_cast<uint64_t>(p) & m, (static_cast<uint64_t>(p) >> bits) & m);
        const bool of = p != sext(static_cast<uint64_t>(p) & m, sz);
        set_flag(kCF, of);
        set_flag(kOF, of);
        return;
      }
      case 6: {
        if (src == 0) throw CpuFault("#DE divide by zero");
        const uint64_t n = sz == 1 ? get_reg(i, RAX, 2) : (d << 16) | a;
        const uint64_t q = n / src;
        if (q > m) throw CpuFault("#DE divide overflow");
        put_pair(q, n % src);
        return;
      }
      case 7: {
        const int64_t dv = sext(src, sz);
        if (dv == 0) throw CpuFault("#DE divide by zero");
        const int64_t n = sz == 1 ? sext(get_reg(i, RAX, 2), 2) : static_cast<int32_t>((d << 16) | a);
        const int64_t q = n / dv;
        if (q > static_cast<int64_t>(m >> 1) || q < -static_cast<int64_t>(m >> 1) - 1) throw CpuFault("#DE divide overflow");
        put_pair(static_cast<uint64_t>(q) & m, static_cast<uint64_t>(n % dv) & m);
        return;
      }
    }
  }
  const uint64_t src = read_rm(i, sz);
  uint64_t& rax = s_.gpr[RAX];
  uint64_t& rdx = s_.gpr[RDX];
  if (sz == 8) {
    switch (sub) {
      case 4: {
        unsigned __int128 p = static_cast<unsigned __int128>(rax) * src;
        rax = static_cast<uint64_t>(p);
        rdx = static_cast<uint64_t>(p >> 64);
        set_flag(kCF, rdx != 0);
        set_flag(kOF, rdx != 0);
        return;
      }
      case 5: {
        __int128 p = static_cast<__int128>(static_cast<int64_t>(rax)) * static_cast<int64_t>(src);
        rax = static_cast<uint64_t>(p);
        rdx = static_cast<uint64_t>(static_cast<unsigned __int128>(p) >> 64);
        bool of = p != static_cast<__int128>(static_cast<int64_t>(rax));
        set_flag(kCF, of);
        set_flag(kOF, of);
        return;
      }
      case 6: {
        if (src == 0) throw CpuFault("#DE divide by zero");
        unsigned __int128 n = (static_cast<unsigned __int128>(rdx) << 64) | rax;
        unsigned __int128 q = n / src;
        if (q >> 64) throw CpuFault("#DE divide overflow");
        rdx = static_cast<uint64_t>(n % src);
        rax = static_cast<uint64_t>(q);
        return;
      }
      case 7: {
        int64_t d = static_cast<int64_t>(src);
        if (d == 0) throw CpuFault("#DE divide by zero");
        __int128 n = static_cast<__int128>((static_cast<unsigned __int128>(rdx) << 64) | rax);
        __int128 q = n / d;
        if (q > INT64_MAX || q < INT64_MIN) throw CpuFault("#DE divide overflow");
        rdx = static_cast<uint64_t>(static_cast<int64_t>(n % d));
        rax = static_cast<uint64_t>(static_cast<int64_t>(q));
        return;
      }
    }
  } else {  // 32-bit
    const uint64_t eax = rax & 0xFFFFFFFF, edx = rdx & 0xFFFFFFFF, s32 = src & 0xFFFFFFFF;
    switch (sub) {
      case 4: {
        uint64_t p = eax * s32;
        set_reg(i, RAX, 4, p);
        set_reg(i, RDX, 4, p >> 32);
        set_flag(kCF, (p >> 32) != 0);
        set_flag(kOF, (p >> 32) != 0);
        return;
      }
      case 5: {
        int64_t p = static_cast<int64_t>(static_cast<int32_t>(eax)) * static_cast<int32_t>(s32);
        set_reg(i, RAX, 4, static_cast<uint64_t>(p));
        set_reg(i, RDX, 4, static_cast<uint64_t>(p) >> 32);
        bool of = p != static_cast<int32_t>(p);
        set_flag(kCF, of);
        set_flag(kOF, of);
        return;
      }
      case 6: {
        if (s32 == 0) throw CpuFault("#DE divide by zero");
        uint64_t n = (edx << 32) | eax;
        uint64_t q = n / s32;
        if (q > 0xFFFFFFFF) throw CpuFault("#DE divide overflow");
        set_reg(i, RAX, 4, q);
        set_reg(i, RDX, 4, n % s32);
        return;
      }
      case 7: {
        int64_t d = static_cast<int32_t>(s32);
        if (d == 0) throw CpuFault("#DE divide by zero");
        int64_t n = static_cast<int64_t>((edx << 32) | eax);
        int64_t q = n / d;
        if (q > INT32_MAX || q < INT32_MIN) throw CpuFault("#DE divide overflow");
        set_reg(i, RAX, 4, static_cast<uint64_t>(q));
        set_reg(i, RDX, 4, static_cast<uint64_t>(n % d));
        return;
      }
    }
  }
}

void X64Interpreter::string_op(Insn& i, uint8_t op, int sz) {
  const int64_t step = flag(kDF) ? -sz : sz;
  if (op == 0xAC || op == 0xAD || op == 0xA6 || op == 0xA7 || op == 0xAE || op == 0xAF) {
    // lods / cmps / scas. REPE (F3) stops when ZF=0, REPNE (F2) when ZF=1.
    const bool lods = op == 0xAC || op == 0xAD, cmps = op == 0xA6 || op == 0xA7;
    uint64_t count = i.rep ? s_.gpr[RCX] : 1;
    while (count) {
      if (lods) {
        set_reg(i, RAX, sz, read_mem(s_.gpr[RSI] + i.seg_base, sz));
        s_.gpr[RSI] += step;
      } else if (cmps) {
        alu(7, read_mem(s_.gpr[RSI] + i.seg_base, sz), read_mem(s_.gpr[RDI], sz), sz);
        s_.gpr[RSI] += step;
        s_.gpr[RDI] += step;
      } else {
        alu(7, get_reg(i, RAX, sz), read_mem(s_.gpr[RDI], sz), sz);
        s_.gpr[RDI] += step;
      }
      --count;
      if (!i.rep) break;
      s_.gpr[RCX] = count;
      if (!lods && ((i.rep_pfx == 0xF3 && !flag(kZF)) || (i.rep_pfx == 0xF2 && flag(kZF)))) break;
    }
    return;
  }
  const bool stos = (op == 0xAA || op == 0xAB);
  uint64_t count = i.rep ? s_.gpr[RCX] : 1;
  const int64_t delta = flag(kDF) ? -sz : sz;
  while (count) {
    uint64_t v = stos ? (s_.gpr[RAX] & size_mask(sz)) : read_mem(s_.gpr[RSI] + i.seg_base, sz);
    write_mem(s_.gpr[RDI], sz, v);
    if (!stos) s_.gpr[RSI] += delta;
    s_.gpr[RDI] += delta;
    --count;
    if (i.rep) s_.gpr[RCX] = count;
  }
}

// kind: 0 bt, 1 bts, 2 btr, 3 btc. A register bit offset addresses memory
// beyond the operand (signed, in bytes = offset >> 3); an immediate one wraps.
void X64Interpreter::bit_test(Insn& i, int kind, uint64_t offset, bool offset_from_reg) {
  const int sz = i.osz();
  const unsigned bits = sz * 8;
  auto apply = [&](uint64_t v, unsigned b) {
    set_flag(kCF, (v >> b) & 1);
    switch (kind) {
      case 1: return v | (1ull << b);
      case 2: return v & ~(1ull << b);
      case 3: return v ^ (1ull << b);
      default: return v;
    }
  };
  if (i.is_reg || !offset_from_reg) {
    const unsigned b = offset & (bits - 1);
    const uint64_t v = read_rm(i, sz);
    const uint64_t r = apply(v, b);
    if (kind) write_rm(i, sz, r);
    return;
  }
  const int64_t off = sext(offset, sz);
  const uint64_t a = i.ea + i.seg_base + static_cast<uint64_t>(off >> 3);
  const uint8_t v = mem_.read<uint8_t>(a);
  const uint8_t r = static_cast<uint8_t>(apply(v, static_cast<unsigned>(off & 7)));
  if (kind) mem_.write<uint8_t>(a, r);
}

void X64Interpreter::cpuid() {
  // Identify as an AMD Zen 2-family CPU (what the console's APU is based on).
  // Only instruction sets that are fully implemented are advertised.
  uint32_t leaf = static_cast<uint32_t>(s_.gpr[RAX]);
  uint32_t a = 0, b = 0, c = 0, d = 0;
  if (leaf == 0) {
    a = 1;
    b = 0x68747541;  // "Auth"
    d = 0x69746E65;  // "enti"
    c = 0x444D4163;  // "cAMD"
  } else if (leaf == 1) {
    a = 0x00870F10;  // family 17h
    d = (1u << 4) | (1u << 15) | (1u << 25) | (1u << 26);  // TSC, CMOV, SSE, SSE2
  }
  s_.gpr[RAX] = a;
  s_.gpr[RBX] = b;
  s_.gpr[RCX] = c;
  s_.gpr[RDX] = d;
}

// ---------------------------------------------------------------- execution

StepResult X64Interpreter::step() {
  if (trap_ && s_.rip >= trap_base_ && s_.rip < trap_base_ + trap_size_) {
    ++steps_;
    return trap_(*this) ? StepResult::Ok : StepResult::Halt;
  }
  Insn i;
  i.start = i.pc = s_.rip;
  try {
    StepResult r = execute(i);
    ++steps_;
    return r;
  } catch (const std::exception& e) {
    std::string bytes;
    for (int k = 0; k < 8; ++k) {
      if (!mem_.is_mapped(i.start + k)) break;
      char b[4];
      std::snprintf(b, sizeof b, "%02X ", mem_.read<uint8_t>(i.start + k));
      bytes += b;
    }
    last_error_ = std::string(e.what()) + " at rip=" + hex(i.start) + " [" + bytes + "]";
    s_.rip = i.start;
    return StepResult::Fault;
  }
}

StepResult X64Interpreter::execute(Insn& i) {
  // Legacy prefixes
  for (;;) {
    uint8_t p = peek8(i);
    if (p == 0x66) {
      i.opsize16 = true;
      i.p66 = true;
    } else if (p == 0xF3 || p == 0xF2) {
      i.rep = true;
      i.rep_pfx = p;
    }
    else if (p == 0x64) i.seg_base = s_.fs_base;
    else if (p == 0x65) i.seg_base = s_.gs_base;
    else if (p == 0x2E || p == 0x36 || p == 0x3E || p == 0x26 || p == 0xF0) {
      // segment overrides ignored in 64-bit mode; LOCK is a no-op single-threaded
    } else break;
    ++i.pc;
  }
  uint8_t op = fetch8(i);
  if (op == 0xC4 || op == 0xC5) {  // VEX prefix (AVX). In 64-bit mode these are never LES/LDS.
    decode_vex(i, op);
    return execute_simd(i, i.vex_map, fetch8(i));
  }
  if (op >= 0x40 && op <= 0x4F) {
    i.rex = op;
    i.rex_w = op & 8;
    i.rex_r = (op >> 2) & 1;
    i.rex_x = (op >> 1) & 1;
    i.rex_b = op & 1;
    op = fetch8(i);
  }
  const int osz = i.osz();
  const int imm_osz = osz == 2 ? 2 : 4;
  auto next = [&] {
    s_.rip = i.pc;
    return StepResult::Ok;
  };

  // 00-3D: add/or/adc/sbb/and/sub/xor/cmp in their six encodings
  if (op < 0x40 && (op & 7) < 6) {
    const int aop = (op >> 3) & 7;
    switch (op & 7) {
      case 0: {
        decode_modrm(i, 0);
        uint64_t r = alu(aop, read_rm(i, 1), get_reg(i, i.reg, 1), 1);
        if (aop != 7) write_rm(i, 1, r);
        break;
      }
      case 1: {
        decode_modrm(i, 0);
        uint64_t r = alu(aop, read_rm(i, osz), get_reg(i, i.reg, osz), osz);
        if (aop != 7) write_rm(i, osz, r);
        break;
      }
      case 2: {
        decode_modrm(i, 0);
        uint64_t r = alu(aop, get_reg(i, i.reg, 1), read_rm(i, 1), 1);
        if (aop != 7) set_reg(i, i.reg, 1, r);
        break;
      }
      case 3: {
        decode_modrm(i, 0);
        uint64_t r = alu(aop, get_reg(i, i.reg, osz), read_rm(i, osz), osz);
        if (aop != 7) set_reg(i, i.reg, osz, r);
        break;
      }
      case 4: {
        uint64_t r = alu(aop, get_reg(i, RAX, 1), fetch8(i), 1);
        if (aop != 7) set_reg(i, RAX, 1, r);
        break;
      }
      case 5: {
        uint64_t r = alu(aop, get_reg(i, RAX, osz), fetch_imm(i, imm_osz), osz);
        if (aop != 7) set_reg(i, RAX, osz, r);
        break;
      }
    }
    return next();
  }

  switch (op) {
    case 0x0F: return execute_0f(i);

    case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
      push64(s_.gpr[(op & 7) | (i.rex_b << 3)]);
      return next();
    case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F: {
      uint64_t v = pop64();
      s_.gpr[(op & 7) | (i.rex_b << 3)] = v;
      return next();
    }
    case 0x63: {  // movsxd
      decode_modrm(i, 0);
      uint64_t v = read_rm(i, 4);
      set_reg(i, i.reg, osz, i.rex_w ? static_cast<uint64_t>(sext(v, 4)) : v);
      return next();
    }
    case 0x68: push64(fetch_imm(i, 4)); return next();
    case 0x6A: push64(fetch_imm(i, 1)); return next();
    case 0x69: {
      decode_modrm(i, imm_osz);
      uint64_t src = read_rm(i, osz);
      set_reg(i, i.reg, osz, imul_trunc(src, fetch_imm(i, imm_osz), osz));
      return next();
    }
    case 0x6B: {
      decode_modrm(i, 1);
      uint64_t src = read_rm(i, osz);
      set_reg(i, i.reg, osz, imul_trunc(src, fetch_imm(i, 1), osz));
      return next();
    }
    case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
    case 0x78: case 0x79: case 0x7A: case 0x7B: case 0x7C: case 0x7D: case 0x7E: case 0x7F: {
      uint64_t rel = fetch_imm(i, 1);
      s_.rip = cond(op & 0xF) ? i.pc + rel : i.pc;
      return StepResult::Ok;
    }
    case 0x80: case 0x81: case 0x83: {
      const int sz = op == 0x80 ? 1 : osz;
      const int ib = op == 0x81 ? imm_osz : 1;
      decode_modrm(i, ib);
      uint64_t a = read_rm(i, sz);
      uint64_t r = alu(i.reg_op, a, fetch_imm(i, ib), sz);
      if (i.reg_op != 7) write_rm(i, sz, r);
      return next();
    }
    case 0x84: case 0x85: {
      const int sz = op == 0x84 ? 1 : osz;
      decode_modrm(i, 0);
      alu(4, read_rm(i, sz), get_reg(i, i.reg, sz), sz);
      return next();
    }
    case 0x86: case 0x87: {
      const int sz = op == 0x86 ? 1 : osz;
      decode_modrm(i, 0);
      uint64_t a = read_rm(i, sz), b = get_reg(i, i.reg, sz);
      write_rm(i, sz, b);
      set_reg(i, i.reg, sz, a);
      return next();
    }
    case 0x88: decode_modrm(i, 0); write_rm(i, 1, get_reg(i, i.reg, 1)); return next();
    case 0x89: decode_modrm(i, 0); write_rm(i, osz, get_reg(i, i.reg, osz)); return next();
    case 0x8A: decode_modrm(i, 0); set_reg(i, i.reg, 1, read_rm(i, 1)); return next();
    case 0x8B: decode_modrm(i, 0); set_reg(i, i.reg, osz, read_rm(i, osz)); return next();
    case 0x8D:
      decode_modrm(i, 0);
      if (i.is_reg) throw CpuFault("#UD lea with register operand");
      set_reg(i, i.reg, osz, i.ea);
      return next();
    case 0x8F: {
      uint64_t v = pop64();
      decode_modrm(i, 0);
      write_rm(i, 8, v);
      return next();
    }
    case 0x90:
      if (i.rex_b) {  // xchg r8, rax
        std::swap(s_.gpr[R8], s_.gpr[RAX]);
      }
      return next();  // nop / pause
    case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97: {
      int r = (op & 7) | (i.rex_b << 3);
      uint64_t a = get_reg(i, RAX, osz), b = get_reg(i, r, osz);
      set_reg(i, RAX, osz, b);
      set_reg(i, r, osz, a);
      return next();
    }
    case 0x98:  // cbw/cwde/cdqe
      if (osz == 8) s_.gpr[RAX] = static_cast<uint64_t>(sext(s_.gpr[RAX], 4));
      else if (osz == 4) set_reg(i, RAX, 4, static_cast<uint64_t>(sext(s_.gpr[RAX], 2)));
      else set_reg(i, RAX, 2, static_cast<uint64_t>(sext(s_.gpr[RAX], 1)));
      return next();
    case 0x99:  // cwd/cdq/cqo
      set_reg(i, RDX, osz, (get_reg(i, RAX, osz) & sign_bit(osz)) ? ~0ull : 0);
      return next();
    case 0xA4: string_op(i, op, 1); return next();
    case 0xA5: string_op(i, op, osz); return next();
    case 0xAA: string_op(i, op, 1); return next();
    case 0xAB: string_op(i, op, osz); return next();
    case 0xA8: alu(4, get_reg(i, RAX, 1), fetch8(i), 1); return next();
    case 0xA9: alu(4, get_reg(i, RAX, osz), fetch_imm(i, imm_osz), osz); return next();
    case 0xB0: case 0xB1: case 0xB2: case 0xB3: case 0xB4: case 0xB5: case 0xB6: case 0xB7:
      set_reg(i, (op & 7) | (i.rex_b << 3), 1, fetch8(i));
      return next();
    case 0xB8: case 0xB9: case 0xBA: case 0xBB: case 0xBC: case 0xBD: case 0xBE: case 0xBF: {
      int r = (op & 7) | (i.rex_b << 3);
      if (i.rex_w) set_reg(i, r, 8, fetch64(i));
      else set_reg(i, r, osz, osz == 2 ? fetch16(i) : fetch32(i));
      return next();
    }
    case 0xC0: case 0xC1: {
      decode_modrm(i, 1);
      shift_group(i, op == 0xC0 ? 1 : osz, fetch8(i));
      return next();
    }
    case 0xD0: case 0xD1: decode_modrm(i, 0); shift_group(i, op == 0xD0 ? 1 : osz, 1); return next();
    case 0xD2: case 0xD3:
      decode_modrm(i, 0);
      shift_group(i, op == 0xD2 ? 1 : osz, s_.gpr[RCX] & 0xFF);
      return next();
    case 0xC2: {
      uint16_t n = fetch16(i);
      s_.rip = pop64();
      s_.gpr[RSP] += n;
      return StepResult::Ok;
    }
    case 0xC3: s_.rip = pop64(); return StepResult::Ok;
    case 0xC6:
      decode_modrm(i, 1);
      if (i.reg_op != 0) break;
      write_rm(i, 1, fetch8(i));
      return next();
    case 0xC7:
      decode_modrm(i, imm_osz);
      if (i.reg_op != 0) break;
      write_rm(i, osz, fetch_imm(i, imm_osz));
      return next();
    case 0xC9:  // leave
      s_.gpr[RSP] = s_.gpr[RBP];
      s_.gpr[RBP] = pop64();
      return next();
    case 0xCC: s_.rip = i.pc; return StepResult::Breakpoint;
    case 0xE8: {
      uint64_t rel = fetch_imm(i, 4);
      push64(i.pc);
      s_.rip = i.pc + rel;
      return StepResult::Ok;
    }
    case 0xE9: { uint64_t rel = fetch_imm(i, 4); s_.rip = i.pc + rel; return StepResult::Ok; }
    case 0xEB: { uint64_t rel = fetch_imm(i, 1); s_.rip = i.pc + rel; return StepResult::Ok; }
    case 0xF4: s_.rip = i.pc; return StepResult::Halt;
    case 0xF6: group3(i, 1); return next();
    case 0xF7: group3(i, osz); return next();
    case 0xA6: case 0xAC: case 0xAE: string_op(i, op, 1); return next();
    case 0xA7: case 0xAD: case 0xAF: string_op(i, op, osz); return next();
    case 0xF5: set_flag(kCF, !flag(kCF)); return next();  // cmc
    case 0xF8: set_flag(kCF, false); return next();       // clc
    case 0xF9: set_flag(kCF, true); return next();        // stc
    case 0x9E: {                                          // sahf
      const uint64_t mask = kCF | kPF | (1ull << 4) | kZF | kSF;
      s_.rflags = (s_.rflags & ~mask) | (((s_.gpr[RAX] >> 8) & 0xFF) & mask);
      return next();
    }
    case 0x9F:  // lahf
      s_.gpr[RAX] = (s_.gpr[RAX] & ~0xFF00ull) | (((s_.rflags & 0xD5) | 2) << 8);
      return next();
    case 0xFC: set_flag(kDF, false); return next();  // cld
    case 0xFD: set_flag(kDF, true); return next();   // std
    case 0xFE: case 0xFF: {
      const int sz = op == 0xFE ? 1 : osz;
      decode_modrm(i, 0);
      switch (i.reg_op) {
        case 0:
        case 1: {  // inc/dec preserve CF
          bool cf = flag(kCF);
          uint64_t r = alu(i.reg_op == 0 ? 0 : 5, read_rm(i, sz), 1, sz);
          set_flag(kCF, cf);
          write_rm(i, sz, r);
          return next();
        }
        case 2:
          if (op == 0xFE) break;
          {
            uint64_t target = read_rm(i, 8);
            push64(i.pc);
            s_.rip = target;
            return StepResult::Ok;
          }
        case 4:
          if (op == 0xFE) break;
          s_.rip = read_rm(i, 8);
          return StepResult::Ok;
        case 6:
          if (op == 0xFE) break;
          push64(read_rm(i, 8));
          return next();
      }
      break;
    }
    default: break;
  }
  char msg[64];
  std::snprintf(msg, sizeof msg, "unimplemented opcode 0x%02X", op);
  throw CpuFault(msg);
}

StepResult X64Interpreter::execute_0f(Insn& i) {
  const uint8_t op = fetch8(i);
  const int osz = i.osz();
  auto next = [&] {
    s_.rip = i.pc;
    return StepResult::Ok;
  };
  if (op >= 0x40 && op <= 0x4F) {  // cmovcc
    decode_modrm(i, 0);
    uint64_t src = read_rm(i, osz);
    set_reg(i, i.reg, osz, cond(op & 0xF) ? src : get_reg(i, i.reg, osz));
    return next();
  }
  if (op >= 0x80 && op <= 0x8F) {  // jcc rel32
    uint64_t rel = fetch_imm(i, 4);
    s_.rip = cond(op & 0xF) ? i.pc + rel : i.pc;
    return StepResult::Ok;
  }
  if (op >= 0x90 && op <= 0x9F) {  // setcc
    decode_modrm(i, 0);
    write_rm(i, 1, cond(op & 0xF) ? 1 : 0);
    return next();
  }
  switch (op) {
    case 0x0B: throw CpuFault("#UD ud2");
    case 0xA3: case 0xAB: case 0xB3: case 0xBB: {  // bt / bts / btr / btc r/m, reg
      decode_modrm(i, 0);
      bit_test(i, (op >> 3) & 3, get_reg(i, i.reg, osz), true);
      return next();
    }
    case 0xBA: {  // bt / bts / btr / btc r/m, imm8
      decode_modrm(i, 1);
      if (i.reg_op < 4) break;
      bit_test(i, i.reg_op - 4, fetch8(i), false);
      return next();
    }
    case 0xBC: case 0xBD: {  // bsf / bsr, or tzcnt / lzcnt with F3
      decode_modrm(i, 0);
      const uint64_t v = read_rm(i, osz);
      const int bits = osz * 8;
      if (i.rep_pfx == 0xF3) {
        const unsigned n = v == 0 ? bits
                           : op == 0xBC ? __builtin_ctzll(v)
                                        : __builtin_clzll(v) - (64 - bits);
        set_flag(kCF, v == 0);
        set_flag(kZF, n == 0);
        set_reg(i, i.reg, osz, n);
      } else {
        set_flag(kZF, v == 0);
        if (v) set_reg(i, i.reg, osz, op == 0xBC ? __builtin_ctzll(v) : 63 - __builtin_clzll(v));
        // v == 0: destination left unchanged (documented AMD behaviour, matched by Intel parts)
      }
      return next();
    }
    case 0xB8: {  // popcnt (F3 only)
      if (i.rep_pfx != 0xF3) break;
      decode_modrm(i, 0);
      const uint64_t v = read_rm(i, osz);
      s_.rflags &= ~(kCF | kPF | (1ull << 4) | kZF | kSF | kOF);
      set_flag(kZF, v == 0);
      set_reg(i, i.reg, osz, __builtin_popcountll(v));
      return next();
    }
    case 0xC8: case 0xC9: case 0xCA: case 0xCB: case 0xCC: case 0xCD: case 0xCE: case 0xCF: {  // bswap
      const int r = (op & 7) | (i.rex_b << 3);
      if (i.rex_w) s_.gpr[r] = __builtin_bswap64(s_.gpr[r]);
      else set_reg(i, r, 4, __builtin_bswap32(static_cast<uint32_t>(s_.gpr[r])));
      return next();
    }
    case 0xB0: case 0xB1: {  // cmpxchg
      const int sz = op == 0xB0 ? 1 : osz;
      decode_modrm(i, 0);
      const uint64_t dest = read_rm(i, sz);
      alu(7, get_reg(i, RAX, sz), dest, sz);
      if (flag(kZF)) write_rm(i, sz, get_reg(i, i.reg, sz));
      else set_reg(i, RAX, sz, dest);
      return next();
    }
    case 0xC0: case 0xC1: {  // xadd
      const int sz = op == 0xC0 ? 1 : osz;
      decode_modrm(i, 0);
      const uint64_t dest = read_rm(i, sz), src = get_reg(i, i.reg, sz);
      const uint64_t sum = alu(0, dest, src, sz);
      set_reg(i, i.reg, sz, dest);
      write_rm(i, sz, sum);
      return next();
    }
    case 0xC7: {  // cmpxchg8b / cmpxchg16b
      decode_modrm(i, 0);
      if (i.reg_op != 1 || i.is_reg) break;
      const uint64_t a = i.ea + i.seg_base;
      if (i.rex_w) {
        if (a & 15) throw CpuFault("#GP cmpxchg16b operand not 16-byte aligned");
        const uint64_t lo = mem_.read<uint64_t>(a), hi = mem_.read<uint64_t>(a + 8);
        const bool eq = lo == s_.gpr[RAX] && hi == s_.gpr[RDX];
        set_flag(kZF, eq);
        if (eq) {
          mem_.write<uint64_t>(a, s_.gpr[RBX]);
          mem_.write<uint64_t>(a + 8, s_.gpr[RCX]);
        } else {
          s_.gpr[RAX] = lo;
          s_.gpr[RDX] = hi;
        }
      } else {
        const uint64_t cur = mem_.read<uint64_t>(a);
        const uint64_t expect = (s_.gpr[RDX] << 32) | (s_.gpr[RAX] & 0xFFFFFFFF);
        set_flag(kZF, cur == expect);
        if (cur == expect) {
          mem_.write<uint64_t>(a, (s_.gpr[RCX] << 32) | (s_.gpr[RBX] & 0xFFFFFFFF));
        } else {
          set_reg(i, RAX, 4, cur);
          set_reg(i, RDX, 4, cur >> 32);
        }
      }
      return next();
    }
    case 0xA4: case 0xA5: case 0xAC: case 0xAD: {  // shld / shrd
      const bool imm = op == 0xA4 || op == 0xAC, left = op <= 0xA5;
      decode_modrm(i, imm ? 1 : 0);
      const unsigned c = (imm ? fetch8(i) : s_.gpr[RCX]) & (osz == 8 ? 63u : 31u);
      if (c == 0) return next();
      const int bits = osz * 8;
      const uint64_t m = size_mask(osz), sb = sign_bit(osz);
      const uint64_t d = read_rm(i, osz) & m, src = get_reg(i, i.reg, osz) & m;
      auto shl = [](uint64_t v, unsigned n) { return n >= 64 ? 0 : v << n; };
      auto shr = [](uint64_t v, unsigned n) { return n >= 64 ? 0 : v >> n; };
      uint64_t r;
      bool cf;
      if (left) {
        r = (shl(d, c) | shr(src, bits - c)) & m;
        cf = (shr(d, bits - c) & 1) != 0;
      } else {
        r = (shr(d, c) | shl(src, bits - c)) & m;
        cf = (shr(d, c - 1) & 1) != 0;
      }
      set_flag(kCF, cf);
      set_flag(kOF, ((r ^ d) & sb) != 0);
      set_szp(r, osz);
      write_rm(i, osz, r);
      return next();
    }
    case 0x38: return execute_simd(i, 2, fetch8(i));
    case 0x3A: return execute_simd(i, 3, fetch8(i));
    case 0x0D: case 0x18: case 0x19: case 0x1A: case 0x1B: case 0x1C: case 0x1D: case 0x1E: case 0x1F:
      decode_modrm(i, 0);  // prefetch / hint nops (incl. endbr64)
      return next();
    case 0x31: {  // rdtsc: guest-visible counter derived from retired instructions
      set_reg(i, RAX, 4, steps_);
      set_reg(i, RDX, 4, steps_ >> 32);
      return next();
    }
    case 0xA2: cpuid(); return next();
    case 0xAF:
      decode_modrm(i, 0);
      set_reg(i, i.reg, osz, imul_trunc(get_reg(i, i.reg, osz), read_rm(i, osz), osz));
      return next();
    case 0xB6: decode_modrm(i, 0); set_reg(i, i.reg, osz, read_rm(i, 1)); return next();
    case 0xB7: decode_modrm(i, 0); set_reg(i, i.reg, osz, read_rm(i, 2)); return next();
    case 0xBE:
      decode_modrm(i, 0);
      set_reg(i, i.reg, osz, static_cast<uint64_t>(sext(read_rm(i, 1), 1)));
      return next();
    case 0xBF:
      decode_modrm(i, 0);
      set_reg(i, i.reg, osz, static_cast<uint64_t>(sext(read_rm(i, 2), 2)));
      return next();
    default: break;
  }
  return execute_simd(i, 1, op);
}

}  // namespace sable
