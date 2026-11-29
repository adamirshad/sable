// SPDX-License-Identifier: GPL-3.0-or-later
// SIMD half of the interpreter.
//
// Covers SSE/SSE2, the SSSE3/SSE4.1 instructions compilers emit most, and the
// AVX/AVX2 (VEX) encodings of all of them, 128- and 256-bit.
//
// Every instruction is written as  dst = op(src1, src2):
//   legacy SSE: src1 = dst register; writes bits 127:0, bits 255:128 preserved
//   VEX:        src1 = VEX.vvvv;     writes 128 or 256 bits, the rest zeroed
//
// Floating point follows x86 rules, not the host's: a NaN input propagates
// (first source wins, quieted), invalid operations produce the x86 default NaN
// (sign bit set), min/max return the second operand on NaN or equal inputs,
// and MXCSR rounding (RC), flush-to-zero (FTZ) and denormals-are-zero (DAZ)
// are honoured. MXCSR exception status flags are not tracked yet.
#pragma STDC FENV_ACCESS ON
#include <cfenv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <type_traits>

#include "cpu/x64_insn.h"

namespace sable {
namespace {

constexpr uint64_t kCF = 1ull << 0, kPF = 1ull << 2, kAF = 1ull << 4, kZF = 1ull << 6, kSF = 1ull << 7,
                   kOF = 1ull << 11;

template <class T>
inline T lane(const Vec256& v, int k) {
  T x;
  std::memcpy(&x, v.b + k * sizeof(T), sizeof(T));
  return x;
}
template <class T>
inline void set_lane(Vec256& v, int k, T x) {
  std::memcpy(v.b + k * sizeof(T), &x, sizeof(T));
}

// ---------------------------------------------------------------- float rules

template <class T> struct FBits;
template <> struct FBits<float> {
  using U = uint32_t;
  static constexpr U kQuiet = 0x00400000u, kDefaultNaN = 0xFFC00000u, kExp = 0x7F800000u,
                     kMant = 0x007FFFFFu, kSign = 0x80000000u;
};
template <> struct FBits<double> {
  using U = uint64_t;
  static constexpr U kQuiet = 1ull << 51, kDefaultNaN = 0xFFF8000000000000ull, kExp = 0x7FF0000000000000ull,
                     kMant = (1ull << 52) - 1, kSign = 1ull << 63;
};

template <class T> typename FBits<T>::U bits_of(T f) {
  typename FBits<T>::U u;
  std::memcpy(&u, &f, sizeof u);
  return u;
}
template <class T> T from_bits(typename FBits<T>::U u) {
  T f;
  std::memcpy(&f, &u, sizeof f);
  return f;
}
template <class T> T quiet(T x) { return from_bits<T>(bits_of(x) | FBits<T>::kQuiet); }
template <class T> T default_nan() { return from_bits<T>(FBits<T>::kDefaultNaN); }
template <class T> bool is_denormal(T x) {
  auto u = bits_of(x);
  return (u & FBits<T>::kExp) == 0 && (u & FBits<T>::kMant) != 0;
}
template <class T> T signed_zero(T x) { return from_bits<T>(bits_of(x) & FBits<T>::kSign); }

struct FpMode {
  bool daz, ftz;
};
template <class T> T fp_in(T x, FpMode m) { return (m.daz && is_denormal(x)) ? signed_zero(x) : x; }
template <class T> T fp_out(T x, FpMode m) { return (m.ftz && is_denormal(x)) ? signed_zero(x) : x; }

constexpr int kHostRound[4] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO};

// Puts the host FPU in the given x86 rounding mode (MXCSR.RC encoding) for its lifetime.
struct ScopedRound {
  int saved;
  explicit ScopedRound(int rc) : saved(std::fegetround()) {
    if (kHostRound[rc & 3] != saved) std::fesetround(kHostRound[rc & 3]);
  }
  ~ScopedRound() {
    if (std::fegetround() != saved) std::fesetround(saved);
  }
};

// op is the SSE opcode: 51 sqrt, 58 add, 59 mul, 5C sub, 5D min, 5E div, 5F max.
template <class T>
T fp_arith(uint8_t op, T a, T b, FpMode m) {
  a = fp_in(a, m);
  b = fp_in(b, m);
  switch (op) {
    case 0x5D: return (a < b) ? a : b;
    case 0x5F: return (a > b) ? a : b;
    case 0x51: {
      if (std::isnan(b)) return quiet(b);
      T r = std::sqrt(b);
      return std::isnan(r) ? default_nan<T>() : fp_out(r, m);
    }
  }
  if (std::isnan(a)) return quiet(a);
  if (std::isnan(b)) return quiet(b);
  T r{};
  switch (op) {
    case 0x58: r = a + b; break;
    case 0x59: r = a * b; break;
    case 0x5C: r = a - b; break;
    case 0x5E: r = a / b; break;
  }
  return std::isnan(r) ? default_nan<T>() : fp_out(r, m);
}

// CMPPS/CMPSD predicates (0-31; 16-31 repeat 0-15 with different signalling).
template <class T>
bool fp_compare(int pred, T a, T b) {
  const bool un = std::isnan(a) || std::isnan(b);
  switch (pred & 15) {
    case 0: return !un && a == b;
    case 1: return !un && a < b;
    case 2: return !un && a <= b;
    case 3: return un;
    case 4: return un || a != b;
    case 5: return un || !(a < b);
    case 6: return un || !(a <= b);
    case 7: return !un;
    case 8: return un || a == b;
    case 9: return un || a < b;
    case 10: return un || a <= b;
    case 11: return false;
    case 12: return !un && a != b;
    case 13: return !un && a >= b;
    case 14: return !un && a > b;
    default: return true;
  }
}

// Float -> integer. Out-of-range and NaN give the x86 "integer indefinite" value.
template <class I, class T>
I fp_to_int(T x, bool truncate) {
  constexpr I indefinite = std::numeric_limits<I>::min();
  if (std::isnan(x)) return indefinite;
  T r = truncate ? std::trunc(x) : std::nearbyint(x);
  const T limit = -static_cast<T>(indefinite);  // 2^31 or 2^63, exactly representable
  if (r >= limit || r < -limit) return indefinite;
  return static_cast<I>(r);
}

template <class T>
T fp_round(T x, int rc) {
  if (std::isnan(x)) return quiet(x);
  ScopedRound g(rc);
  return std::nearbyint(x);
}

template <class T>
T saturate(int64_t v) {
  if (v < static_cast<int64_t>(std::numeric_limits<T>::min())) return std::numeric_limits<T>::min();
  if (v > static_cast<int64_t>(std::numeric_limits<T>::max())) return std::numeric_limits<T>::max();
  return static_cast<T>(v);
}

// kind: 2 = logical right, 4 = arithmetic right, 6 = left (the x86 group encodings)
template <class U>
Vec256 shift_lanes(const Vec256& s, int kind, uint64_t cnt, int width) {
  using S = std::make_signed_t<U>;
  constexpr uint64_t bits = sizeof(U) * 8;
  Vec256 r;
  for (int k = 0; k < width / static_cast<int>(sizeof(U)); ++k) {
    U x = lane<U>(s, k), y;
    if (kind == 2) y = cnt >= bits ? 0 : static_cast<U>(x >> cnt);
    else if (kind == 6) y = cnt >= bits ? 0 : static_cast<U>(x << cnt);
    else if (kind == 4) y = static_cast<U>(static_cast<S>(x) >> (cnt >= bits ? bits - 1 : cnt));
    else throw CpuFault("#UD invalid vector shift");
    set_lane<U>(r, k, y);
  }
  return r;
}

Vec256 shift_by(const Vec256& s, int elem_bytes, int kind, uint64_t cnt, int width) {
  switch (elem_bytes) {
    case 2: return shift_lanes<uint16_t>(s, kind, cnt, width);
    case 4: return shift_lanes<uint32_t>(s, kind, cnt, width);
    default: return shift_lanes<uint64_t>(s, kind, cnt, width);
  }
}

}  // namespace

// ---------------------------------------------------------------- VEX prefix

void X64Interpreter::decode_vex(Insn& i, uint8_t first) {
  const uint8_t b1 = fetch8(i);
  i.vex = true;
  i.rex = 0x40;  // VEX implies REX-style register numbering
  i.rex_r = (b1 & 0x80) ? 0 : 1;
  uint8_t b2 = b1;
  if (first == 0xC4) {
    i.rex_x = (b1 & 0x40) ? 0 : 1;
    i.rex_b = (b1 & 0x20) ? 0 : 1;
    i.vex_map = b1 & 0x1F;
    b2 = fetch8(i);
    i.rex_w = (b2 & 0x80) != 0;
  } else {
    i.vex_map = 1;
  }
  i.vvvv = (~b2 >> 3) & 0xF;
  i.vex_l = (b2 & 4) != 0;
  static const uint8_t kPp[4] = {0, 0x66, 0xF3, 0xF2};
  i.vex_pp = kPp[b2 & 3];
  if (i.vex_map < 1 || i.vex_map > 3) throw CpuFault("#UD invalid VEX opcode map");
}

// ---------------------------------------------------------------- execution

StepResult X64Interpreter::execute_simd(Insn& i, int map, uint8_t op) {
  const uint8_t P = i.simd_prefix();
  const bool vex = i.vex;
  const int W = (vex && i.vex_l) ? 32 : 16;  // packed operation width in bytes
  const FpMode fm{(s_.mxcsr & (1u << 6)) != 0, (s_.mxcsr & (1u << 15)) != 0};
  const int mxcsr_rc = static_cast<int>((s_.mxcsr >> 13) & 3);
  ScopedRound round_guard(mxcsr_rc);
  Vec256* Y = s_.ymm;

  auto next = [&] {
    s_.rip = i.pc;
    return StepResult::Ok;
  };
  auto unimpl = [&]() -> StepResult {
    char m[128];
    std::snprintf(m, sizeof m, "unimplemented %sopcode %s%s%02X", vex ? (i.vex_l ? "VEX.256 " : "VEX.128 ") : "",
                  P == 0x66 ? "66 " : P == 0xF3 ? "F3 " : P == 0xF2 ? "F2 " : "",
                  map == 1 ? "0F " : map == 2 ? "0F 38 " : "0F 3A ", op);
    throw CpuFault(m);
  };
  auto addr = [&] { return i.ea + i.seg_base; };
  auto src1 = [&]() -> Vec256 { return vex ? Y[i.vvvv] : Y[i.reg]; };
  auto load = [&](int bytes) -> Vec256 {
    if (i.is_reg) return Y[i.rm];
    Vec256 v;
    mem_.read(addr(), v.b, bytes);
    return v;
  };
  auto put = [&](int reg, const Vec256& v, int bytes) {
    if (!vex) {
      std::memcpy(Y[reg].b, v.b, 16);
      return;
    }
    Vec256 out;
    std::memcpy(out.b, v.b, bytes);
    Y[reg] = out;
  };
  auto store_rm = [&](const Vec256& v, int bytes) {
    if (i.is_reg) put(i.rm, v, bytes);
    else mem_.write(addr(), v.b, bytes);
  };
  auto require_aligned = [&](int bytes) {
    if (!i.is_reg && (addr() % bytes) != 0) throw CpuFault("#GP misaligned aligned-SSE memory operand");
  };
  auto int_op = [&](auto tag, auto f) {
    using T = decltype(tag);
    decode_modrm(i, 0);
    Vec256 a = src1(), b = load(W), r;
    for (int k = 0; k < W / static_cast<int>(sizeof(T)); ++k)
      set_lane<T>(r, k, static_cast<T>(f(lane<T>(a, k), lane<T>(b, k))));
    put(i.reg, r, W);
    return next();
  };
  auto unpack = [&](int es, bool high) {
    decode_modrm(i, 0);
    Vec256 a = src1(), b = load(W), r;
    const int n = 16 / es, off = high ? n / 2 : 0;
    for (int L = 0; L < W; L += 16)
      for (int j = 0; j < n / 2; ++j) {
        std::memcpy(r.b + L + (2 * j) * es, a.b + L + (j + off) * es, es);
        std::memcpy(r.b + L + (2 * j + 1) * es, b.b + L + (j + off) * es, es);
      }
    put(i.reg, r, W);
    return next();
  };
  auto pack = [&](auto from_tag, auto to_tag) {
    using F = decltype(from_tag);
    using T = decltype(to_tag);
    decode_modrm(i, 0);
    Vec256 a = src1(), b = load(W), r;
    const int n = 16 / sizeof(F);
    for (int L = 0; L < W / 16; ++L)
      for (int j = 0; j < n; ++j) {
        set_lane<T>(r, L * 2 * n + j, saturate<T>(lane<F>(a, L * n + j)));
        set_lane<T>(r, L * 2 * n + n + j, saturate<T>(lane<F>(b, L * n + j)));
      }
    put(i.reg, r, W);
    return next();
  };
  auto extend = [&](int fs, int ts, bool sign) {
    decode_modrm(i, 0);
    const int n = W / ts;
    Vec256 s = load(n * fs), r;
    for (int k = 0; k < n; ++k) {
      uint64_t v = 0;
      std::memcpy(&v, s.b + k * fs, fs);
      if (sign) {
        const int sh = 64 - fs * 8;
        v = static_cast<uint64_t>(static_cast<int64_t>(v << sh) >> sh);
      }
      std::memcpy(r.b + k * ts, &v, ts);
    }
    put(i.reg, r, W);
    return next();
  };
  auto broadcast = [&](int es) {
    decode_modrm(i, 0);
    Vec256 s = load(es), r;
    for (int k = 0; k < W / es; ++k) std::memcpy(r.b + k * es, s.b, es);
    put(i.reg, r, W);
    return next();
  };
  auto set_ptest_flags = [&](bool z, bool c) {
    set_flag(kZF, z);
    set_flag(kCF, c);
    set_flag(kOF, false);
    set_flag(kSF, false);
    set_flag(kAF, false);
    set_flag(kPF, false);
  };

  // ============================================================ map 0F
  if (map == 1) {
    switch (op) {
      case 0x10:
      case 0x11: {  // movups/movupd/movss/movsd
        decode_modrm(i, 0);
        if (P == 0xF3 || P == 0xF2) {
          const int sz = P == 0xF3 ? 4 : 8;
          if (op == 0x10) {
            Vec256 r;
            if (i.is_reg) {
              r = src1();
              std::memcpy(r.b, Y[i.rm].b, sz);
            } else {
              mem_.read(addr(), r.b, sz);  // load from memory zeroes the rest
            }
            put(i.reg, r, 16);
          } else if (i.is_reg) {
            Vec256 r = vex ? Y[i.vvvv] : Y[i.rm];
            std::memcpy(r.b, Y[i.reg].b, sz);
            put(i.rm, r, 16);
          } else {
            mem_.write(addr(), Y[i.reg].b, sz);
          }
          return next();
        }
        if (op == 0x10) put(i.reg, load(W), W);
        else store_rm(Y[i.reg], W);
        return next();
      }
      case 0x12:
      case 0x13:
      case 0x16:
      case 0x17: {  // movlps/movhps/movlpd/movhpd/movhlps/movlhps/movddup
        decode_modrm(i, 0);
        const bool high = op >= 0x16;
        if (op == 0x13 || op == 0x17) {
          if (i.is_reg) return unimpl();
          mem_.write(addr(), Y[i.reg].b + (high ? 8 : 0), 8);
          return next();
        }
        if (P == 0xF2 && op == 0x12) {  // movddup
          Vec256 s = load(W == 32 ? 32 : 8), r;
          for (int h = 0; h < W / 16; ++h) {
            uint64_t q = lane<uint64_t>(s, h * 2);
            set_lane(r, h * 2, q);
            set_lane(r, h * 2 + 1, q);
          }
          put(i.reg, r, W);
          return next();
        }
        if (P == 0xF3) {  // movsldup (12) / movshdup (16): duplicate even / odd floats
          Vec256 src = load(W), r;
          const int odd = op == 0x16;
          for (int k = 0; k < W / 8; ++k) {
            const uint32_t v = lane<uint32_t>(src, 2 * k + odd);
            set_lane<uint32_t>(r, 2 * k, v);
            set_lane<uint32_t>(r, 2 * k + 1, v);
          }
          put(i.reg, r, W);
          return next();
        }
        Vec256 r = src1();
        uint64_t q = i.is_reg ? lane<uint64_t>(Y[i.rm], high ? 0 : 1) : mem_.read<uint64_t>(addr());
        set_lane<uint64_t>(r, high ? 1 : 0, q);
        put(i.reg, r, 16);
        return next();
      }
      case 0x14:
      case 0x15: {  // unpck{l,h}ps / unpck{l,h}pd
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(W), r;
        const int h = op == 0x15;
        for (int L = 0; L < W / 16; ++L) {
          if (P == 0x66) {
            set_lane<uint64_t>(r, L * 2, lane<uint64_t>(a, L * 2 + h));
            set_lane<uint64_t>(r, L * 2 + 1, lane<uint64_t>(b, L * 2 + h));
          } else {
            for (int k = 0; k < 2; ++k) {
              set_lane<uint32_t>(r, L * 4 + 2 * k, lane<uint32_t>(a, L * 4 + h * 2 + k));
              set_lane<uint32_t>(r, L * 4 + 2 * k + 1, lane<uint32_t>(b, L * 4 + h * 2 + k));
            }
          }
        }
        put(i.reg, r, W);
        return next();
      }
      case 0x28:
      case 0x29:  // movaps/movapd
        decode_modrm(i, 0);
        require_aligned(W);
        if (op == 0x28) put(i.reg, load(W), W);
        else store_rm(Y[i.reg], W);
        return next();
      case 0x2B:  // movntps/movntpd
        decode_modrm(i, 0);
        if (i.is_reg) return unimpl();
        require_aligned(W);
        mem_.write(addr(), Y[i.reg].b, W);
        return next();
      case 0x2A: {  // cvtsi2ss / cvtsi2sd
        if (P != 0xF3 && P != 0xF2) return unimpl();
        decode_modrm(i, 0);
        const int64_t v = i.rex_w ? static_cast<int64_t>(read_rm(i, 8))
                                  : static_cast<int64_t>(static_cast<int32_t>(read_rm(i, 4)));
        Vec256 r = src1();
        if (P == 0xF3) set_lane<float>(r, 0, static_cast<float>(v));
        else set_lane<double>(r, 0, static_cast<double>(v));
        put(i.reg, r, 16);
        return next();
      }
      case 0x2C:
      case 0x2D: {  // cvt(t)ss2si / cvt(t)sd2si
        if (P != 0xF3 && P != 0xF2) return unimpl();
        decode_modrm(i, 0);
        const bool trunc = op == 0x2C;
        const int gsz = i.rex_w ? 8 : 4;
        int64_t out;
        if (P == 0xF3) {
          float x = fp_in(lane<float>(load(4), 0), fm);
          out = gsz == 8 ? fp_to_int<int64_t>(x, trunc) : fp_to_int<int32_t>(x, trunc);
        } else {
          double x = fp_in(lane<double>(load(8), 0), fm);
          out = gsz == 8 ? fp_to_int<int64_t>(x, trunc) : fp_to_int<int32_t>(x, trunc);
        }
        set_reg(i, i.reg, gsz, static_cast<uint64_t>(out));
        return next();
      }
      case 0x2E:
      case 0x2F: {  // (u)comiss / (u)comisd
        decode_modrm(i, 0);
        bool un, lt, eq;
        if (P == 0x66) {
          double a = fp_in(lane<double>(Y[i.reg], 0), fm), b = fp_in(lane<double>(load(8), 0), fm);
          un = std::isnan(a) || std::isnan(b);
          lt = a < b;
          eq = a == b;
        } else {
          float a = fp_in(lane<float>(Y[i.reg], 0), fm), b = fp_in(lane<float>(load(4), 0), fm);
          un = std::isnan(a) || std::isnan(b);
          lt = a < b;
          eq = a == b;
        }
        set_flag(kZF, un || eq);
        set_flag(kPF, un);
        set_flag(kCF, un || lt);
        set_flag(kOF, false);
        set_flag(kSF, false);
        set_flag(kAF, false);
        return next();
      }
      case 0x50: {  // movmskps / movmskpd
        decode_modrm(i, 0);
        if (!i.is_reg) return unimpl();
        uint64_t m = 0;
        if (P == 0x66)
          for (int k = 0; k < W / 8; ++k) m |= (lane<uint64_t>(Y[i.rm], k) >> 63) << k;
        else
          for (int k = 0; k < W / 4; ++k) m |= static_cast<uint64_t>(lane<uint32_t>(Y[i.rm], k) >> 31) << k;
        set_reg(i, i.reg, 4, m);
        return next();
      }
      case 0x51: case 0x58: case 0x59: case 0x5C: case 0x5D: case 0x5E: case 0x5F: {
        decode_modrm(i, 0);
        if (P == 0xF3 || P == 0xF2) {
          Vec256 r = src1();
          if (P == 0xF3)
            set_lane<float>(r, 0, fp_arith<float>(op, lane<float>(r, 0), lane<float>(load(4), 0), fm));
          else
            set_lane<double>(r, 0, fp_arith<double>(op, lane<double>(r, 0), lane<double>(load(8), 0), fm));
          put(i.reg, r, 16);
          return next();
        }
        Vec256 a = src1(), b = load(W), r;
        if (P == 0x66)
          for (int k = 0; k < W / 8; ++k)
            set_lane<double>(r, k, fp_arith<double>(op, lane<double>(a, k), lane<double>(b, k), fm));
        else
          for (int k = 0; k < W / 4; ++k)
            set_lane<float>(r, k, fp_arith<float>(op, lane<float>(a, k), lane<float>(b, k), fm));
        put(i.reg, r, W);
        return next();
      }
      case 0x54: case 0x55: case 0x56: case 0x57: {  // and/andn/or/xor ps/pd
        if (P != 0 && P != 0x66) return unimpl();
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(W), r;
        for (int k = 0; k < W / 8; ++k) {
          uint64_t x = lane<uint64_t>(a, k), y = lane<uint64_t>(b, k);
          set_lane<uint64_t>(r, k, op == 0x54 ? (x & y) : op == 0x55 ? (~x & y) : op == 0x56 ? (x | y) : (x ^ y));
        }
        put(i.reg, r, W);
        return next();
      }
      case 0x5A: {  // float <-> double
        decode_modrm(i, 0);
        if (P == 0xF3) {
          Vec256 r = src1();
          set_lane<double>(r, 0, static_cast<double>(fp_in(lane<float>(load(4), 0), fm)));
          put(i.reg, r, 16);
        } else if (P == 0xF2) {
          Vec256 r = src1();
          set_lane<float>(r, 0, fp_out(static_cast<float>(fp_in(lane<double>(load(8), 0), fm)), fm));
          put(i.reg, r, 16);
        } else if (P == 0) {  // cvtps2pd
          Vec256 s = load(W / 2), r;
          for (int k = 0; k < W / 8; ++k) set_lane<double>(r, k, static_cast<double>(fp_in(lane<float>(s, k), fm)));
          put(i.reg, r, W);
        } else {  // cvtpd2ps
          Vec256 s = load(W), r;
          for (int k = 0; k < W / 8; ++k)
            set_lane<float>(r, k, fp_out(static_cast<float>(fp_in(lane<double>(s, k), fm)), fm));
          put(i.reg, r, 16);
        }
        return next();
      }
      case 0x5B: {  // cvtdq2ps / cvtps2dq / cvttps2dq
        if (P == 0xF2) return unimpl();
        decode_modrm(i, 0);
        Vec256 s = load(W), r;
        for (int k = 0; k < W / 4; ++k) {
          if (P == 0) set_lane<float>(r, k, static_cast<float>(lane<int32_t>(s, k)));
          else set_lane<int32_t>(r, k, fp_to_int<int32_t>(fp_in(lane<float>(s, k), fm), P == 0xF3));
        }
        put(i.reg, r, W);
        return next();
      }
      case 0xE6: {  // cvtdq2pd / cvtpd2dq / cvttpd2dq
        decode_modrm(i, 0);
        if (P == 0xF3) {
          Vec256 s = load(W / 2), r;
          for (int k = 0; k < W / 8; ++k) set_lane<double>(r, k, static_cast<double>(lane<int32_t>(s, k)));
          put(i.reg, r, W);
          return next();
        }
        if (P == 0xF2 || P == 0x66) {
          Vec256 s = load(W), r;
          for (int k = 0; k < W / 8; ++k)
            set_lane<int32_t>(r, k, fp_to_int<int32_t>(fp_in(lane<double>(s, k), fm), P == 0x66));
          put(i.reg, r, 16);
          return next();
        }
        return unimpl();
      }
      case 0xC2: {  // cmpps / cmppd / cmpss / cmpsd
        decode_modrm(i, 1);
        Vec256 a = src1();
        if (P == 0xF3 || P == 0xF2) {
          Vec256 b = load(P == 0xF3 ? 4 : 8);
          const int pred = fetch8(i) & (vex ? 31 : 7);
          if (P == 0xF3)
            set_lane<uint32_t>(a, 0, fp_compare(pred, fp_in(lane<float>(a, 0), fm), fp_in(lane<float>(b, 0), fm)) ? ~0u : 0u);
          else
            set_lane<uint64_t>(a, 0,
                               fp_compare(pred, fp_in(lane<double>(a, 0), fm), fp_in(lane<double>(b, 0), fm)) ? ~0ull : 0ull);
          put(i.reg, a, 16);
          return next();
        }
        Vec256 b = load(W), r;
        const int pred = fetch8(i) & (vex ? 31 : 7);
        if (P == 0x66)
          for (int k = 0; k < W / 8; ++k)
            set_lane<uint64_t>(r, k, fp_compare(pred, fp_in(lane<double>(a, k), fm), fp_in(lane<double>(b, k), fm)) ? ~0ull : 0);
        else
          for (int k = 0; k < W / 4; ++k)
            set_lane<uint32_t>(r, k, fp_compare(pred, fp_in(lane<float>(a, k), fm), fp_in(lane<float>(b, k), fm)) ? ~0u : 0);
        put(i.reg, r, W);
        return next();
      }
      case 0xC6: {  // shufps / shufpd
        decode_modrm(i, 1);
        Vec256 a = src1(), b = load(W), r;
        const uint8_t imm = fetch8(i);
        for (int L = 0; L < W / 16; ++L) {
          if (P == 0x66) {
            set_lane<uint64_t>(r, L * 2, lane<uint64_t>(a, L * 2 + ((imm >> (L * 2)) & 1)));
            set_lane<uint64_t>(r, L * 2 + 1, lane<uint64_t>(b, L * 2 + ((imm >> (L * 2 + 1)) & 1)));
          } else {
            set_lane<uint32_t>(r, L * 4 + 0, lane<uint32_t>(a, L * 4 + (imm & 3)));
            set_lane<uint32_t>(r, L * 4 + 1, lane<uint32_t>(a, L * 4 + ((imm >> 2) & 3)));
            set_lane<uint32_t>(r, L * 4 + 2, lane<uint32_t>(b, L * 4 + ((imm >> 4) & 3)));
            set_lane<uint32_t>(r, L * 4 + 3, lane<uint32_t>(b, L * 4 + ((imm >> 6) & 3)));
          }
        }
        put(i.reg, r, W);
        return next();
      }
      case 0x6E: {  // movd/movq xmm, r/m
        if (P != 0x66) return unimpl();
        decode_modrm(i, 0);
        Vec256 r;
        set_lane<uint64_t>(r, 0, read_rm(i, i.rex_w ? 8 : 4));
        put(i.reg, r, 16);
        return next();
      }
      case 0x7E: {
        decode_modrm(i, 0);
        if (P == 0xF3) {  // movq xmm, xmm/m64
          Vec256 r;
          set_lane<uint64_t>(r, 0, lane<uint64_t>(load(8), 0));
          put(i.reg, r, 16);
          return next();
        }
        if (P == 0x66) {  // movd/movq r/m, xmm
          write_rm(i, i.rex_w ? 8 : 4, lane<uint64_t>(Y[i.reg], 0));
          return next();
        }
        return unimpl();
      }
      case 0xD6: {  // movq xmm/m64, xmm
        if (P != 0x66) return unimpl();
        decode_modrm(i, 0);
        if (i.is_reg) {
          Vec256 r;
          set_lane<uint64_t>(r, 0, lane<uint64_t>(Y[i.reg], 0));
          put(i.rm, r, 16);
        } else {
          mem_.write(addr(), Y[i.reg].b, 8);
        }
        return next();
      }
      case 0x6F:
      case 0x7F:  // movdqa / movdqu
        if (P != 0x66 && P != 0xF3) return unimpl();
        decode_modrm(i, 0);
        if (P == 0x66) require_aligned(W);
        if (op == 0x6F) put(i.reg, load(W), W);
        else store_rm(Y[i.reg], W);
        return next();
      case 0xE7:  // movntdq
        if (P != 0x66) return unimpl();
        decode_modrm(i, 0);
        if (i.is_reg) return unimpl();
        require_aligned(W);
        mem_.write(addr(), Y[i.reg].b, W);
        return next();
      case 0xC3:  // movnti (general-purpose register store)
        if (P != 0) return unimpl();
        decode_modrm(i, 0);
        if (i.is_reg) return unimpl();
        write_mem(addr(), i.rex_w ? 8 : 4, get_reg(i, i.reg, i.rex_w ? 8 : 4));
        return next();
      case 0xD7: {  // pmovmskb
        if (P != 0x66) return unimpl();
        decode_modrm(i, 0);
        if (!i.is_reg) return unimpl();
        uint64_t m = 0;
        for (int k = 0; k < W; ++k) m |= static_cast<uint64_t>(Y[i.rm].b[k] >> 7) << k;
        set_reg(i, i.reg, 4, m);
        return next();
      }
      case 0x70: {  // pshufd / pshuflw / pshufhw
        decode_modrm(i, 1);
        Vec256 s = load(W), r;
        const uint8_t imm = fetch8(i);
        if (P == 0x66) {
          for (int L = 0; L < W / 16; ++L)
            for (int k = 0; k < 4; ++k) set_lane<uint32_t>(r, L * 4 + k, lane<uint32_t>(s, L * 4 + ((imm >> (2 * k)) & 3)));
        } else if (P == 0xF2 || P == 0xF3) {
          r = s;
          const int base = P == 0xF2 ? 0 : 4;
          for (int L = 0; L < W / 16; ++L)
            for (int k = 0; k < 4; ++k)
              set_lane<uint16_t>(r, L * 8 + base + k, lane<uint16_t>(s, L * 8 + base + ((imm >> (2 * k)) & 3)));
        } else {
          return unimpl();
        }
        put(i.reg, r, W);
        return next();
      }
      case 0x71: case 0x72: case 0x73: {  // vector shift by immediate
        if (P != 0x66) return unimpl();
        decode_modrm(i, 1);
        if (!i.is_reg) return unimpl();
        const uint8_t cnt = fetch8(i);
        const Vec256 s = Y[i.rm];
        const int dst = vex ? i.vvvv : i.rm;
        Vec256 r;
        if (op == 0x73 && (i.reg_op == 3 || i.reg_op == 7)) {  // psrldq / pslldq (bytes, per 128-bit lane)
          for (int L = 0; L < W; L += 16)
            for (int k = 0; k < 16; ++k) {
              int from = i.reg_op == 3 ? k + cnt : k - cnt;
              r.b[L + k] = (cnt < 16 && from >= 0 && from < 16) ? s.b[L + from] : 0;
            }
        } else {
          r = shift_by(s, op == 0x71 ? 2 : op == 0x72 ? 4 : 8, i.reg_op, cnt, W);
        }
        put(dst, r, W);
        return next();
      }
      case 0xD1: case 0xD2: case 0xD3: case 0xE1: case 0xE2: case 0xF1: case 0xF2: case 0xF3: {
        if (P != 0x66) return unimpl();  // shift by count in xmm
        decode_modrm(i, 0);
        const uint64_t cnt = lane<uint64_t>(load(16), 0);
        const int es = (op & 3) == 1 ? 2 : (op & 3) == 2 ? 4 : 8;
        const int kind = (op >> 4) == 0xD ? 2 : (op >> 4) == 0xE ? 4 : 6;
        put(i.reg, shift_by(src1(), es, kind, cnt, W), W);
        return next();
      }
      case 0xC4: {  // pinsrw
        if (P != 0x66) return unimpl();
        decode_modrm(i, 1);
        uint16_t v = static_cast<uint16_t>(i.is_reg ? s_.gpr[i.rm] : mem_.read<uint16_t>(addr()));
        Vec256 r = src1();
        set_lane<uint16_t>(r, fetch8(i) & 7, v);
        put(i.reg, r, 16);
        return next();
      }
      case 0xC5: {  // pextrw r32, xmm, imm
        if (P != 0x66) return unimpl();
        decode_modrm(i, 1);
        if (!i.is_reg) return unimpl();
        set_reg(i, i.reg, 4, lane<uint16_t>(Y[i.rm], fetch8(i) & 7));
        return next();
      }
      case 0xAE: {
        if (P != 0) return unimpl();
        if ((peek8(i) >> 6) == 3) {  // lfence / mfence / sfence
          decode_modrm(i, 0);
          if (i.reg_op >= 5) return next();
          return unimpl();
        }
        decode_modrm(i, 0);
        switch (i.reg_op) {
          case 2: {  // ldmxcsr
            uint32_t v = mem_.read<uint32_t>(addr());
            if (v & 0xFFFF0000u) throw CpuFault("#GP reserved MXCSR bits set");
            s_.mxcsr = v;
            return next();
          }
          case 3: mem_.write<uint32_t>(addr(), s_.mxcsr); return next();  // stmxcsr
          case 7: return next();                                            // clflush
          default: return unimpl();                                         // fxsave/xsave family
        }
      }
      case 0x52:
      case 0x53: {  // rsqrtps/ss, rcpps/ss. Hardware gives ~12-bit approximations; Sable returns
                    // the exact value (titles refine these with Newton-Raphson anyway).
        if (P == 0x66 || P == 0xF2) return unimpl();
        decode_modrm(i, 0);
        auto approx = [&](float x) {
          x = fp_in(x, fm);
          return op == 0x52 ? 1.0f / std::sqrt(x) : 1.0f / x;
        };
        if (P == 0xF3) {
          Vec256 r = src1();
          set_lane<float>(r, 0, approx(lane<float>(load(4), 0)));
          put(i.reg, r, 16);
        } else {
          Vec256 src = load(W), r;
          for (int k = 0; k < W / 4; ++k) set_lane<float>(r, k, approx(lane<float>(src, k)));
          put(i.reg, r, W);
        }
        return next();
      }
      case 0x7C:
      case 0x7D: {  // haddps/haddpd, hsubps/hsubpd (SSE3)
        if (P != 0x66 && P != 0xF2) return unimpl();
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(W), r;
        const uint8_t aop = op == 0x7C ? 0x58 : 0x5C;
        for (int L = 0; L < W / 16; ++L) {
          if (P == 0x66) {
            set_lane<double>(r, L * 2, fp_arith<double>(aop, lane<double>(a, L * 2), lane<double>(a, L * 2 + 1), fm));
            set_lane<double>(r, L * 2 + 1, fp_arith<double>(aop, lane<double>(b, L * 2), lane<double>(b, L * 2 + 1), fm));
          } else {
            for (int k = 0; k < 2; ++k) {
              set_lane<float>(r, L * 4 + k,
                              fp_arith<float>(aop, lane<float>(a, L * 4 + 2 * k), lane<float>(a, L * 4 + 2 * k + 1), fm));
              set_lane<float>(r, L * 4 + 2 + k,
                              fp_arith<float>(aop, lane<float>(b, L * 4 + 2 * k), lane<float>(b, L * 4 + 2 * k + 1), fm));
            }
          }
        }
        put(i.reg, r, W);
        return next();
      }
      case 0xD0: {  // addsubps (F2) / addsubpd (66): subtract in even lanes, add in odd lanes
        if (P != 0x66 && P != 0xF2) return unimpl();
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(W), r;
        if (P == 0x66)
          for (int k = 0; k < W / 8; ++k)
            set_lane<double>(r, k, fp_arith<double>(k & 1 ? 0x58 : 0x5C, lane<double>(a, k), lane<double>(b, k), fm));
        else
          for (int k = 0; k < W / 4; ++k)
            set_lane<float>(r, k, fp_arith<float>(k & 1 ? 0x58 : 0x5C, lane<float>(a, k), lane<float>(b, k), fm));
        put(i.reg, r, W);
        return next();
      }
      case 0xF0:  // lddqu (F2): unaligned load
        if (P != 0xF2) return unimpl();
        decode_modrm(i, 0);
        if (i.is_reg) return unimpl();
        put(i.reg, load(W), W);
        return next();
      case 0x77:  // vzeroupper / vzeroall (VEX), emms (legacy MMX)
        if (vex) {
          for (auto& y : s_.ymm) {
            if (i.vex_l) y = Vec256{};
            else std::memset(y.b + 16, 0, 16);
          }
        }
        return next();
      default: break;
    }

    if (P == 0x66) {  // SSE2 integer
      switch (op) {
        case 0xFC: return int_op(uint8_t{}, [](auto a, auto b) { return a + b; });
        case 0xFD: return int_op(uint16_t{}, [](auto a, auto b) { return a + b; });
        case 0xFE: return int_op(uint32_t{}, [](auto a, auto b) { return a + b; });
        case 0xD4: return int_op(uint64_t{}, [](auto a, auto b) { return a + b; });
        case 0xF8: return int_op(uint8_t{}, [](auto a, auto b) { return a - b; });
        case 0xF9: return int_op(uint16_t{}, [](auto a, auto b) { return a - b; });
        case 0xFA: return int_op(uint32_t{}, [](auto a, auto b) { return a - b; });
        case 0xFB: return int_op(uint64_t{}, [](auto a, auto b) { return a - b; });
        case 0xEC: return int_op(int8_t{}, [](int a, int b) { return saturate<int8_t>(a + b); });
        case 0xED: return int_op(int16_t{}, [](int a, int b) { return saturate<int16_t>(a + b); });
        case 0xDC: return int_op(uint8_t{}, [](int a, int b) { return saturate<uint8_t>(a + b); });
        case 0xDD: return int_op(uint16_t{}, [](int a, int b) { return saturate<uint16_t>(a + b); });
        case 0xE8: return int_op(int8_t{}, [](int a, int b) { return saturate<int8_t>(a - b); });
        case 0xE9: return int_op(int16_t{}, [](int a, int b) { return saturate<int16_t>(a - b); });
        case 0xD8: return int_op(uint8_t{}, [](int a, int b) { return saturate<uint8_t>(a - b); });
        case 0xD9: return int_op(uint16_t{}, [](int a, int b) { return saturate<uint16_t>(a - b); });
        case 0x74: return int_op(uint8_t{}, [](auto a, auto b) { return a == b ? -1 : 0; });
        case 0x75: return int_op(uint16_t{}, [](auto a, auto b) { return a == b ? -1 : 0; });
        case 0x76: return int_op(uint32_t{}, [](auto a, auto b) { return a == b ? ~0u : 0u; });
        case 0x64: return int_op(int8_t{}, [](auto a, auto b) { return a > b ? -1 : 0; });
        case 0x65: return int_op(int16_t{}, [](auto a, auto b) { return a > b ? -1 : 0; });
        case 0x66: return int_op(int32_t{}, [](auto a, auto b) { return a > b ? -1 : 0; });
        case 0xDA: return int_op(uint8_t{}, [](auto a, auto b) { return a < b ? a : b; });
        case 0xDE: return int_op(uint8_t{}, [](auto a, auto b) { return a > b ? a : b; });
        case 0xEA: return int_op(int16_t{}, [](auto a, auto b) { return a < b ? a : b; });
        case 0xEE: return int_op(int16_t{}, [](auto a, auto b) { return a > b ? a : b; });
        case 0xE0: return int_op(uint8_t{}, [](unsigned a, unsigned b) { return (a + b + 1) >> 1; });
        case 0xE3: return int_op(uint16_t{}, [](unsigned a, unsigned b) { return (a + b + 1) >> 1; });
        case 0xD5: return int_op(int16_t{}, [](int a, int b) { return a * b; });
        case 0xE5: return int_op(int16_t{}, [](int a, int b) { return (a * b) >> 16; });
        case 0xE4: return int_op(uint16_t{}, [](uint32_t a, uint32_t b) { return (a * b) >> 16; });
        case 0xF4:
          return int_op(uint64_t{}, [](uint64_t a, uint64_t b) { return (a & 0xFFFFFFFFu) * (b & 0xFFFFFFFFu); });
        case 0xDB: return int_op(uint64_t{}, [](auto a, auto b) { return a & b; });
        case 0xDF: return int_op(uint64_t{}, [](auto a, auto b) { return ~a & b; });
        case 0xEB: return int_op(uint64_t{}, [](auto a, auto b) { return a | b; });
        case 0xEF: return int_op(uint64_t{}, [](auto a, auto b) { return a ^ b; });
        case 0xF5: {  // pmaddwd
          decode_modrm(i, 0);
          Vec256 a = src1(), b = load(W), r;
          for (int k = 0; k < W / 4; ++k)
            set_lane<int32_t>(r, k, static_cast<int32_t>(
                                        static_cast<int64_t>(lane<int16_t>(a, 2 * k)) * lane<int16_t>(b, 2 * k) +
                                        static_cast<int64_t>(lane<int16_t>(a, 2 * k + 1)) * lane<int16_t>(b, 2 * k + 1)));
          put(i.reg, r, W);
          return next();
        }
        case 0xF6: {  // psadbw
          decode_modrm(i, 0);
          Vec256 a = src1(), b = load(W), r;
          for (int k = 0; k < W / 8; ++k) {
            uint64_t sum = 0;
            for (int j = 0; j < 8; ++j) sum += std::abs(int(a.b[k * 8 + j]) - int(b.b[k * 8 + j]));
            set_lane<uint64_t>(r, k, sum);
          }
          put(i.reg, r, W);
          return next();
        }
        case 0x60: return unpack(1, false);
        case 0x61: return unpack(2, false);
        case 0x62: return unpack(4, false);
        case 0x6C: return unpack(8, false);
        case 0x68: return unpack(1, true);
        case 0x69: return unpack(2, true);
        case 0x6A: return unpack(4, true);
        case 0x6D: return unpack(8, true);
        case 0x63: return pack(int16_t{}, int8_t{});
        case 0x67: return pack(int16_t{}, uint8_t{});
        case 0x6B: return pack(int32_t{}, int16_t{});
        default: break;
      }
    }
    return unimpl();
  }

  // ============================================================ BMI1 / BMI2 (VEX, general-purpose registers)
  if (vex && ((map == 2 && op >= 0xF2 && op <= 0xF7) || (map == 3 && op == 0xF0))) {
    const int sz = i.rex_w ? 8 : 4, bits = sz * 8;
    const uint64_t m = sz == 8 ? ~0ull : 0xFFFFFFFFull;
    auto zf_sf = [&](uint64_t r) {
      set_flag(kZF, (r & m) == 0);
      set_flag(kSF, (r >> (bits - 1)) & 1);
      set_flag(kOF, false);
    };
    if (map == 3) {  // rorx (F2)
      if (P != 0xF2) return unimpl();
      decode_modrm(i, 1);
      const uint64_t v = read_rm(i, sz);
      const unsigned c = fetch8(i) & (bits - 1);
      set_reg(i, i.reg, sz, c ? ((v >> c) | (v << (bits - c))) & m : v);
      return next();
    }
    decode_modrm(i, 0);
    const uint64_t src = read_rm(i, sz), vv = get_reg(i, i.vvvv, sz);
    switch (op) {
      case 0xF2: {  // andn: dst = ~vvvv & r/m
        if (P != 0) return unimpl();
        const uint64_t r = ~vv & src & m;
        set_reg(i, i.reg, sz, r);
        zf_sf(r);
        set_flag(kCF, false);
        return next();
      }
      case 0xF3: {  // group 17: blsr / blsmsk / blsi -> dst = vvvv
        if (P != 0) return unimpl();
        uint64_t r;
        switch (i.reg_op) {
          case 1: r = src & (src - 1); set_flag(kCF, src == 0); break;  // blsr
          case 2: r = src ^ (src - 1); set_flag(kCF, src == 0); break;  // blsmsk
          case 3: r = src & (0 - src); set_flag(kCF, src != 0); break;  // blsi
          default: return unimpl();
        }
        r &= m;
        set_reg(i, i.vvvv, sz, r);
        zf_sf(r);
        return next();
      }
      case 0xF5: {
        if (P == 0) {  // bzhi: zero bits from index vvvv[7:0]
          const unsigned n = vv & 0xFF;
          const uint64_t r = n < static_cast<unsigned>(bits) ? src & ((1ull << n) - 1) : src;
          set_reg(i, i.reg, sz, r);
          zf_sf(r);
          set_flag(kCF, n >= static_cast<unsigned>(bits));
          return next();
        }
        uint64_t r = 0;
        if (P == 0xF3) {  // pext: gather bits of vvvv selected by mask r/m
          for (uint64_t mask = src, k = 0; mask; mask &= mask - 1, ++k)
            if (vv & (mask & (0 - mask))) r |= 1ull << k;
        } else if (P == 0xF2) {  // pdep: scatter low bits of vvvv into mask r/m
          for (uint64_t mask = src, k = 0; mask; mask &= mask - 1, ++k)
            if ((vv >> k) & 1) r |= mask & (0 - mask);
        } else {
          return unimpl();
        }
        set_reg(i, i.reg, sz, r & m);
        return next();
      }
      case 0xF6: {  // mulx: rdx * r/m -> hi:reg, lo:vvvv (flags untouched)
        if (P != 0xF2) return unimpl();
        const uint64_t d = get_reg(i, RDX, sz);
        uint64_t lo, hi;
        if (sz == 8) {
          const unsigned __int128 p = static_cast<unsigned __int128>(d) * src;
          lo = static_cast<uint64_t>(p);
          hi = static_cast<uint64_t>(p >> 64);
        } else {
          const uint64_t p = d * src;
          lo = p & 0xFFFFFFFF;
          hi = p >> 32;
        }
        set_reg(i, i.vvvv, sz, lo);
        set_reg(i, i.reg, sz, hi);
        return next();
      }
      case 0xF7: {
        const unsigned c = vv & (bits - 1);
        if (P == 0) {  // bextr: control in vvvv (start = [7:0], length = [15:8])
          const unsigned start = vv & 0xFF, len = (vv >> 8) & 0xFF;
          uint64_t r = start < static_cast<unsigned>(bits) ? src >> start : 0;
          if (len < 64) r &= (1ull << len) - 1;
          r &= m;
          set_reg(i, i.reg, sz, r);
          zf_sf(r);
          set_flag(kCF, false);
          return next();
        }
        uint64_t r;
        if (P == 0x66) r = src << c;                                                              // shlx
        else if (P == 0xF2) r = src >> c;                                                         // shrx
        else r = static_cast<uint64_t>((sz == 8 ? static_cast<int64_t>(src)
                                                : static_cast<int64_t>(static_cast<int32_t>(src))) >> c);  // sarx
        set_reg(i, i.reg, sz, r & m);
        return next();
      }
      default: return unimpl();
    }
  }

  // ============================================================ map 0F 38
  if (map == 2) {
    if (P != 0x66) return unimpl();
    // FMA3: vf[n]m{add,sub,addsub,subadd}{132,213,231}{ps,pd,ss,sd}. Fused (one rounding), as on hardware.
    if (vex && op >= 0x96 && op <= 0xBF && (op & 0xF) >= 6) {
      decode_modrm(i, 0);
      const int order = (op >> 4) == 0x9 ? 132 : (op >> 4) == 0xA ? 213 : 231;
      const int kind = op & 0xF;  // 6 addsub, 7 subadd, 8/9 add, A/B sub, C/D nmadd, E/F nmsub (odd = scalar)
      const bool scalar = kind >= 9 && (kind & 1);
      auto run = [&](auto tag) {
        using T = decltype(tag);
        const int n = scalar ? 1 : W / static_cast<int>(sizeof(T));
        Vec256 a = Y[i.reg], b = Y[i.vvvv], c = load(scalar ? sizeof(T) : W);
        Vec256 r = scalar ? a : Vec256{};
        for (int k = 0; k < n; ++k) {
          const T x = fp_in(lane<T>(a, k), fm), y = fp_in(lane<T>(b, k), fm), z = fp_in(lane<T>(c, k), fm);
          T m1 = order == 132 ? x : y, m2 = order == 213 ? x : z, add = order == 132 ? y : order == 213 ? z : x;
          bool negate_product = kind >= 0xC, subtract = false;
          if (kind == 6) subtract = (k % 2) == 0;
          else if (kind == 7) subtract = (k % 2) == 1;
          else subtract = kind == 0xA || kind == 0xB || kind == 0xE || kind == 0xF;
          if (negate_product) m1 = -m1;
          T v = std::fma(m1, m2, subtract ? -add : add);
          if (std::isnan(v) && !std::isnan(x) && !std::isnan(y) && !std::isnan(z)) v = default_nan<T>();
          set_lane<T>(r, k, fp_out(v, fm));
        }
        put(i.reg, r, scalar ? 16 : W);
      };
      if (i.rex_w) run(double{});
      else run(float{});
      return next();
    }
    if (vex && op == 0x13) {  // vcvtph2ps (F16C)
      decode_modrm(i, 0);
      const int n = W / 4;
      Vec256 s = load(n * 2), r;
      for (int k = 0; k < n; ++k) {
        const uint16_t h = lane<uint16_t>(s, k);
        __fp16 hf;
        std::memcpy(&hf, &h, 2);
        set_lane<float>(r, k, static_cast<float>(hf));
      }
      put(i.reg, r, W);
      return next();
    }
    switch (op) {
      case 0x00: {  // pshufb
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(W), r;
        for (int L = 0; L < W; L += 16)
          for (int k = 0; k < 16; ++k) {
            uint8_t c = b.b[L + k];
            r.b[L + k] = (c & 0x80) ? 0 : a.b[L + (c & 15)];
          }
        put(i.reg, r, W);
        return next();
      }
      case 0x01: case 0x02: case 0x03: case 0x05: case 0x06: case 0x07: {  // phadd/phsub w/d/sw
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(W), r;
        const bool sub = op >= 0x05, sat = (op & 3) == 3;
        auto hop = [&](auto tag) {
          using T = decltype(tag);
          const int n = 16 / sizeof(T);
          for (int L = 0; L < W / 16; ++L)
            for (int k = 0; k < n / 2; ++k)
              for (int src = 0; src < 2; ++src) {
                const Vec256& v = src ? b : a;
                const int64_t x = lane<T>(v, L * n + 2 * k), y = lane<T>(v, L * n + 2 * k + 1);
                const int64_t res = sub ? x - y : x + y;
                set_lane<T>(r, L * n + src * n / 2 + k, sat ? saturate<T>(res) : static_cast<T>(res));
              }
        };
        if (op == 0x02 || op == 0x06) hop(int32_t{});
        else hop(int16_t{});
        put(i.reg, r, W);
        return next();
      }
      case 0x04: {  // pmaddubsw: unsigned bytes of dst * signed bytes of src, pairwise, saturated
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(W), r;
        for (int k = 0; k < W / 2; ++k)
          set_lane<int16_t>(r, k, saturate<int16_t>(int(a.b[2 * k]) * int(static_cast<int8_t>(b.b[2 * k])) +
                                                    int(a.b[2 * k + 1]) * int(static_cast<int8_t>(b.b[2 * k + 1]))));
        put(i.reg, r, W);
        return next();
      }
      case 0x08: return int_op(int8_t{}, [](int a, int b) { return b < 0 ? -a : b == 0 ? 0 : a; });   // psignb
      case 0x09: return int_op(int16_t{}, [](int a, int b) { return b < 0 ? -a : b == 0 ? 0 : a; });  // psignw
      case 0x0A:
        return int_op(int32_t{}, [](int64_t a, int64_t b) { return b < 0 ? -a : b == 0 ? 0 : a; });   // psignd
      case 0x0B:  // pmulhrsw: rounded high half of signed 16-bit products
        return int_op(int16_t{}, [](int a, int b) { return ((a * b >> 14) + 1) >> 1; });
      case 0x10:
      case 0x14:
      case 0x15: {  // pblendvb / blendvps / blendvpd (legacy: mask is XMM0)
        if (vex) return unimpl();
        decode_modrm(i, 0);
        Vec256 a = src1(), b = load(16), r;
        const int es = op == 0x10 ? 1 : op == 0x14 ? 4 : 8;
        for (int k = 0; k < 16 / es; ++k) {
          const bool take_b = Y[0].b[k * es + es - 1] & 0x80;
          std::memcpy(r.b + k * es, (take_b ? b : a).b + k * es, es);
        }
        put(i.reg, r, 16);
        return next();
      }
      case 0x17: {  // ptest
        decode_modrm(i, 0);
        Vec256 a = Y[i.reg], b = load(W);
        bool z = true, c = true;
        for (int k = 0; k < W / 8; ++k) {
          uint64_t x = lane<uint64_t>(a, k), y = lane<uint64_t>(b, k);
          if (x & y) z = false;
          if (~x & y) c = false;
        }
        set_ptest_flags(z, c);
        return next();
      }
      case 0x1A: case 0x5A: {  // vbroadcastf128 / vbroadcasti128
        if (!vex || !i.vex_l) return unimpl();
        decode_modrm(i, 0);
        if (i.is_reg) return unimpl();
        Vec256 r;
        mem_.read(addr(), r.b, 16);
        std::memcpy(r.b + 16, r.b, 16);
        put(i.reg, r, 32);
        return next();
      }
      case 0x2C: case 0x2D: case 0x8C: {  // vmaskmovps / vmaskmovpd / vpmaskmovd/q: masked load
        if (!vex) return unimpl();
        decode_modrm(i, 0);
        if (i.is_reg) return unimpl();
        const int es = (op == 0x2D || (op == 0x8C && i.rex_w)) ? 8 : 4;
        const Vec256 mask = Y[i.vvvv];
        Vec256 r;
        for (int k = 0; k < W / es; ++k)
          if (mask.b[k * es + es - 1] & 0x80) mem_.read(addr() + k * es, r.b + k * es, es);  // only touch selected lanes
        put(i.reg, r, W);
        return next();
      }
      case 0x2E: case 0x2F: case 0x8E: {  // masked store
        if (!vex) return unimpl();
        decode_modrm(i, 0);
        if (i.is_reg) return unimpl();
        const int es = (op == 0x2F || (op == 0x8E && i.rex_w)) ? 8 : 4;
        const Vec256 mask = Y[i.vvvv];
        for (int k = 0; k < W / es; ++k)
          if (mask.b[k * es + es - 1] & 0x80) mem_.write(addr() + k * es, Y[i.reg].b + k * es, es);
        return next();
      }
      case 0x18: case 0x58: return vex ? broadcast(4) : unimpl();  // vbroadcastss / vpbroadcastd
      case 0x19: case 0x59: return vex ? broadcast(8) : unimpl();  // vbroadcastsd / vpbroadcastq
      case 0x78: return vex ? broadcast(1) : unimpl();             // vpbroadcastb
      case 0x79: return vex ? broadcast(2) : unimpl();             // vpbroadcastw
      case 0x1C: return int_op(int8_t{}, [](int, int b) { return b < 0 ? -b : b; });  // pabsb
      case 0x1D: return int_op(int16_t{}, [](int, int b) { return b < 0 ? -b : b; });
      case 0x1E: return int_op(int32_t{}, [](int64_t, int64_t b) { return b < 0 ? -b : b; });
      case 0x20: return extend(1, 2, true);
      case 0x21: return extend(1, 4, true);
      case 0x22: return extend(1, 8, true);
      case 0x23: return extend(2, 4, true);
      case 0x24: return extend(2, 8, true);
      case 0x25: return extend(4, 8, true);
      case 0x30: return extend(1, 2, false);
      case 0x31: return extend(1, 4, false);
      case 0x32: return extend(1, 8, false);
      case 0x33: return extend(2, 4, false);
      case 0x34: return extend(2, 8, false);
      case 0x35: return extend(4, 8, false);
      case 0x28:  // pmuldq
        return int_op(uint64_t{}, [](uint64_t a, uint64_t b) {
          return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(a)) * static_cast<int32_t>(b));
        });
      case 0x29: return int_op(uint64_t{}, [](auto a, auto b) { return a == b ? ~0ull : 0ull; });
      case 0x37: return int_op(int64_t{}, [](auto a, auto b) { return a > b ? -1ll : 0ll; });
      case 0x2B: return pack(int32_t{}, uint16_t{});  // packusdw
      case 0x38: return int_op(int8_t{}, [](auto a, auto b) { return a < b ? a : b; });
      case 0x39: return int_op(int32_t{}, [](auto a, auto b) { return a < b ? a : b; });
      case 0x3A: return int_op(uint16_t{}, [](auto a, auto b) { return a < b ? a : b; });
      case 0x3B: return int_op(uint32_t{}, [](auto a, auto b) { return a < b ? a : b; });
      case 0x3C: return int_op(int8_t{}, [](auto a, auto b) { return a > b ? a : b; });
      case 0x3D: return int_op(int32_t{}, [](auto a, auto b) { return a > b ? a : b; });
      case 0x3E: return int_op(uint16_t{}, [](auto a, auto b) { return a > b ? a : b; });
      case 0x3F: return int_op(uint32_t{}, [](auto a, auto b) { return a > b ? a : b; });
      case 0x40: return int_op(uint32_t{}, [](uint32_t a, uint32_t b) { return a * b; });  // pmulld
      case 0x16:
      case 0x36: {  // vpermps / vpermd (AVX2): indices in src1, data in r/m
        if (!vex || !i.vex_l) return unimpl();
        decode_modrm(i, 0);
        Vec256 idx = src1(), d = load(32), r;
        for (int k = 0; k < 8; ++k) set_lane<uint32_t>(r, k, lane<uint32_t>(d, lane<uint32_t>(idx, k) & 7));
        put(i.reg, r, 32);
        return next();
      }
      case 0x45:
      case 0x46:
      case 0x47: {  // vpsrlv / vpsrav / vpsllv (AVX2 per-element shifts)
        if (!vex) return unimpl();
        decode_modrm(i, 0);
        const int es = (op != 0x46 && i.rex_w) ? 8 : 4;
        const int kind = op == 0x45 ? 2 : op == 0x46 ? 4 : 6;
        Vec256 a = src1(), c = load(W), r;
        for (int k = 0; k < W / es; ++k) {
          Vec256 one;
          std::memcpy(one.b, a.b + k * es, es);
          uint64_t cnt = 0;
          std::memcpy(&cnt, c.b + k * es, es);
          Vec256 s = shift_by(one, es, kind, cnt, es);
          std::memcpy(r.b + k * es, s.b, es);
        }
        put(i.reg, r, W);
        return next();
      }
      default: return unimpl();
    }
  }

  // ============================================================ map 0F 3A
  if (P != 0x66) return unimpl();
  switch (op) {
    case 0x00: case 0x01: {  // vpermq / vpermpd (AVX2): any 64-bit lane from anywhere
      if (!vex || !i.vex_l) return unimpl();
      decode_modrm(i, 1);
      Vec256 s = load(32), r;
      const uint8_t imm = fetch8(i);
      for (int k = 0; k < 4; ++k) set_lane<uint64_t>(r, k, lane<uint64_t>(s, (imm >> (2 * k)) & 3));
      put(i.reg, r, 32);
      return next();
    }
    case 0x02: {  // vpblendd (AVX2)
      if (!vex) return unimpl();
      decode_modrm(i, 1);
      Vec256 a = src1(), b = load(W), r;
      const uint8_t imm = fetch8(i);
      for (int k = 0; k < W / 4; ++k) set_lane<uint32_t>(r, k, lane<uint32_t>((imm >> k) & 1 ? b : a, k));
      put(i.reg, r, W);
      return next();
    }
    case 0x1D: {  // vcvtps2ph (F16C): to half precision, round-to-nearest-even
      if (!vex) return unimpl();
      decode_modrm(i, 1);
      fetch8(i);  // rounding control: only round-to-nearest is modelled
      const int n = W / 4;
      Vec256 r;
      for (int k = 0; k < n; ++k) {
        const __fp16 hf = static_cast<__fp16>(lane<float>(Y[i.reg], k));
        uint16_t h;
        std::memcpy(&h, &hf, 2);
        set_lane<uint16_t>(r, k, h);
      }
      if (i.is_reg) put(i.rm, r, 16);
      else mem_.write(addr(), r.b, n * 2);
      return next();
    }
    case 0x08: case 0x09: case 0x0A: case 0x0B: {  // roundps / roundpd / roundss / roundsd
      decode_modrm(i, 1);
      const bool scalar = op >= 0x0A, dbl = op & 1;
      Vec256 a = src1(), s = load(scalar ? (dbl ? 8 : 4) : W);
      const uint8_t imm = fetch8(i);
      const int rc = (imm & 4) ? mxcsr_rc : (imm & 3);
      Vec256 r = scalar ? a : Vec256{};
      const int n = scalar ? 1 : W / (dbl ? 8 : 4);
      for (int k = 0; k < n; ++k) {
        if (dbl) set_lane<double>(r, k, fp_round(fp_in(lane<double>(s, k), fm), rc));
        else set_lane<float>(r, k, fp_round(fp_in(lane<float>(s, k), fm), rc));
      }
      put(i.reg, r, scalar ? 16 : W);
      return next();
    }
    case 0x0C: case 0x0D: case 0x0E: {  // blendps / blendpd / pblendw
      decode_modrm(i, 1);
      Vec256 a = src1(), b = load(W), r;
      const uint8_t imm = fetch8(i);
      const int es = op == 0x0C ? 4 : op == 0x0D ? 8 : 2;
      for (int k = 0; k < W / es; ++k) {
        const int bit = op == 0x0E ? (k % 8) : k;
        std::memcpy(r.b + k * es, ((imm >> bit) & 1 ? b : a).b + k * es, es);
      }
      put(i.reg, r, W);
      return next();
    }
    case 0x0F: {  // palignr
      decode_modrm(i, 1);
      Vec256 a = src1(), b = load(W), r;
      const unsigned imm = fetch8(i);
      for (int L = 0; L < W; L += 16)
        for (int k = 0; k < 16; ++k) {
          const unsigned idx = k + imm;
          r.b[L + k] = idx < 16 ? b.b[L + idx] : idx < 32 ? a.b[L + idx - 16] : 0;
        }
      put(i.reg, r, W);
      return next();
    }
    case 0x14: case 0x15: case 0x16: case 0x17: {  // pextrb / pextrw / pextrd/q / extractps
      decode_modrm(i, 1);
      const uint8_t imm = fetch8(i);
      const int sz = op == 0x14 ? 1 : op == 0x15 ? 2 : (op == 0x16 && i.rex_w) ? 8 : 4;
      uint64_t v = 0;
      std::memcpy(&v, Y[i.reg].b + (imm & (16 / sz - 1)) * sz, sz);
      if (i.is_reg) write_rm(i, sz == 8 ? 8 : 4, v);
      else write_mem(addr(), sz, v);
      return next();
    }
    case 0x20: case 0x22: {  // pinsrb / pinsrd/q
      decode_modrm(i, 1);
      const int sz = op == 0x20 ? 1 : i.rex_w ? 8 : 4;
      uint64_t v = i.is_reg ? s_.gpr[i.rm] : read_mem(addr(), sz);
      Vec256 r = src1();
      const uint8_t imm = fetch8(i);
      std::memcpy(r.b + (imm & (16 / sz - 1)) * sz, &v, sz);
      put(i.reg, r, 16);
      return next();
    }
    case 0x21: {  // insertps
      decode_modrm(i, 1);
      Vec256 r = src1();
      const bool from_reg = i.is_reg;
      Vec256 s = load(4);
      const uint8_t imm = fetch8(i);
      const uint32_t v = lane<uint32_t>(s, from_reg ? (imm >> 6) : 0);
      set_lane<uint32_t>(r, (imm >> 4) & 3, v);
      for (int k = 0; k < 4; ++k)
        if (imm & (1 << k)) set_lane<uint32_t>(r, k, 0);
      put(i.reg, r, 16);
      return next();
    }
    case 0x18: case 0x38: {  // vinsertf128 / vinserti128
      if (!vex || !i.vex_l) return unimpl();
      decode_modrm(i, 1);
      Vec256 r = src1(), s = load(16);
      std::memcpy(r.b + (fetch8(i) & 1) * 16, s.b, 16);
      put(i.reg, r, 32);
      return next();
    }
    case 0x19: case 0x39: {  // vextractf128 / vextracti128
      if (!vex || !i.vex_l) return unimpl();
      decode_modrm(i, 1);
      Vec256 r;
      std::memcpy(r.b, Y[i.reg].b + (fetch8(i) & 1) * 16, 16);
      if (i.is_reg) put(i.rm, r, 16);
      else mem_.write(addr(), r.b, 16);
      return next();
    }
    case 0x06: case 0x46: {  // vperm2f128 / vperm2i128
      if (!vex || !i.vex_l) return unimpl();
      decode_modrm(i, 1);
      Vec256 a = src1(), b = load(32), r;
      const uint8_t imm = fetch8(i);
      for (int h = 0; h < 2; ++h) {
        const int sel = (imm >> (4 * h)) & 0xF;
        if (sel & 8) continue;
        std::memcpy(r.b + h * 16, ((sel & 2) ? b : a).b + (sel & 1) * 16, 16);
      }
      put(i.reg, r, 32);
      return next();
    }
    case 0x04: case 0x05: {  // vpermilps / vpermilpd with immediate
      if (!vex) return unimpl();
      decode_modrm(i, 1);
      Vec256 s = load(W), r;
      const uint8_t imm = fetch8(i);
      for (int L = 0; L < W / 16; ++L) {
        if (op == 0x04)
          for (int k = 0; k < 4; ++k) set_lane<uint32_t>(r, L * 4 + k, lane<uint32_t>(s, L * 4 + ((imm >> (2 * k)) & 3)));
        else
          for (int k = 0; k < 2; ++k) set_lane<uint64_t>(r, L * 2 + k, lane<uint64_t>(s, L * 2 + ((imm >> (L * 2 + k)) & 1)));
      }
      put(i.reg, r, W);
      return next();
    }
    case 0x4A: case 0x4B: case 0x4C: {  // vblendvps / vblendvpd / vpblendvb (mask register in imm[7:4])
      if (!vex) return unimpl();
      decode_modrm(i, 1);
      Vec256 a = src1(), b = load(W), r;
      const Vec256 mask = Y[fetch8(i) >> 4];
      const int es = op == 0x4A ? 4 : op == 0x4B ? 8 : 1;
      for (int k = 0; k < W / es; ++k)
        std::memcpy(r.b + k * es, ((mask.b[k * es + es - 1] & 0x80) ? b : a).b + k * es, es);
      put(i.reg, r, W);
      return next();
    }
    default: return unimpl();
  }
}

}  // namespace sable
