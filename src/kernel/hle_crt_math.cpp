// SPDX-License-Identifier: GPL-3.0-or-later
// C runtime maths (api-ms-win-crt-math) on the host's libm. Windows x64 passes
// floating-point arguments in XMM0..XMM3 by position and returns them in XMM0.
#include <cmath>
#include <cstring>
#include <ctime>
#include <string>
#include <unordered_map>

#include "kernel/hle_kernel.h"

namespace sable {
namespace {

template <class T>
T fparg(X64Interpreter& c, int n) {
  T v;
  std::memcpy(&v, c.state().ymm[n].b, sizeof v);
  return v;
}
template <class T>
uint64_t fpret(X64Interpreter& c, T v) {
  std::memset(c.state().ymm[0].b, 0, 16);
  std::memcpy(c.state().ymm[0].b, &v, sizeof v);
  return 0;
}
uint64_t gpr(X64Interpreter& c, int n) {
  static const Reg regs[] = {RCX, RDX, R8, R9};
  return c.state().gpr[regs[n]];
}

#define UNARY(name, T, expr) \
  uint64_t hle_##name(Kernel&, X64Interpreter& c) { const T x = fparg<T>(c, 0); return fpret<T>(c, expr); }
#define BINARY(name, T, expr) \
  uint64_t hle_##name(Kernel&, X64Interpreter& c) { const T x = fparg<T>(c, 0), y = fparg<T>(c, 1); return fpret<T>(c, expr); }

UNARY(sin, double, std::sin(x))
UNARY(cos, double, std::cos(x))
UNARY(tan, double, std::tan(x))
UNARY(asin, double, std::asin(x))
UNARY(acos, double, std::acos(x))
UNARY(atan, double, std::atan(x))
UNARY(exp, double, std::exp(x))
UNARY(exp2, double, std::exp2(x))
UNARY(log, double, std::log(x))
UNARY(log2, double, std::log2(x))
UNARY(log10, double, std::log10(x))
UNARY(sqrt, double, std::sqrt(x))
UNARY(ceil, double, std::ceil(x))
UNARY(floor, double, std::floor(x))
UNARY(round, double, std::round(x))
UNARY(trunc, double, std::trunc(x))
UNARY(cbrt, double, std::cbrt(x))
UNARY(sinh, double, std::sinh(x))
UNARY(cosh, double, std::cosh(x))
UNARY(tanh, double, std::tanh(x))
BINARY(pow, double, std::pow(x, y))
BINARY(atan2, double, std::atan2(x, y))
BINARY(fmod, double, std::fmod(x, y))
BINARY(hypot, double, std::hypot(x, y))
BINARY(remainder, double, std::remainder(x, y))
BINARY(nextafter, double, std::nextafter(x, y))

UNARY(sinf, float, std::sin(x))
UNARY(cosf, float, std::cos(x))
UNARY(tanf, float, std::tan(x))
UNARY(asinf, float, std::asin(x))
UNARY(acosf, float, std::acos(x))
UNARY(atanf, float, std::atan(x))
UNARY(expf, float, std::exp(x))
UNARY(exp2f, float, std::exp2(x))
UNARY(logf, float, std::log(x))
UNARY(log2f, float, std::log2(x))
UNARY(log10f, float, std::log10(x))
UNARY(sqrtf, float, std::sqrt(x))
UNARY(ceilf, float, std::ceil(x))
UNARY(floorf, float, std::floor(x))
UNARY(roundf, float, std::round(x))
UNARY(truncf, float, std::trunc(x))
UNARY(cbrtf, float, std::cbrt(x))
UNARY(sinhf, float, std::sinh(x))
UNARY(coshf, float, std::cosh(x))
UNARY(tanhf, float, std::tanh(x))
UNARY(erff, float, std::erf(x))
BINARY(powf, float, std::pow(x, y))
BINARY(atan2f, float, std::atan2(x, y))
BINARY(fmodf, float, std::fmod(x, y))
BINARY(hypotf, float, std::hypot(x, y))
BINARY(remainderf, float, std::remainder(x, y))
BINARY(nextafterf, float, std::nextafter(x, y))

// nexttowardf(float, long double): long double is double on Windows x64
uint64_t hle_nexttowardf(Kernel&, X64Interpreter& c) {
  return fpret<float>(c, std::nextafter(fparg<float>(c, 0), static_cast<float>(fparg<double>(c, 1))));
}
uint64_t hle_lroundf(Kernel&, X64Interpreter& c) { return static_cast<uint32_t>(std::lround(fparg<float>(c, 0))); }
uint64_t hle_lround(Kernel&, X64Interpreter& c) { return static_cast<uint32_t>(std::lround(fparg<double>(c, 0))); }

// modf(x, &integral) / modff
uint64_t hle_modf(Kernel& k, X64Interpreter& c) {
  double ip;
  const double frac = std::modf(fparg<double>(c, 0), &ip);
  if (gpr(c, 1)) k.memory().write<double>(gpr(c, 1), ip);
  return fpret<double>(c, frac);
}
uint64_t hle_modff(Kernel& k, X64Interpreter& c) {
  float ip;
  const float frac = std::modf(fparg<float>(c, 0), &ip);
  if (gpr(c, 1)) k.memory().write<float>(gpr(c, 1), ip);
  return fpret<float>(c, frac);
}

// _dtest / _fdtest(pointer): _DENORM -2, _FINITE -1, 0 zero, _INFCODE 1, _NANCODE 2
template <class T>
uint64_t classify(T x) {
  switch (std::fpclassify(x)) {
    case FP_NAN: return 2;
    case FP_INFINITE: return 1;
    case FP_ZERO: return 0;
    case FP_SUBNORMAL: return static_cast<uint16_t>(-2);
    default: return static_cast<uint16_t>(-1);
  }
}
uint64_t hle_dtest(Kernel& k, X64Interpreter& c) { return classify(k.memory().read<double>(gpr(c, 0))); }
uint64_t hle_fdtest(Kernel& k, X64Interpreter& c) { return classify(k.memory().read<float>(gpr(c, 0))); }
uint64_t hle_fdsign(Kernel&, X64Interpreter& c) { return std::signbit(fparg<float>(c, 0)) ? 0x8000 : 0; }
uint64_t hle_dsign(Kernel&, X64Interpreter& c) { return std::signbit(fparg<double>(c, 0)) ? 0x8000 : 0; }

// _time64(&t)
uint64_t hle_time64(Kernel& k, X64Interpreter& c) {
  const int64_t t = static_cast<int64_t>(std::time(nullptr));
  if (gpr(c, 0)) k.memory().write<int64_t>(gpr(c, 0), t);
  return static_cast<uint64_t>(t);
}

// _strnicmp(a, b, n) / _stricmp(a, b)
int icmp(Kernel& k, uint64_t a, uint64_t b, uint64_t n) {
  for (uint64_t i = 0; i < n; ++i) {
    const int x = std::tolower(k.memory().read<uint8_t>(a + i)), y = std::tolower(k.memory().read<uint8_t>(b + i));
    if (x != y) return x < y ? -1 : 1;
    if (!x) return 0;
  }
  return 0;
}
uint64_t hle_strnicmp(Kernel& k, X64Interpreter& c) {
  return static_cast<uint64_t>(static_cast<int64_t>(icmp(k, gpr(c, 0), gpr(c, 1), gpr(c, 2))));
}
uint64_t hle_stricmp(Kernel& k, X64Interpreter& c) {
  return static_cast<uint64_t>(static_cast<int64_t>(icmp(k, gpr(c, 0), gpr(c, 1), ~0ull)));
}

}  // namespace

void register_crt_math_hle(std::unordered_map<std::string, HleFn>& t) {
#define REG(n) t[#n] = hle_##n
  REG(sin); REG(cos); REG(tan); REG(asin); REG(acos); REG(atan); REG(exp); REG(exp2); REG(log); REG(log2);
  REG(log10); REG(sqrt); REG(ceil); REG(floor); REG(round); REG(trunc); REG(cbrt); REG(sinh); REG(cosh); REG(tanh);
  REG(pow); REG(atan2); REG(fmod); REG(hypot); REG(remainder); REG(nextafter);
  REG(sinf); REG(cosf); REG(tanf); REG(asinf); REG(acosf); REG(atanf); REG(expf); REG(exp2f); REG(logf); REG(log2f);
  REG(log10f); REG(sqrtf); REG(ceilf); REG(floorf); REG(roundf); REG(truncf); REG(cbrtf); REG(sinhf); REG(coshf);
  REG(tanhf); REG(erff); REG(powf); REG(atan2f); REG(fmodf); REG(hypotf); REG(remainderf); REG(nextafterf);
  REG(nexttowardf); REG(lroundf); REG(lround); REG(modf); REG(modff);
#undef REG
  t["_dtest"] = hle_dtest;
  t["_fdtest"] = hle_fdtest;
  t["_fdsign"] = hle_fdsign;
  t["_dsign"] = hle_dsign;
  t["_time64"] = hle_time64;
  t["_strnicmp"] = hle_strnicmp;
  t["_stricmp"] = hle_stricmp;
}

}  // namespace sable
