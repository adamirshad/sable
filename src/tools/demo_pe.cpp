// SPDX-License-Identifier: GPL-3.0-or-later
#include "tools/demo_pe.h"

#include <cstring>
#include <map>

namespace sable {
namespace {

constexpr uint64_t kImageBase = 0x140000000;
constexpr uint32_t kTextRva = 0x1000;
constexpr uint32_t kIdataRva = 0x2000;
constexpr uint32_t kFileAlign = 0x200;
constexpr uint32_t kSectAlign = 0x1000;

uint32_t align_up(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

struct Buf {
  std::vector<uint8_t> b;
  void ensure(size_t n) {
    if (b.size() < n) b.resize(n, 0);
  }
  template <class T>
  void put(size_t off, T v) {
    ensure(off + sizeof v);
    std::memcpy(b.data() + off, &v, sizeof v);
  }
  void put_str(size_t off, const std::string& s) {
    ensure(off + s.size() + 1);
    std::memcpy(b.data() + off, s.data(), s.size());
    b[off + s.size()] = 0;
  }
};

struct ImportDll {
  std::string dll;
  std::vector<std::string> funcs;
};

}  // namespace

std::vector<uint8_t> build_demo_pe(const std::string& message, int exit_code) {
  const std::vector<ImportDll> dlls = {
      {"KERNEL32.dll", {"OutputDebugStringA", "ExitProcess"}},
      // A real GDK entry point that Sable doesn't implement yet: shows up as
      // [todo] in the compatibility report.
      {"xgameruntime.dll", {"XGameRuntimeInitialize"}},
  };

  // ---- .idata: descriptors, lookup tables, IAT, names, message string
  Buf id;
  size_t off = (dlls.size() + 1) * 20;
  std::vector<size_t> ilt(dlls.size()), iat(dlls.size());
  for (size_t d = 0; d < dlls.size(); ++d) {
    off = (off + 7) & ~size_t(7);
    ilt[d] = off;
    off += (dlls[d].funcs.size() + 1) * 8;
    iat[d] = off;
    off += (dlls[d].funcs.size() + 1) * 8;
  }
  std::map<std::string, uint32_t> iat_rva;
  for (size_t d = 0; d < dlls.size(); ++d) {
    size_t name_off = off;
    id.put_str(name_off, dlls[d].dll);
    off += dlls[d].dll.size() + 1;
    for (size_t f = 0; f < dlls[d].funcs.size(); ++f) {
      off = (off + 1) & ~size_t(1);
      const uint64_t hint_rva = kIdataRva + off;
      id.put<uint16_t>(off, 0);
      id.put_str(off + 2, dlls[d].funcs[f]);
      off += 2 + dlls[d].funcs[f].size() + 1;
      id.put<uint64_t>(ilt[d] + f * 8, hint_rva);
      id.put<uint64_t>(iat[d] + f * 8, hint_rva);
      iat_rva[dlls[d].funcs[f]] = static_cast<uint32_t>(kIdataRva + iat[d] + f * 8);
    }
    const size_t desc = d * 20;
    id.put<uint32_t>(desc + 0, static_cast<uint32_t>(kIdataRva + ilt[d]));
    id.put<uint32_t>(desc + 12, static_cast<uint32_t>(kIdataRva + name_off));
    id.put<uint32_t>(desc + 16, static_cast<uint32_t>(kIdataRva + iat[d]));
  }
  const uint32_t msg_rva = static_cast<uint32_t>(kIdataRva + off);
  id.put_str(off, message);
  off += message.size() + 1;
  id.ensure(off);
  const uint32_t idata_size = static_cast<uint32_t>(id.b.size());

  // ---- .text
  std::vector<uint8_t> c;
  auto emit = [&](std::initializer_list<uint8_t> bytes) { c.insert(c.end(), bytes); };
  auto rel32_to = [&](uint32_t target_rva) {  // call after the opcode bytes; 4 bytes follow
    int32_t rel = static_cast<int32_t>(target_rva - (kTextRva + c.size() + 4));
    for (int k = 0; k < 4; ++k) c.push_back(static_cast<uint8_t>(rel >> (k * 8)));
  };
  emit({0x48, 0x83, 0xEC, 0x28});  // sub rsp, 0x28  (shadow space + alignment)
  emit({0x48, 0x8D, 0x0D});        // lea rcx, [rip+msg]
  rel32_to(msg_rva);
  emit({0xFF, 0x15});  // call [rip+OutputDebugStringA]
  rel32_to(iat_rva["OutputDebugStringA"]);
  emit({0x31, 0xC9});  // xor ecx, ecx
  emit({0xFF, 0x15});  // call [rip+XGameRuntimeInitialize]
  rel32_to(iat_rva["XGameRuntimeInitialize"]);
  // Compute 1+2+...+10 in eax to exercise the ALU/branches; exit code = arg + (eax - 55).
  emit({0x31, 0xC0});                          // xor eax, eax
  emit({0xB9, 0x0A, 0x00, 0x00, 0x00});        // mov ecx, 10
  emit({0x01, 0xC8});                          // add eax, ecx
  emit({0xFF, 0xC9});                          // dec ecx
  emit({0x75, 0xFA});                          // jnz -6
  emit({0x83, 0xE8, 0x37});                    // sub eax, 55
  emit({0x8D, 0x88});                          // lea ecx, [rax + exit_code]
  for (int k = 0; k < 4; ++k) c.push_back(static_cast<uint8_t>(exit_code >> (k * 8)));
  emit({0xFF, 0x15});  // call [rip+ExitProcess]
  rel32_to(iat_rva["ExitProcess"]);
  emit({0xF4});  // hlt (never reached)
  const uint32_t text_size = static_cast<uint32_t>(c.size());

  // ---- headers + layout
  const uint32_t hdr_size = kFileAlign;
  const uint32_t text_raw = hdr_size, text_raw_size = align_up(text_size, kFileAlign);
  const uint32_t idata_raw = text_raw + text_raw_size, idata_raw_size = align_up(idata_size, kFileAlign);
  const uint32_t size_of_image = kIdataRva + align_up(idata_size, kSectAlign);

  Buf f;
  f.ensure(idata_raw + idata_raw_size);
  f.put<uint16_t>(0, 0x5A4D);  // "MZ"
  f.put<uint32_t>(0x3C, 0x40);
  f.put<uint32_t>(0x40, 0x00004550);  // "PE\0\0"
  const size_t coff = 0x44;
  f.put<uint16_t>(coff + 0, 0x8664);
  f.put<uint16_t>(coff + 2, 2);      // sections
  f.put<uint16_t>(coff + 16, 0xF0);  // SizeOfOptionalHeader
  f.put<uint16_t>(coff + 18, 0x22);  // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
  const size_t opt = coff + 20;
  f.put<uint16_t>(opt + 0, 0x20B);
  f.put<uint32_t>(opt + 4, text_raw_size);
  f.put<uint32_t>(opt + 16, kTextRva);
  f.put<uint32_t>(opt + 20, kTextRva);
  f.put<uint64_t>(opt + 24, kImageBase);
  f.put<uint32_t>(opt + 32, kSectAlign);
  f.put<uint32_t>(opt + 36, kFileAlign);
  f.put<uint16_t>(opt + 40, 6);
  f.put<uint16_t>(opt + 48, 6);
  f.put<uint32_t>(opt + 56, size_of_image);
  f.put<uint32_t>(opt + 60, hdr_size);
  f.put<uint16_t>(opt + 68, 3);  // console subsystem
  f.put<uint64_t>(opt + 72, 0x100000);
  f.put<uint64_t>(opt + 80, 0x1000);
  f.put<uint64_t>(opt + 88, 0x100000);
  f.put<uint64_t>(opt + 96, 0x1000);
  f.put<uint32_t>(opt + 108, 16);
  f.put<uint32_t>(opt + 112 + 8, kIdataRva);                                  // import dir
  f.put<uint32_t>(opt + 112 + 12, static_cast<uint32_t>((dlls.size() + 1) * 20));

  auto section = [&](size_t sh, const char* name, uint32_t vsize, uint32_t va, uint32_t rsize,
                     uint32_t roff, uint32_t ch) {
    f.ensure(sh + 40);
    std::memcpy(f.b.data() + sh, name, std::strlen(name));
    f.put<uint32_t>(sh + 8, vsize);
    f.put<uint32_t>(sh + 12, va);
    f.put<uint32_t>(sh + 16, rsize);
    f.put<uint32_t>(sh + 20, roff);
    f.put<uint32_t>(sh + 36, ch);
  };
  const size_t sh0 = opt + 0xF0;
  section(sh0, ".text", text_size, kTextRva, text_raw_size, text_raw, 0x60000020);
  section(sh0 + 40, ".idata", idata_size, kIdataRva, idata_raw_size, idata_raw, 0xC0000040);

  std::memcpy(f.b.data() + text_raw, c.data(), c.size());
  std::memcpy(f.b.data() + idata_raw, id.b.data(), id.b.size());
  return f.b;
}

}  // namespace sable
