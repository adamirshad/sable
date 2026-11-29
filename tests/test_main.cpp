// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal self-contained test runner (no external dependencies).
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "core/memory.h"
#include "core/runtime.h"
#include "cpu/x64_interpreter.h"
#include "loader/pe.h"
#include "tools/demo_pe.h"

using namespace sable;

static int g_failures = 0;
#define CHECK(cond)                                                     \
  do {                                                                  \
    if (!(cond)) {                                                      \
      std::printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      ++g_failures;                                                     \
    }                                                                   \
  } while (0)

static std::vector<std::pair<const char*, std::function<void()>>>& registry() {
  static std::vector<std::pair<const char*, std::function<void()>>> r;
  return r;
}
struct Reg_ {
  Reg_(const char* n, std::function<void()> f) { registry().emplace_back(n, std::move(f)); }
};
#define TEST(name)                         \
  static void name();                      \
  static Reg_ reg_##name(#name, name);     \
  static void name()

// Runs raw machine code at 0x10000 until hlt/fault.
struct Guest {
  static constexpr uint64_t kCode = 0x10000;
  Memory mem;
  X64Interpreter cpu{mem};
  explicit Guest(const std::vector<uint8_t>& code) {
    mem.map(kCode, 0x1000);
    mem.write(kCode, code.data(), code.size());
    mem.map(0x80000, 0x10000);  // stack
    cpu.state().gpr[RSP] = 0x8FF00;
    cpu.state().rip = kCode;
  }
  StepResult run(int max = 10000) {
    StepResult r = StepResult::Ok;
    for (int k = 0; k < max && r == StepResult::Ok; ++k) r = cpu.step();
    if (r == StepResult::Fault) std::printf("    cpu fault: %s\n", cpu.last_error().c_str());
    return r;
  }
  uint64_t& reg(int r) { return cpu.state().gpr[r]; }
};

TEST(memory_cross_page) {
  Memory m;
  m.map(0x1FFC, 8);
  m.write<uint64_t>(0x1FFC, 0x1122334455667788ull);
  CHECK(m.read<uint64_t>(0x1FFC) == 0x1122334455667788ull);
  CHECK(m.mapped_pages() == 2);
  bool faulted = false;
  try { m.read<uint8_t>(0x5000); } catch (const MemoryFault&) { faulted = true; }
  CHECK(faulted);
}

TEST(cpu_loop_sum) {
  Guest g({0x48, 0x31, 0xC0,                 // xor rax, rax
           0xB9, 0x0A, 0x00, 0x00, 0x00,     // mov ecx, 10
           0x48, 0x01, 0xC8,                 // add rax, rcx
           0xFF, 0xC9,                       // dec ecx
           0x75, 0xF9,                       // jnz -7
           0xF4});
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == 55);
  CHECK(g.reg(RCX) == 0);
}

TEST(cpu_call_ret_push_pop) {
  Guest g({0x6A, 0x05,                        // push 5
           0x58,                              // pop rax
           0xE8, 0x02, 0x00, 0x00, 0x00,      // call +2
           0xF4,                              // hlt
           0x90,
           0x48, 0x83, 0xC0, 0x07,            // add rax, 7
           0xC3});                            // ret
  uint64_t sp = g.reg(RSP);
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == 12);
  CHECK(g.reg(RSP) == sp);
}

TEST(cpu_rip_relative) {
  Guest g({0x48, 0x8D, 0x05, 0x09, 0x00, 0x00, 0x00,  // lea rax, [rip+9]
           0x48, 0x8B, 0x1D, 0x02, 0x00, 0x00, 0x00,  // mov rbx, [rip+2]
           0xF4, 0x90,
           0xEF, 0xBE, 0xAD, 0xDE, 0, 0, 0, 0});
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == Guest::kCode + 16);
  CHECK(g.reg(RBX) == 0xDEADBEEF);
}

TEST(cpu_imul_div) {
  Guest g({0xB8, 0x07, 0, 0, 0,          // mov eax, 7
           0xBB, 0x06, 0, 0, 0,          // mov ebx, 6
           0x48, 0x0F, 0xAF, 0xC3,       // imul rax, rbx
           0x31, 0xD2,                   // xor edx, edx
           0xB9, 0x05, 0, 0, 0,          // mov ecx, 5
           0x48, 0xF7, 0xF1,             // div rcx
           0xF4});
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == 8);
  CHECK(g.reg(RDX) == 2);
}

TEST(cpu_movzx_shift_setcc_cmov) {
  Guest g({0xB8, 0xFF, 0, 0, 0,                    // mov eax, 0xFF
           0x0F, 0xB6, 0xD8,                       // movzx ebx, al
           0x48, 0xC1, 0xE3, 0x04,                 // shl rbx, 4
           0x48, 0x83, 0xFB, 0x10,                 // cmp rbx, 16
           0x0F, 0x97, 0xC1,                       // seta cl
           0x48, 0xC7, 0xC2, 0xFF, 0xFF, 0xFF, 0xFF,  // mov rdx, -1
           0x48, 0xC1, 0xFA, 0x3F,                 // sar rdx, 63
           0x48, 0x0F, 0x44, 0xD3,                 // cmove rdx, rbx (ZF=0: no move)
           0xF4});
  g.reg(RCX) = 0;
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RBX) == 0xFF0);
  CHECK((g.reg(RCX) & 0xFF) == 1);
  CHECK(g.reg(RDX) == ~0ull);
}

TEST(cpu_rep_stosb_and_high_byte_regs) {
  const uint64_t dst = 0x80100;
  std::vector<uint8_t> code = {0x48, 0xBF};  // mov rdi, imm64
  for (int k = 0; k < 8; ++k) code.push_back(static_cast<uint8_t>(dst >> (k * 8)));
  code.insert(code.end(), {0xB0, 0xAB,              // mov al, 0xAB
                           0xB4, 0x12,              // mov ah, 0x12
                           0xB9, 0x10, 0, 0, 0,     // mov ecx, 16
                           0xF3, 0xAA,              // rep stosb
                           0xF4});
  Guest g(code);
  CHECK(g.run() == StepResult::Halt);
  bool all = true;
  for (int k = 0; k < 16; ++k) all &= g.mem.read<uint8_t>(dst + k) == 0xAB;
  CHECK(all);
  CHECK(g.mem.read<uint8_t>(dst + 16) == 0);
  CHECK(g.reg(RCX) == 0);
  CHECK(g.reg(RDI) == dst + 16);
  CHECK(((g.reg(RAX) >> 8) & 0xFF) == 0x12);
}

TEST(cpu_flags_signed_compare) {
  Guest g({0x48, 0xC7, 0xC0, 0xFB, 0xFF, 0xFF, 0xFF,  // mov rax, -5
           0x48, 0x83, 0xF8, 0x03,                    // cmp rax, 3
           0x0F, 0x9C, 0xC3,                          // setl bl   (signed: -5 < 3)
           0x0F, 0x92, 0xC7,                          // setb bh   (unsigned: huge > 3 -> 0)
           0xF4});
  g.reg(RBX) = 0;
  CHECK(g.run() == StepResult::Halt);
  CHECK((g.reg(RBX) & 0xFF) == 1);
  CHECK(((g.reg(RBX) >> 8) & 0xFF) == 0);
}

TEST(cpu_unimplemented_opcode_faults_cleanly) {
  Guest g({0x0F, 0x0B});  // ud2
  CHECK(g.run() == StepResult::Fault);
  CHECK(g.cpu.state().rip == Guest::kCode);
  CHECK(g.cpu.last_error().find("ud2") != std::string::npos);
}

TEST(pe_parse_demo) {
  auto file = build_demo_pe("hi", 0);
  CHECK(looks_like_pe(file));
  PeImage img = parse_pe(file);
  CHECK(img.machine == kMachineAmd64);
  CHECK(img.image_base == 0x140000000ull);
  CHECK(img.sections.size() == 2);
  CHECK(img.imports.size() == 3);
  CHECK(img.imports[0].dll == "KERNEL32.dll");
  CHECK(img.imports[0].name == "OutputDebugStringA");
  CHECK(img.imports[2].name == "XGameRuntimeInitialize");
}

TEST(pe_rejects_garbage) {
  std::vector<uint8_t> junk(64, 0x41);
  junk[0] = 'M';
  junk[1] = 'Z';
  junk[0x3C] = 0xF0;  // e_lfanew past end
  bool threw = false;
  try { parse_pe(junk); } catch (const LoaderError&) { threw = true; }
  CHECK(threw);
}

TEST(runtime_end_to_end_demo) {
  Runtime rt;
  rt.load_image(build_demo_pe("hello from guest", 42));
  RunResult r = rt.run({});
  CHECK(r.last != StepResult::Fault);
  if (r.last == StepResult::Fault) std::printf("    %s\n", r.error.c_str());
  CHECK(r.exited);
  CHECK(r.exit_code == 42);
  CHECK(rt.kernel().debug_output().size() == 1);
  CHECK(!rt.kernel().debug_output().empty() && rt.kernel().debug_output()[0] == "hello from guest");
}

int main() {
  int failed_tests = 0;
  for (auto& [name, fn] : registry()) {
    int before = g_failures;
    try {
      fn();
    } catch (const std::exception& e) {
      std::printf("    exception: %s\n", e.what());
      ++g_failures;
    }
    bool ok = g_failures == before;
    if (!ok) ++failed_tests;
    std::printf("%s %s\n", ok ? "[pass]" : "[FAIL]", name);
  }
  std::printf("\n%zu tests, %d failed\n", registry().size(), failed_tests);
  return failed_tests ? 1 : 0;
}
