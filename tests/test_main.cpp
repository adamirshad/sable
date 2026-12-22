// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal self-contained test runner (no external dependencies).
#include <cstdio>
#include <unistd.h>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "core/memory.h"
#include "core/runtime.h"
#include "cpu/x64_interpreter.h"
#include "loader/pe.h"
#include "tools/demo_pe.h"
#include "tools/pe_builder.h"
#include "core/module_loader.h"
#include "kernel/guest_heap.h"

#include <filesystem>
#include <fstream>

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

  // SIMD helpers
  static constexpr uint64_t kData = kCode + 0x100;  // scratch data on the code page
  template <class T> T lane(int r, int k) {
    T v;
    std::memcpy(&v, cpu.state().ymm[r].b + k * sizeof(T), sizeof(T));
    return v;
  }
  template <class T> void set_lane(int r, int k, T v) {
    std::memcpy(cpu.state().ymm[r].b + k * sizeof(T), &v, sizeof(T));
  }
  template <class T> void poke(uint64_t off, std::initializer_list<T> vals) {
    for (T v : vals) {
      mem.write<T>(kData + off, v);
      off += sizeof(T);
    }
  }
  template <class T> T peek(uint64_t off) { return mem.read<T>(kData + off); }
};

// mov rax, Guest::kData
static std::vector<uint8_t> mov_rax_data() {
  std::vector<uint8_t> c = {0x48, 0xB8};
  for (int k = 0; k < 8; ++k) c.push_back(static_cast<uint8_t>(Guest::kData >> (k * 8)));
  return c;
}
static std::vector<uint8_t> cat(std::vector<uint8_t> a, std::initializer_list<uint8_t> b) {
  a.insert(a.end(), b);
  return a;
}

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

TEST(cpu_8_16_bit_mul_div) {
  Guest g({0xB0, 0xC8,              // mov al, 200
           0xB3, 0x03,              // mov bl, 3
           0xF6, 0xE3,              // mul bl            ax = 600
           0x66, 0x89, 0xC6,        // mov si, ax
           0xB2, 0x07,              // mov dl, 7
           0xF6, 0xF2,              // div dl            600/7: al=85, ah=5
           0x66, 0xB8, 0xF6, 0xFF,  // mov ax, -10
           0x66, 0x99,              // cwd
           0x66, 0xB9, 0x03, 0x00,  // mov cx, 3
           0x66, 0xF7, 0xF9,        // idiv cx           ax=-3, dx=-1
           0xF4});
  CHECK(g.run() == StepResult::Halt);
  CHECK((g.reg(RSI) & 0xFFFF) == 600);
  CHECK((g.reg(RAX) & 0xFFFF) == 0xFFFD);
  CHECK((g.reg(RDX) & 0xFFFF) == 0xFFFF);
}

TEST(cpu_bit_test_family) {
  Guest g({0x0F, 0xBA, 0xE7, 0x14,        // bt edi, 20   (seen in real game startup)
           0x0F, 0x92, 0xC0,              // setc al
           0x0F, 0xBA, 0xEB, 0x03,        // bts ebx, 3
           0x0F, 0xBA, 0xF1, 0x00,        // btr ecx, 0
           0x48, 0x0F, 0xA3, 0x16,        // bt [rsi], rdx  (bit 35 -> byte 4, bit 3)
           0x0F, 0x92, 0xC4,              // setc ah
           0xF4});
  g.reg(RDI) = 1u << 20;
  g.reg(RAX) = 0;
  g.reg(RBX) = 0;
  g.reg(RCX) = 0xFF;
  g.reg(RDX) = 35;
  g.reg(RSI) = Guest::kData;
  g.poke<uint8_t>(4, {0x08});
  CHECK(g.run() == StepResult::Halt);
  CHECK((g.reg(RAX) & 0xFF) == 1);
  CHECK(g.reg(RBX) == 8);
  CHECK(g.reg(RCX) == 0xFE);
  CHECK(((g.reg(RAX) >> 8) & 0xFF) == 1);
}

TEST(cpu_bit_scan_count_bswap) {
  Guest g({0x48, 0x0F, 0xBC, 0xC3,        // bsf rax, rbx
           0x48, 0x0F, 0xBD, 0xCB,        // bsr rcx, rbx
           0xF3, 0x48, 0x0F, 0xBC, 0xD6,  // tzcnt rdx, rsi  (rsi = 0)
           0xF3, 0x0F, 0xBD, 0xFB,        // lzcnt edi, ebx
           0xF3, 0x48, 0x0F, 0xB8, 0xEB,  // popcnt rbp, rbx
           0x49, 0x0F, 0xC8,              // bswap r8
           0xF4});
  g.reg(RBX) = 0x00F0000000000100ull;
  g.reg(RSI) = 0;
  g.reg(R8) = 0x0102030405060708ull;
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == 8);
  CHECK(g.reg(RCX) == 55);
  CHECK(g.reg(RDX) == 64);
  CHECK(g.reg(RDI) == 23);
  CHECK(g.reg(RBP) == 5);
  CHECK(g.reg(R8) == 0x0807060504030201ull);
}

TEST(cpu_atomics_cmpxchg_xadd_16b) {
  Guest g({0xF0, 0x48, 0x0F, 0xB1, 0x0E,        // lock cmpxchg [rsi], rcx
           0x40, 0x0F, 0x94, 0xC7,              // setz dil
           0xF0, 0x48, 0x0F, 0xC1, 0x56, 0x08,  // lock xadd [rsi+8], rdx
           0xF0, 0x48, 0x0F, 0xC7, 0x4E, 0x10,  // lock cmpxchg16b [rsi+16]
           0xF4});
  g.reg(RSI) = Guest::kData;
  g.reg(RAX) = 5;
  g.reg(RCX) = 9;
  g.reg(RDX) = 1;
  g.reg(RBX) = 0x11;
  g.reg(RDI) = 0;
  g.poke<uint64_t>(0, {5, 100, 5, 100});
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.peek<uint64_t>(0) == 9);
  CHECK((g.reg(RDI) & 0xFF) == 1);
  CHECK(g.peek<uint64_t>(8) == 101);
  CHECK(g.reg(RDX) == 100);
  CHECK(g.peek<uint64_t>(16) == 0x11);
  CHECK(g.peek<uint64_t>(24) == 9);
}

TEST(cpu_double_shifts_and_rcl) {
  Guest g({0x48, 0x0F, 0xA4, 0xD8, 0x04,  // shld rax, rbx, 4
           0x48, 0x0F, 0xAD, 0xD6,        // shrd rsi, rdx, cl
           0xF9,                          // stc
           0x48, 0xD1, 0xD7,              // rcl rdi, 1
           0xF4});
  g.reg(RAX) = 1;
  g.reg(RBX) = 0xF000000000000000ull;
  g.reg(RSI) = 0xFF;
  g.reg(RDX) = 0xAB;
  g.reg(RCX) = 8;
  g.reg(RDI) = 0x8000000000000000ull;
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == 0x1F);
  CHECK(g.reg(RSI) == 0xAB00000000000000ull);
  CHECK(g.reg(RDI) == 1);
  CHECK((g.cpu.state().rflags & 1) == 1);
}

TEST(cpu_repne_scasb_strlen) {
  Guest g({0x48, 0x31, 0xC0,                          // xor rax, rax
           0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF,  // mov rcx, -1
           0xF2, 0xAE,                                // repne scasb
           0x48, 0xF7, 0xD1,                          // not rcx
           0x48, 0xFF, 0xC9,                          // dec rcx
           0xF4});
  g.reg(RDI) = Guest::kData;
  g.poke<uint8_t>(0, {'h', 'e', 'l', 'l', 'o', 0});
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RCX) == 5);
}

// A game in one folder, its DLL in a separate "system libraries" folder.
// Both prefer the same base address, so the DLL must be relocated; its
// exported function pointer table only works if relocation is correct.
TEST(loader_two_folders_dll_exports_relocation_dllmain) {
  namespace fs = std::filesystem;
  const fs::path root = fs::temp_directory_path() / ("sable_test_" + std::to_string(::getpid()));
  fs::remove_all(root);
  fs::create_directories(root / "game");
  fs::create_directories(root / "system");

  // ---- testlib.dll
  PeBuilder dll("testlib.dll", 0x140000000, true);
  dll.finish_imports();
  const uint32_t flag = dll.add_zeros(4, 4);
  const uint32_t add_ten = dll.here();
  dll.emit({0x48, 0x8D, 0x41, 0x0A, 0xC3});  // lea rax, [rcx+10]; ret
  const uint32_t fnptr = dll.add_code_pointer(add_ten);
  const uint32_t call_via_ptr = dll.here();
  dll.emit({0x48, 0x8B, 0x05});              // mov rax, [rip+fnptr]
  dll.rel32(fnptr);
  dll.emit({0xB9, 0x05, 0x00, 0x00, 0x00,    // mov ecx, 5
            0xFF, 0xE0});                    // jmp rax
  const uint32_t get_flag = dll.here();
  dll.emit({0x8B, 0x05});                    // mov eax, [rip+flag]
  dll.rel32(flag);
  dll.emit({0xC3});
  dll.set_entry(dll.here());                 // DllMain
  dll.emit({0xC7, 0x05});                    // mov dword [rip+flag], 1
  dll.rel32(flag, 4);
  dll.emit32(1);
  dll.emit({0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3});  // mov eax, 1; ret
  dll.add_export("AddTen", add_ten);
  dll.add_export("CallViaPtr", call_via_ptr);
  dll.add_export("GetFlag", get_flag);

  // ---- game.exe
  PeBuilder exe("game.exe", 0x140000000, false);
  exe.add_import("testlib.dll", "AddTen");
  exe.add_import("testlib.dll", "CallViaPtr");
  exe.add_import("testlib.dll", "GetFlag");
  exe.add_import("KERNEL32.dll", "ExitProcess");
  exe.finish_imports();
  exe.set_entry(exe.here());
  exe.emit({0x48, 0x83, 0xEC, 0x28, 0xB9, 0x20, 0x00, 0x00, 0x00});  // sub rsp,0x28; mov ecx,32
  exe.emit({0xFF, 0x15});
  exe.rel32(exe.iat("AddTen"));                                      // 42
  exe.emit({0x48, 0x89, 0xC3, 0xFF, 0x15});                          // mov rbx, rax
  exe.rel32(exe.iat("CallViaPtr"));                                  // 15
  exe.emit({0x48, 0x01, 0xC3, 0xFF, 0x15});                          // add rbx, rax
  exe.rel32(exe.iat("GetFlag"));                                     // 1 (set by DllMain)
  exe.emit({0x48, 0x01, 0xC3, 0x89, 0xD9, 0xFF, 0x15});              // add rbx, rax; mov ecx, ebx
  exe.rel32(exe.iat("ExitProcess"));
  exe.emit({0xF4});

  auto write = [](const fs::path& p, const std::vector<uint8_t>& b) {
    std::ofstream(p, std::ios::binary).write(reinterpret_cast<const char*>(b.data()), b.size());
  };
  write(root / "system" / "TestLib.dll", dll.build());  // different case on purpose
  write(root / "game" / "game.exe", exe.build());

  Runtime rt;
  rt.set_system_libs(root / "system");
  rt.load_executable(root / "game" / "game.exe");
  RunResult r = rt.run({});
  if (r.last == StepResult::Fault) std::printf("    %s\n", r.error.c_str());
  CHECK(r.exited);
  CHECK(r.exit_code == 58);
  CHECK(rt.loader().native_imports() == 3);
  CHECK(rt.loader().modules().size() == 2);
  if (rt.loader().modules().size() == 2) CHECK(rt.loader().modules()[1]->base != 0x140000000ull);
  // G:\ is the game folder for file checks.
  CHECK(rt.kernel().host.host_path("G:\\game.exe") == (root / "game" / "game.exe").string());
  CHECK(rt.kernel().host.host_path("C:\\Windows\\x.dll").empty());
  CHECK(rt.kernel().host.host_path("G:\\..\\system\\TestLib.dll").empty());

  // Without the system folder the DLL isn't found: imports fall back to stubs.
  Runtime rt2;
  rt2.load_executable(root / "game" / "game.exe");
  CHECK(rt2.loader().native_imports() == 0);
  fs::remove_all(root);
}

// Mimics MSVC C runtime start-up plus common kernel32 calls. Each step adds to
// EBX; the exit code is the total, so a wrong step shows up as a wrong number.
TEST(hle_crt_startup_heap_tls_modules) {
  PeBuilder b("crt.exe", 0x140000000, false);
  for (const char* f : {"_initterm", "_initterm_e", "__p___argc", "exit"}) b.add_import("api-ms-win-crt-runtime-l1-1-0.dll", f);
  for (const char* f : {"malloc", "free"}) b.add_import("api-ms-win-crt-heap-l1-1-0.dll", f);
  for (const char* f : {"SetLastError", "GetLastError", "TlsAlloc", "TlsSetValue", "TlsGetValue",
                        "InitializeCriticalSectionAndSpinCount", "GetModuleHandleW", "LoadLibraryW", "GetProcAddress"})
    b.add_import("KERNEL32.dll", f);
  b.finish_imports();
  const uint32_t counter = b.add_zeros(4, 4);
  const uint32_t cs = b.add_zeros(40, 8);
  const uint16_t wk32[] = {'k', 'e', 'r', 'n', 'e', 'l', '3', '2', '.', 'd', 'l', 'l', 0};
  const uint32_t k32 = b.add_data(wk32, sizeof wk32, 2);
  const uint32_t fname = b.add_string("GetTickCount64");

  auto inc_counter = [&] {
    const uint32_t at = b.here();
    b.emit({0xFF, 0x05});  // inc dword [rip+counter]
    b.rel32(counter);
    b.emit({0xC3});
    return at;
  };
  const uint32_t init1 = inc_counter(), init2 = inc_counter();
  const uint32_t init_e = b.here();
  b.emit({0x31, 0xC0, 0xC3});  // xor eax, eax; ret
  const uint32_t tbl = b.add_code_pointer(init1);
  b.add_code_pointer(init2);
  const uint32_t etbl = b.add_code_pointer(init_e);

  auto call = [&](const char* fn) {
    b.emit({0xFF, 0x15});
    b.rel32(b.iat(fn));
  };
  b.set_entry(b.here());
  b.emit({0x48, 0x83, 0xEC, 0x28});                  // sub rsp, 0x28
  b.emit({0x48, 0x8D, 0x0D}); b.rel32(tbl);          // lea rcx, [tbl]
  b.emit({0x48, 0x8D, 0x15}); b.rel32(tbl + 16);     // lea rdx, [tbl_end]
  call("_initterm");
  b.emit({0x48, 0x8D, 0x0D}); b.rel32(etbl);
  b.emit({0x48, 0x8D, 0x15}); b.rel32(etbl + 8);
  call("_initterm_e");
  b.emit({0x8B, 0x1D}); b.rel32(counter);            // mov ebx, [counter]          = 2
  call("__p___argc");
  b.emit({0x03, 0x18});                              // add ebx, [rax]   (argc)      = 3
  b.emit({0xB9, 0x40, 0x00, 0x00, 0x00});            // mov ecx, 64
  call("malloc");
  b.emit({0xC7, 0x00, 0x2A, 0x00, 0x00, 0x00});      // mov dword [rax], 42  (heap is writable)
  b.emit({0x48, 0x89, 0xC1});                        // mov rcx, rax
  call("free");
  b.emit({0xB9, 0x05, 0x00, 0x00, 0x00});            // mov ecx, 5
  call("SetLastError");
  call("GetLastError");
  b.emit({0x01, 0xC3});                              // add ebx, eax                 = 8
  call("TlsAlloc");
  b.emit({0x41, 0x89, 0xC4});                        // mov r12d, eax
  b.emit({0x44, 0x89, 0xE1, 0xBA, 0x07, 0x00, 0x00, 0x00});  // mov ecx, r12d; mov edx, 7
  call("TlsSetValue");
  b.emit({0x44, 0x89, 0xE1});
  call("TlsGetValue");
  b.emit({0x01, 0xC3});                              //                              = 15
  b.emit({0x48, 0x8D, 0x0D}); b.rel32(cs);
  b.emit({0xBA, 0x00, 0x04, 0x00, 0x00});
  call("InitializeCriticalSectionAndSpinCount");
  b.emit({0x01, 0xC3});                              //                              = 16
  b.emit({0x31, 0xC9});
  call("GetModuleHandleW");                          // NULL -> our own image base
  b.emit({0x48, 0xB9, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00});  // mov rcx, 0x140000000
  b.emit({0x48, 0x39, 0xC8, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0x01, 0xC3});  // cmp; sete; movzx; add = 17
  b.emit({0x48, 0x8D, 0x0D}); b.rel32(k32);
  call("LoadLibraryW");
  b.emit({0x48, 0x89, 0xC1});
  b.emit({0x48, 0x8D, 0x15}); b.rel32(fname);
  call("GetProcAddress");                            // kernel32!GetTickCount64 (emulated)
  b.emit({0x48, 0x85, 0xC0, 0x0F, 0x95, 0xC0, 0x0F, 0xB6, 0xC0, 0x01, 0xC3});  // test; setne; add = 18
  b.emit({0x89, 0xD9});                              // mov ecx, ebx
  call("exit");
  b.emit({0xF4});

  Runtime rt;
  rt.load_image(b.build(), "crt.exe");
  RunResult r = rt.run({});
  if (r.last == StepResult::Fault) std::printf("    %s\n", r.error.c_str());
  CHECK(r.exited);
  CHECK(r.exit_code == 18);
  CHECK(rt.kernel().missing_imports_called() == 0);
}

// thread_local access as MSVC compiles it: gs:[0x58] -> TLS array, indexed by _tls_index.
TEST(loader_static_tls_and_callbacks) {
  PeBuilder b("tls.exe", 0x140000000, false);
  b.add_import("KERNEL32.dll", "ExitProcess");
  b.finish_imports();
  const uint32_t counter = b.add_zeros(4, 4);
  const uint32_t tls_index = b.add_zeros(4, 4);
  const uint32_t tmpl_value = 21;
  const uint32_t tmpl = b.add_data(&tmpl_value, 4, 8);
  const uint32_t cb = b.here();
  b.emit({0xFF, 0x05});  // TLS callback: inc dword [rip+counter]; ret
  b.rel32(counter);
  b.emit({0xC3});
  const uint32_t cbs = b.add_code_pointer(cb);
  b.add_zeros(8, 8);  // NULL terminator
  b.set_tls(tmpl, 4, 12, tls_index, cbs);

  b.set_entry(b.here());
  b.emit({0x48, 0x83, 0xEC, 0x28});
  b.emit({0x8B, 0x05});                                            // mov eax, [rip+_tls_index]
  b.rel32(tls_index);
  b.emit({0x65, 0x48, 0x8B, 0x0C, 0x25, 0x58, 0x00, 0x00, 0x00});  // mov rcx, gs:[0x58]
  b.emit({0x48, 0x8B, 0x0C, 0xC1});                                // mov rcx, [rcx+rax*8]
  b.emit({0x8B, 0x19});                                            // mov ebx, [rcx]      = 21
  b.emit({0x03, 0x1D});                                            // add ebx, [counter]  = 22
  b.rel32(counter);
  b.emit({0x89, 0xD9, 0xFF, 0x15});                                // mov ecx, ebx; call ExitProcess
  b.rel32(b.iat("ExitProcess"));
  b.emit({0xF4});

  Runtime rt;
  rt.load_image(b.build(), "tls.exe");
  RunResult r = rt.run({});
  if (r.last == StepResult::Fault) std::printf("    %s\n", r.error.c_str());
  CHECK(r.exit_code == 22);
}

// ---- threads

struct ThreadTestBuilder {
  PeBuilder b{"threads.exe", 0x140000000, false};
  explicit ThreadTestBuilder(std::initializer_list<const char*> fns) {
    for (const char* f : fns) b.add_import("KERNEL32.dll", f);
    b.finish_imports();
  }
  void call(const char* fn) {
    b.emit({0xFF, 0x15});
    b.rel32(b.iat(fn));
  }
  void lea_rcx(uint32_t rva) { b.emit({0x48, 0x8D, 0x0D}); b.rel32(rva); }
  void lea_rdx(uint32_t rva) { b.emit({0x48, 0x8D, 0x15}); b.rel32(rva); }
  void jcc8(uint8_t op, uint32_t target) {  // short jump back to an earlier label
    b.emit({op, static_cast<uint8_t>(static_cast<int8_t>(target - (b.here() + 2)))});
  }
  RunResult run(Runtime& rt) {
    rt.load_image(b.build(), "threads.exe");
    RunResult r = rt.run({});
    if (r.last == StepResult::Fault) std::printf("    %s\n", r.error.c_str());
    return r;
  }
};

// A worker thread increments a counter under a critical section (sleeping in
// between), then signals an event; main waits for the event and the thread
// handle, reads the thread's exit code, and exits with counter + code.
TEST(threads_event_critsec_sleep_join) {
  ThreadTestBuilder t({"CreateEventW", "InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection",
                       "CreateThread", "WaitForSingleObject", "GetExitCodeThread", "SetEvent", "Sleep", "ExitProcess"});
  auto& b = t.b;
  const uint32_t ev = b.add_zeros(8), counter = b.add_zeros(4, 4), cs = b.add_zeros(40), code = b.add_zeros(4, 4);

  const uint32_t worker = b.here();
  b.emit({0x53, 0x48, 0x83, 0xEC, 0x20, 0xBB, 0x05, 0x00, 0x00, 0x00});  // push rbx; sub rsp,0x20; mov ebx,5
  const uint32_t loop = b.here();
  t.lea_rcx(cs); t.call("EnterCriticalSection");
  b.emit({0xFF, 0x05}); b.rel32(counter);                                  // inc dword [counter]
  t.lea_rcx(cs); t.call("LeaveCriticalSection");
  b.emit({0xB9, 0x01, 0x00, 0x00, 0x00}); t.call("Sleep");                // Sleep(1)
  b.emit({0xFF, 0xCB}); t.jcc8(0x75, loop);                               // dec ebx; jnz loop
  b.emit({0x48, 0x8B, 0x0D}); b.rel32(ev); t.call("SetEvent");
  b.emit({0xB8, 0x07, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3});  // return 7

  b.set_entry(b.here());
  b.emit({0x48, 0x83, 0xEC, 0x38, 0x31, 0xC9, 0x31, 0xD2, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9});
  t.call("CreateEventW");                                                  // auto-reset, unsignalled
  b.emit({0x48, 0x89, 0x05}); b.rel32(ev);
  t.lea_rcx(cs); t.call("InitializeCriticalSection");
  b.emit({0x31, 0xC9, 0x31, 0xD2, 0x4C, 0x8D, 0x05}); b.rel32(worker);     // r8 = worker
  b.emit({0x45, 0x31, 0xC9,
          0x48, 0xC7, 0x44, 0x24, 0x20, 0, 0, 0, 0,                       // flags = 0
          0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0});                     // lpThreadId = NULL
  t.call("CreateThread");
  b.emit({0x49, 0x89, 0xC5});                                              // mov r13, rax
  b.emit({0x48, 0x8B, 0x0D}); b.rel32(ev);
  b.emit({0xBA, 0xFF, 0xFF, 0xFF, 0xFF}); t.call("WaitForSingleObject");  // event
  b.emit({0x4C, 0x89, 0xE9, 0xBA, 0xFF, 0xFF, 0xFF, 0xFF}); t.call("WaitForSingleObject");  // thread
  b.emit({0x4C, 0x89, 0xE9}); t.lea_rdx(code); t.call("GetExitCodeThread");
  b.emit({0x8B, 0x0D}); b.rel32(counter);
  b.emit({0x03, 0x0D}); b.rel32(code);
  t.call("ExitProcess");
  b.emit({0xF4});

  Runtime rt;
  RunResult r = t.run(rt);
  CHECK(r.exited);
  CHECK(r.exit_code == 12);  // 5 increments + exit code 7
  CHECK(rt.kernel().threads_created == 1);
}

// Condition variable handshake under an SRW lock.
TEST(threads_condition_variable_srw) {
  ThreadTestBuilder t({"AcquireSRWLockExclusive", "ReleaseSRWLockExclusive", "SleepConditionVariableSRW",
                       "WakeConditionVariable", "CreateThread", "ExitProcess"});
  auto& b = t.b;
  const uint32_t lock = b.add_zeros(8), cv = b.add_zeros(8), flag = b.add_zeros(4, 4);

  const uint32_t worker = b.here();
  b.emit({0x48, 0x83, 0xEC, 0x28});
  t.lea_rcx(lock); t.call("AcquireSRWLockExclusive");
  b.emit({0xC7, 0x05}); b.rel32(flag, 4); b.emit32(1);
  t.lea_rcx(lock); t.call("ReleaseSRWLockExclusive");
  t.lea_rcx(cv); t.call("WakeConditionVariable");
  b.emit({0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3});

  b.set_entry(b.here());
  b.emit({0x48, 0x83, 0xEC, 0x38});
  t.lea_rcx(lock); t.call("AcquireSRWLockExclusive");
  b.emit({0x31, 0xC9, 0x31, 0xD2, 0x4C, 0x8D, 0x05}); b.rel32(worker);
  b.emit({0x45, 0x31, 0xC9, 0x48, 0xC7, 0x44, 0x24, 0x20, 0, 0, 0, 0, 0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0});
  t.call("CreateThread");
  const uint32_t check = b.here();
  b.emit({0x83, 0x3D}); b.rel32(flag, 1); b.emit({0x00});                 // cmp dword [flag], 0
  const uint32_t jne_at = b.here();
  b.emit({0x75, 0x00});                                                    // jne done (patched below)
  t.lea_rcx(cv); t.lea_rdx(lock);
  b.emit({0x41, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x45, 0x31, 0xC9});          // INFINITE, flags 0
  t.call("SleepConditionVariableSRW");
  t.jcc8(0xEB, check);
  const uint32_t done = b.here();
  t.lea_rcx(lock); t.call("ReleaseSRWLockExclusive");
  b.emit({0x8B, 0x0D}); b.rel32(flag);
  b.emit({0x83, 0xC1, 0x0A}); t.call("ExitProcess");                      // flag + 10
  b.emit({0xF4});
  (void)jne_at;
  (void)done;

  // Patch the forward jne now that `done` is known.
  std::vector<uint8_t> img = b.build();
  const size_t off = 0x200 + (jne_at - PeBuilder::kTextRva) + 1;         // .text raw data starts at 0x200
  img[off] = static_cast<uint8_t>(done - (jne_at + 2));
  Runtime rt;
  rt.load_image(img, "cv.exe");
  RunResult r = rt.run({});
  if (r.last == StepResult::Fault) std::printf("    %s\n", r.error.c_str());
  CHECK(r.exited);
  CHECK(r.exit_code == 11);
}

TEST(threads_deadlock_is_reported) {
  ThreadTestBuilder t({"CreateEventW", "WaitForSingleObject", "ExitProcess"});
  auto& b = t.b;
  b.set_entry(b.here());
  b.emit({0x48, 0x83, 0xEC, 0x28, 0x31, 0xC9, 0x31, 0xD2, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9});
  t.call("CreateEventW");
  b.emit({0x48, 0x89, 0xC1, 0xBA, 0xFF, 0xFF, 0xFF, 0xFF});
  t.call("WaitForSingleObject");  // nobody will ever set it
  t.call("ExitProcess");
  Runtime rt;
  RunResult r = t.run(rt);
  CHECK(r.deadlock);
  CHECK(!r.exited);
  CHECK(r.error.find("WaitForSingleObject") != std::string::npos);
}

TEST(guest_heap_reuse_and_realloc) {
  Memory m;
  GuestHeap h(m);
  const uint64_t a = h.alloc(100, false);
  m.write<uint32_t>(a, 0xABCD);
  const uint64_t b = h.realloc(a, 5000);
  CHECK(b != a);
  CHECK(m.read<uint32_t>(b) == 0xABCD);
  CHECK(h.size_of(b) == 5000);
  const uint64_t c = h.alloc(100, true);  // reuses a's freed 128-byte block, zeroed
  CHECK(c == a);
  CHECK(m.read<uint32_t>(c) == 0);
  CHECK((h.alloc_pages(10) & 0xFFFF) == 0);
}

TEST(loader_api_set_names) {
  CHECK(ModuleLoader::physical_dll_name("api-ms-win-crt-heap-l1-1-0.dll") == "ucrtbase.dll");
  CHECK(ModuleLoader::physical_dll_name("api-ms-win-core-synch-l1-2-0.dll").empty());
  CHECK(ModuleLoader::physical_dll_name("KERNEL32.dll").empty());
  CHECK(ModuleLoader::physical_dll_name("Bink2Scarlett.dll") == "bink2scarlett.dll");
}

// Calls one HLE function the way guest code would (call through its thunk).
static uint64_t call_hle(Runtime& rt, const char* dll, const char* fn, std::vector<uint64_t> args = {}) {
  const uint64_t thunk = rt.kernel().bind_import(dll, fn);
  auto& s = rt.cpu().state();
  static const Reg regs[] = {RCX, RDX, R8, R9};
  for (size_t k = 0; k < args.size() && k < 4; ++k) s.gpr[regs[k]] = args[k];
  rt.cpu().push64(0x140001000);
  s.rip = thunk;
  rt.cpu().step();
  return s.gpr[RAX];
}

TEST(hle_c_locale_stdio_objects) {
  Runtime rt;
  rt.load_image(build_demo_pe("x", 0));
  auto& m = rt.memory();
  const char* crt = "api-ms-win-crt-locale-l1-1-0.dll";

  const uint64_t ct = call_hle(rt, crt, "__pctype_func");
  CHECK(ct != 0);
  CHECK(m.read<uint16_t>(ct + 2 * 'A') == (0x1 | 0x80 | 0x100));   // upper | hex | alpha
  CHECK(m.read<uint16_t>(ct + 2 * '7') == (0x4 | 0x80));           // digit | hex
  CHECK(m.read<uint16_t>(ct + 2 * ' ') == (0x8 | 0x40));           // space | blank
  CHECK(m.read<uint16_t>(ct + 2 * '!') == 0x10);                   // punct
  CHECK(m.read<uint16_t>(ct - 2) == 0);                            // EOF (-1)
  CHECK(m.read_cstring(call_hle(rt, crt, "setlocale", {0, 0})) == "C");
  const uint64_t lc = call_hle(rt, crt, "localeconv");
  CHECK(m.read_cstring(m.read<uint64_t>(lc)) == ".");

  const uint64_t out = call_hle(rt, "api-ms-win-crt-stdio-l1-1-0.dll", "__acrt_iob_func", {1});
  CHECK(m.read<int32_t>(out + 0x18) == 1);  // stdout's _file

  const uint64_t ev = call_hle(rt, "kernel32.dll", "CreateEventW", {0, 1, 0, 0});
  CHECK(ev != 0);
  CHECK(call_hle(rt, "kernel32.dll", "CreateEventW", {0, 1, 0, 0}) != ev);
  CHECK(call_hle(rt, "kernel32.dll", "WaitForSingleObject", {ev, 0xFFFFFFFF}) == 0);
}

TEST(hle_rtl_capture_context_and_function_lookup) {
  Runtime rt;
  rt.load_image(build_demo_pe("x", 0));
  auto& m = rt.memory();
  const uint64_t ctx = rt.kernel().heap().alloc(0x4D0, true);
  rt.cpu().state().gpr[RBX] = 0x1234;
  call_hle(rt, "kernel32.dll", "RtlCaptureContext", {ctx});
  CHECK(m.read<uint64_t>(ctx + 0x78 + 8 * RBX) == 0x1234);
  CHECK(m.read<uint64_t>(ctx + 0xF8) == 0x140001000);  // Rip = caller's return address
  // The demo image has no .pdata: lookup must report "leaf function" (NULL), not crash.
  CHECK(call_hle(rt, "kernel32.dll", "RtlLookupFunctionEntry", {0x140001000, ctx, 0}) == 0);
}

TEST(gdk_runtime_loader_entry_points) {
  Runtime rt;
  rt.load_image(build_demo_pe("x", 0));
  auto& m = rt.memory();
  const uint64_t name = rt.kernel().alloc_wstring("G:\\xgameruntime.dll");
  const uint64_t h = call_hle(rt, "kernel32.dll", "LoadLibraryExW", {name, 0, 0});
  CHECK(h == Runtime::kHleModuleHandle);
  for (const char* fn : {"QueryApiImpl", "InitializeApiImplEx2", "UninitializeApiImpl", "XErrorReport"})
    CHECK(call_hle(rt, "kernel32.dll", "GetProcAddress", {h, rt.kernel().alloc_string(fn)}) != 0);
  CHECK(call_hle(rt, "xgameruntime.dll", "InitializeApiImplEx2", {0x633600002712ull, 0x65f400001eddull, 2, 0}) == 0);

  const uint8_t guid[16] = {0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 1, 2, 3, 4, 5, 6, 7, 8};
  const uint64_t g = rt.kernel().heap().alloc(16, false), out = rt.kernel().heap().alloc(8, false);
  m.write(g, guid, 16);
  m.write<uint64_t>(out, 0xDEAD);
  CHECK(call_hle(rt, "xgameruntime.dll", "QueryApiImpl", {g, g, out}) == 0x80040154u);
  CHECK(m.read<uint64_t>(out) == 0);
  CHECK(rt.kernel().gdk_requests.count("{12345678-9ABC-DEF0-0102-030405060708} {12345678-9ABC-DEF0-0102-030405060708}") == 1);
}

// Runs guest code on the main thread, with thread switching, until it returns.
struct GuestCaller {
  Runtime rt;
  uint64_t halt = 0;
  GuestCaller() {
    rt.load_image(build_demo_pe("x", 0));
    halt = code({0xF4});
  }
  uint64_t zeros(uint64_t n) { return rt.kernel().heap().alloc(n, true); }
  uint64_t code(const std::vector<uint8_t>& b) {
    const uint64_t p = zeros(b.size());
    rt.memory().write(p, b.data(), b.size());
    return p;
  }
  uint64_t call(uint64_t fn, const std::vector<uint64_t>& args = {}) {
    static const Reg regs[] = {RCX, RDX, R8, R9};
    auto& s = rt.cpu().state();
    const uint64_t rsp = s.gpr[RSP] = Runtime::kStackTop - 0x1000;
    for (size_t k = 0; k < args.size(); ++k) {
      if (k < 4) s.gpr[regs[k]] = args[k];
      else rt.memory().write<uint64_t>(rsp + 8 * k, args[k]);
    }
    rt.cpu().push64(halt);
    s.rip = fn;
    const RunResult r = rt.run({});
    if (!r.error.empty()) std::printf("    %s\n", r.error.c_str());
    CHECK(r.last == StepResult::Halt && !r.deadlock && !r.hit_step_limit);
    return rt.cpu().state().gpr[RAX];
  }
  uint64_t hle(const char* fn, const std::vector<uint64_t>& args = {}) {
    return call(rt.kernel().bind_import("test", fn), args);
  }
  uint32_t u32(uint64_t p) { return rt.memory().read<uint32_t>(p); }
  uint64_t u64(uint64_t p) { return rt.memory().read<uint64_t>(p); }
};

TEST(files_on_the_game_drive) {
  namespace fs = std::filesystem;
  const fs::path root = fs::temp_directory_path() / ("sable_files_" + std::to_string(::getpid()));
  fs::remove_all(root);
  fs::create_directories(root / "game" / "Data");
  auto put = [&](const fs::path& p, const std::string& text) { std::ofstream(root / p, std::ios::binary) << text; };
  put("secret.txt", "outside the game");
  put("game/Data/Level.bin", "0123456789");
  put("game/Data/b.txt", "bb");
  put("game/MicrosoftGame.config", "<Game><TitleId>1A2B3C4D</TitleId></Game>");
  const std::vector<uint8_t> demo = build_demo_pe("x", 0);
  std::ofstream(root / "game" / "game.exe", std::ios::binary)
      .write(reinterpret_cast<const char*>(demo.data()), static_cast<std::streamsize>(demo.size()));
  {
    GuestCaller g;
    Runtime& rt = g.rt;
    Runtime fresh;  // GuestCaller loads an image from memory; only its folder is needed here
    fresh.load_executable(root / "game" / "game.exe");
    rt.kernel().host.host_path = fresh.kernel().host.host_path;
    CHECK(fresh.kernel().host.title_id == 0x1A2B3C4D);

    auto wide = [&](const char* s) { return rt.kernel().alloc_wstring(s); };
    auto open = [&](const char* path, uint64_t access, uint64_t disposition) {
      return g.hle("CreateFileW", {wide(path), access, 1, 0, disposition, 0, 0});
    };
    constexpr uint64_t kRead = 0x80000000, kWrite = 0x40000000, kInvalid = ~0ull;
    const uint64_t buf = g.zeros(64), n = g.zeros(8), pos = g.zeros(8), ov = g.zeros(32);

    // Case-insensitive, either slash, relative to G:\ like the console.
    const uint64_t f = open("G:\\data\\LEVEL.BIN", kRead, 3);
    CHECK(f != kInvalid);
    for (const char* path : {"G:/Data/Level.bin", "Data\\Level.bin", "\\\\?\\G:\\Data\\x\\..\\Level.bin"}) {
      const uint64_t h = open(path, kRead, 3);
      CHECK(h != kInvalid);
      CHECK(g.hle("CloseHandle", {h}) == 1);
    }
    CHECK(g.hle("GetFileType", {f}) == 1);
    CHECK(g.hle("GetFileSizeEx", {f, pos}) == 1 && g.u64(pos) == 10);

    // Sequential reads, a short read at the end, then 0 bytes with success.
    CHECK(g.hle("ReadFile", {f, buf, 4, n, 0}) == 1 && g.u32(n) == 4);
    CHECK(rt.memory().read_cstring(buf) == "0123");
    CHECK(g.hle("SetFilePointerEx", {f, 4, pos, 1}) == 1 && g.u64(pos) == 8);
    CHECK(g.hle("ReadFile", {f, buf, 40, n, 0}) == 1 && g.u32(n) == 2);
    CHECK(g.hle("ReadFile", {f, buf, 40, n, 0}) == 1 && g.u32(n) == 0);
    CHECK(g.hle("SetFilePointer", {f, static_cast<uint32_t>(-3), 0, 2}) == 7);
    CHECK(g.hle("SetFilePointer", {f, static_cast<uint32_t>(-3), 0, 0}) == 0xFFFFFFFF);
    CHECK(g.hle("GetLastError") == 131);

    // Overlapped: reads at the given offset and signals the event.
    const uint64_t ev = g.hle("CreateEventW", {0, 1, 0, 0});
    rt.memory().write<uint64_t>(ov + 16, 6);
    rt.memory().write<uint64_t>(ov + 24, ev);
    CHECK(g.hle("ReadFile", {f, buf, 2, 0, ov}) == 1);
    CHECK(rt.memory().read<char>(buf) == '6' && g.u64(ov + 8) == 2);
    CHECK(g.hle("WaitForSingleObject", {ev, 0}) == 0);
    CHECK(g.hle("GetOverlappedResult", {f, ov, n, 1}) == 1 && g.u32(n) == 2);
    rt.memory().write<uint64_t>(ov + 16, 10);
    CHECK(g.hle("ReadFile", {f, buf, 2, 0, ov}) == 0);
    CHECK(g.hle("GetLastError") == 38);

    // A duplicate stays usable after the original is closed.
    CHECK(g.hle("DuplicateHandle", {~0ull, f, ~0ull, pos, 0, 0, 2}) == 1);
    CHECK(g.hle("CloseHandle", {f}) == 1);
    CHECK(g.hle("ReadFile", {f, buf, 1, n, 0}) == 0);
    CHECK(g.hle("GetFileSize", {g.u64(pos), 0}) == 10);

    // The dump can't be modified, and nothing outside the game folder is visible.
    CHECK(open("G:\\Data\\Level.bin", kRead | kWrite, 3) == kInvalid && g.hle("GetLastError") == 5);
    CHECK(open("G:\\Data\\Level.bin", kRead, 2) == kInvalid);
    CHECK(open("G:\\new.bin", kWrite, 2) == kInvalid && !fs::exists(root / "game" / "new.bin"));
    CHECK(fs::file_size(root / "game" / "Data" / "Level.bin") == 10);
    CHECK(open("G:\\..\\secret.txt", kRead, 3) == kInvalid);
    CHECK(open("G:\\nowhere\\x.bin", kRead, 3) == kInvalid && g.hle("GetLastError") == 3);
    CHECK(open("C:\\Data\\Level.bin", kRead, 3) == kInvalid);

    CHECK(g.hle("GetFileAttributesW", {wide("G:\\Data")}) == 0x10);
    const uint64_t attr = g.zeros(36);
    CHECK(g.hle("GetFileAttributesExW", {wide("G:\\Data\\b.txt"), 0, attr}) == 1);
    CHECK(g.u32(attr) == 0x80 && g.u32(attr + 32) == 2 && rt.memory().read<uint64_t>(attr + 20) > 133000000000000000ull);

    // Directory search: ".", "..", then names in order.
    const uint64_t fd = g.zeros(592);
    const uint64_t find = g.hle("FindFirstFileW", {wide("G:\\Data\\*"), fd});
    CHECK(find != kInvalid && rt.kernel().read_wstring(fd + 44) == ".");
    CHECK(g.hle("FindNextFileW", {find, fd}) == 1 && rt.kernel().read_wstring(fd + 44) == "..");
    CHECK(g.hle("FindNextFileW", {find, fd}) == 1 && rt.kernel().read_wstring(fd + 44) == "b.txt");
    CHECK(g.hle("FindNextFileW", {find, fd}) == 1 && rt.kernel().read_wstring(fd + 44) == "Level.bin");
    CHECK(g.u32(fd) == 0x80 && g.u32(fd + 32) == 10);
    CHECK(g.hle("FindNextFileW", {find, fd}) == 0 && g.hle("GetLastError") == 18);
    CHECK(g.hle("FindClose", {find}) == 1);
    CHECK(g.hle("FindFirstFileW", {wide("G:\\Data\\*.pak"), fd}) == kInvalid && g.hle("GetLastError") == 2);

    // C stdio
    auto str = [&](const char* s) { return rt.kernel().alloc_string(s); };
    const uint64_t fp = g.hle("fopen", {str("G:\\Data\\Level.bin"), str("rb")});
    CHECK(fp != 0);
    CHECK(g.hle("fread", {buf, 4, 5, fp}) == 2);  // two whole items of four bytes
    CHECK(g.hle("feof", {fp}) == 1);
    CHECK(g.hle("fseek", {fp, 5, 0}) == 0 && g.hle("feof", {fp}) == 0 && g.hle("ftell", {fp}) == 5);
    CHECK(g.hle("fclose", {fp}) == 0);
    CHECK(g.hle("fopen", {str("G:\\Data\\Level.bin"), str("wb")}) == 0);
    CHECK(g.hle("fopen_s", {pos, str("G:\\missing"), str("r")}) == 2 && g.u64(pos) == 0);
  }
  fs::remove_all(root);
}

TEST(kernel_wide_strings_are_utf8) {
  Runtime rt;
  const uint64_t p = rt.kernel().heap().alloc(16, true);
  const uint16_t text[] = {0xE9, 0x20AC, 0xD83D, 0xDE00, 0};
  rt.memory().write(p, text, sizeof text);
  CHECK(rt.kernel().read_wstring(p) == "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80");
}

// The GDK interfaces, called through their vtables as xgameruntime.lib does.
struct GdkCaller : GuestCaller {
  uint64_t query(const std::vector<uint8_t>& guid) {
    const uint64_t g = code(guid), out = zeros(8);
    CHECK(hle("QueryApiImpl", {g, g, out}) == 0);
    return u64(out);
  }
  uint64_t threading = query({0xCB, 0x7D, 0x3B, 0x07, 0xCF, 0x1F, 0x30, 0x40, 0x94, 0xBE, 0xE3, 0xC9, 0xEB, 0x62, 0x34, 0x28});
  uint64_t slot(uint64_t object, int n, std::vector<uint64_t> args) {
    args.insert(args.begin(), object);
    return call(u64(u64(object) + 8ull * n), args);
  }
  uint64_t t(int n, std::vector<uint64_t> args) { return slot(threading, n, std::move(args)); }
  uint64_t make_queue(uint64_t work, uint64_t completion) {
    const uint64_t out = zeros(8);
    CHECK(t(12, {work, completion, out}) == 0);
    return u64(out);
  }
  // void callback(uint32_t counters[2], bool canceled): ++counters[0]; counters[1] += canceled
  uint64_t count = code({0xFF, 0x01, 0x01, 0x51, 0x04, 0xC3});
};
enum { kGetStatus = 3, kGetResultSize, kCancelOp, kRunOp, kBeginOp, kSchedule = 9, kComplete, kResult, kCreate, kComposite,
       kGetPort, kDuplicate, kDispatch, kClose, kSubmit, kSubmitDelayed, kRegWaiter, kUnregWaiter, kTerminate,
       kRegMonitor, kUnregMonitor, kGetProcessQueue, kSetProcessQueue, kSetSensitive, kIsEmpty };

TEST(gdk_task_queue_manual_delay_waiter_terminate) {
  GdkCaller g;
  const uint64_t q = g.make_queue(0, 0), a = g.zeros(8), b = g.zeros(8), mon = g.zeros(8), token = g.zeros(8);
  CHECK(g.t(kRegMonitor, {q, mon, g.count, token}) == 0);
  CHECK(g.t(kDispatch, {q, 0, 0}) == 0);
  CHECK(g.t(kSubmit, {q, 0, a, g.count}) == 0);
  CHECK(g.u32(a) == 0 && g.u32(mon) == 1);  // announced, but not run before it is dispatched
  CHECK(g.t(kIsEmpty, {q, 0}) == 0);
  CHECK(g.t(kDispatch, {q, 1, 0}) == 0);    // other port
  CHECK(g.t(kDispatch, {q, 0, 0}) == 1);
  CHECK(g.u32(a) == 1 && g.u32(a + 4) == 0);
  CHECK(g.t(kIsEmpty, {q, 0}) == 1);

  CHECK(g.t(kSubmitDelayed, {q, 0, 20, a, g.count}) == 0);
  CHECK(g.t(kDispatch, {q, 0, 1}) == 0);      // times out first
  CHECK(g.t(kDispatch, {q, 0, 5000}) == 1);   // blocks until it is due
  CHECK(g.u32(a) == 2);

  const uint64_t ev = g.hle("CreateEventW", {0, 0, 0, 0});  // auto-reset
  CHECK(g.t(kRegWaiter, {q, 1, ev, b, g.count, token}) == 0);
  CHECK(g.t(kDispatch, {q, 1, 1}) == 0);
  for (uint32_t round = 1; round <= 2; ++round) {  // re-armed after each callback
    CHECK(g.hle("SetEvent", {ev}) == 1);
    CHECK(g.t(kDispatch, {q, 1, 5000}) == 1);
    CHECK(g.u32(b) == round);
  }
  CHECK(g.t(kUnregWaiter, {q, g.u64(token)}) == 0);

  // Terminate: pending callbacks still run, marked canceled, then the final one; new ones are refused.
  const uint64_t done = g.zeros(8);
  CHECK(g.t(kSubmit, {q, 0, a, g.count}) == 0);
  CHECK(g.t(kSubmitDelayed, {q, 0, 60000, a, g.count}) == 0);
  CHECK(g.t(kTerminate, {q, 0, done, g.count}) == 0);
  CHECK(g.t(kSubmit, {q, 0, a, g.count}) == 0x80004004);
  CHECK(g.t(kDispatch, {q, 0, 0}) == 1 && g.t(kDispatch, {q, 0, 0}) == 1);
  CHECK(g.u32(a) == 4 && g.u32(a + 4) == 2 && g.u32(done) == 0);
  CHECK(g.t(kDispatch, {q, 1, 0}) == 1);
  CHECK(g.u32(done) == 1);
  CHECK(g.t(kDispatch, {q, 1, 0xFFFFFFFF}) == 0);  // terminated: doesn't wait forever
  CHECK(g.t(kClose, {q}) == 0);
  CHECK(g.t(kSubmit, {q, 0, a, g.count}) == 0x8924010C);
}

TEST(gdk_task_queue_pool_immediate_composite) {
  GdkCaller g;
  // Two pool callbacks where the first waits for an event the second sets: this only
  // finishes if a callback can block while others run. ctx = {event, function}.
  const uint64_t call_ctx = g.code({0x48, 0x83, 0xEC, 0x28,                    // sub rsp, 0x28
                                    0x48, 0x8B, 0x41, 0x08, 0x48, 0x8B, 0x09,  // mov rax, [rcx+8]; mov rcx, [rcx]
                                    0xBA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xD0,  // mov edx, INFINITE; call rax
                                    0x48, 0x83, 0xC4, 0x28, 0xC3});            // add rsp, 0x28; ret
  const uint64_t ev = g.hle("CreateEventW", {0, 1, 0, 0}), ctx = g.zeros(32), n = g.zeros(8);
  g.rt.memory().write<uint64_t>(ctx, ev);
  g.rt.memory().write<uint64_t>(ctx + 8, g.rt.kernel().bind_import("test", "WaitForSingleObject"));
  g.rt.memory().write<uint64_t>(ctx + 16, ev);
  g.rt.memory().write<uint64_t>(ctx + 24, g.rt.kernel().bind_import("test", "SetEvent"));
  const uint64_t pool = g.make_queue(1, 2);
  CHECK(g.t(kSubmit, {pool, 0, ctx, call_ctx}) == 0);
  CHECK(g.t(kSubmit, {pool, 0, ctx + 16, call_ctx}) == 0);
  CHECK(g.t(kSubmit, {pool, 1, n, g.count}) == 0);
  CHECK(g.t(kTerminate, {pool, 1, 0, 0}) == 0);  // waits for all of them
  CHECK(g.u32(n) == 1);
  CHECK(g.hle("WaitForSingleObject", {ev, 0}) == 0);

  const uint64_t now = g.make_queue(3, 0);
  CHECK(g.t(kSubmit, {now, 0, n, g.count}) == 0);
  CHECK(g.u32(n) == 2);  // ran inside the submit call

  const uint64_t manual = g.make_queue(0, 0), port = g.zeros(8), out = g.zeros(8);
  CHECK(g.t(kGetPort, {manual, 0, port}) == 0);
  CHECK(g.t(kComposite, {g.u64(port), g.u64(port), out}) == 0);
  CHECK(g.t(kSubmit, {g.u64(out), 1, n, g.count}) == 0);  // both ports are `manual`'s work port
  CHECK(g.t(kDispatch, {manual, 0, 0}) == 1);
  CHECK(g.u32(n) == 3);

  CHECK(g.t(kSetProcessQueue, {0}) == 0);
  CHECK(g.t(kGetProcessQueue, {out}) == 0 && g.u64(out) == 0);
  CHECK(g.t(kSetProcessQueue, {manual}) == 0);
  CHECK(g.t(kGetProcessQueue, {out}) == 1 && g.u64(out) == manual);
}

// Sable's idle service threads must neither keep a finished title alive nor hide a deadlock.
TEST(gdk_service_threads_are_background) {
  for (const bool deadlock : {false, true}) {
    GdkCaller g;
    const uint64_t n = g.zeros(8), q = g.make_queue(1, 1);
    CHECK(g.t(kSubmit, {q, 0, n, g.count}) == 0);
    auto& s = g.rt.cpu().state();
    s.gpr[RCX] = deadlock ? g.hle("CreateEventW", {0, 0, 0, 0}) : 5;
    s.gpr[RDX] = 0xFFFFFFFF;
    s.gpr[RSP] = Runtime::kStackTop - 0x1000;
    g.rt.cpu().push64(g.halt);
    s.rip = g.rt.kernel().bind_import("test", deadlock ? "WaitForSingleObject" : "ExitThread");
    const RunResult r = g.rt.run({});
    CHECK(r.deadlock == deadlock && r.exited == !deadlock);
    CHECK(g.u32(n) == 1);  // the pool callback still ran
  }
}

TEST(gdk_async_run_provider_and_results) {
  GdkCaller g;
  auto& m = g.rt.memory();
  const uint64_t counters = g.zeros(32), block = g.zeros(56), size = g.zeros(8), result = g.zeros(8);
  auto status = [&](bool wait) { return g.t(kGetStatus, {block, wait}); };

  // XAsyncRun on the process queue; the completion callback has run once the wait returns.
  // void done(XAsyncBlock* b): ++*(int*)b->context     HRESULT work(b): ++((int*)b->context)[1]; return S_OK
  const uint64_t done = g.code({0x48, 0x8B, 0x41, 0x08, 0xFF, 0x00, 0xC3});
  const uint64_t work = g.code({0x48, 0x8B, 0x41, 0x08, 0xFF, 0x40, 0x04, 0x31, 0xC0, 0xC3});
  m.write<uint64_t>(block + 8, counters);
  m.write<uint64_t>(block + 16, done);
  CHECK(g.t(kRunOp, {block, work}) == 0);
  CHECK(status(true) == 0);
  CHECK(g.u32(counters + 4) == 1);

  // A provider: ++context[op]; for GetResult also *(uint32_t*)data->buffer = 42; returns S_OK.
  const uint64_t provider = g.code({0x48, 0x8B, 0x42, 0x18, 0xFF, 0x04, 0x88, 0x83, 0xF9, 0x02, 0x75, 0x0A, 0x48, 0x8B, 0x42,
                                    0x10, 0xC7, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3});
  const uint64_t q = g.make_queue(0, 0), ops = g.zeros(32), id = 0x77;
  auto begin = [&] {
    m.write<uint64_t>(block, q);
    return g.t(kBeginOp, {block, ops, id, 0, provider});
  };
  m.write<uint32_t>(counters, 0);
  CHECK(begin() == 0);
  CHECK(begin() == 0x80070057);  // the block is in use
  CHECK(status(false) == 0x8000000A);
  CHECK(g.t(kResult, {block, id, 8, result, size}) == 0x8000000A);
  CHECK(g.t(kComplete, {block, 0, 4}) == 0);
  CHECK(status(false) == 0 && g.u32(counters) == 0);
  CHECK(g.t(kDispatch, {q, 1, 0}) == 1 && g.u32(counters) == 1);  // completion callback
  CHECK(g.t(kGetResultSize, {block, size}) == 0 && g.u64(size) == 4);
  CHECK(g.t(kResult, {block, id, 8, result, size}) == 0 && g.u32(result) == 42);
  CHECK(g.t(kResult, {block, id, 8, result, size}) == 0x8000000E);  // only once
  CHECK(g.u32(ops) == 1 && g.u32(ops + 8) == 1 && g.u32(ops + 16) == 1);  // Begin, GetResult, Cleanup

  // Terminating the queue cancels scheduled work: Cancel, no DoWork, status E_ABORT, then Cleanup.
  CHECK(begin() == 0);
  CHECK(g.t(kSchedule, {block, 0}) == 0);
  CHECK(g.t(kSchedule, {block, 0}) == 0x8000FFFF);
  CHECK(g.t(kTerminate, {q, 0, 0, 0}) == 0);
  CHECK(g.t(kDispatch, {q, 0, 0}) == 1 && g.t(kDispatch, {q, 1, 0}) == 1);
  CHECK(status(false) == 0x80004004);
  CHECK(g.u32(ops + 4) == 0 && g.u32(ops + 12) == 1 && g.u32(ops + 16) == 2 && g.u32(counters) == 2);
  CHECK(g.t(kDispatch, {q, 0, 0xFFFFFFFF}) == 0);  // termination finished
}

TEST(gdk_system_game_and_feature_interfaces) {
  GdkCaller g;
  const uint64_t buf = g.zeros(128), used = g.zeros(8);
  const uint64_t sys = g.query({0x1A, 0xBD, 0x49, 0xE3, 0x20, 0xFC, 0x40, 0x4E, 0xB9, 0x9C, 0x41, 0x78, 0xCC, 0x6B, 0x40, 0x9F});
  CHECK(g.slot(sys, 4, {128, buf, used}) == 0);
  CHECK(g.rt.memory().read_cstring(buf) == "RETAIL" && g.u64(used) == 7);
  CHECK(g.slot(sys, 3, {4, buf, used}) == 0x8007007A);
  const uint64_t game = g.query({0x4E, 0x34, 0x3A, 0x97, 0xBF, 0x24, 0x0F, 0x4D, 0x84, 0x57, 0x56, 0xC5, 0x34, 0x89, 0x2B, 0x29});
  CHECK(g.slot(game, 3, {buf}) == 0x80004005);  // no MicrosoftGame.config
  g.rt.kernel().host.title_id = 0x1A2B3C4D;
  CHECK(g.slot(game, 3, {buf}) == 0 && g.u32(buf) == 0x1A2B3C4D);
  const uint64_t feature = g.query({0x87, 0xFE, 0x36, 0x88, 0xB9, 0xED, 0xE3, 0x4F, 0x8D, 0xAD, 0x05, 0xF0, 0xD2, 0xCD, 0x5B, 0x40});
  CHECK(g.slot(feature, 3, {16}) == 1 && g.slot(feature, 3, {18}) == 0);  // XTaskQueue yes, XUser not yet
  CHECK(g.rt.kernel().gdk_requests.empty());
}

TEST(hle_crt_math_uses_xmm_registers) {
  Runtime rt;
  rt.load_image(build_demo_pe("x", 0));
  auto& y = rt.cpu().state().ymm;
  auto setf = [&](int r, float v) { std::memcpy(y[r].b, &v, 4); };
  auto getf = [&] { float v; std::memcpy(&v, y[0].b, 4); return v; };
  setf(0, 2.0f);
  setf(1, 10.0f);
  call_hle(rt, "api-ms-win-crt-math-l1-1-0.dll", "powf");
  CHECK(getf() == 1024.0f);
  setf(0, 0.0f);
  call_hle(rt, "api-ms-win-crt-math-l1-1-0.dll", "cosf");
  CHECK(getf() == 1.0f);
  setf(0, 2.5f);
  CHECK(call_hle(rt, "api-ms-win-crt-math-l1-1-0.dll", "lroundf") == 3);
}

TEST(hle_get_system_time_as_filetime) {
  Runtime rt;
  rt.load_image(build_demo_pe("x", 0));
  const uint64_t thunk = rt.kernel().bind_import("api-ms-win-core-sysinfo-l1-1-0.dll", "GetSystemTimeAsFileTime");
  auto& s = rt.cpu().state();
  const uint64_t out = Runtime::kStackTop - 0x800;
  s.gpr[RCX] = out;
  rt.cpu().push64(0x140001000);
  s.rip = thunk;
  CHECK(rt.cpu().step() == StepResult::Ok);
  const uint64_t ft = rt.memory().read<uint64_t>(out);
  CHECK(ft > 133801920000000000ull);  // after 2025-01-01
  CHECK(ft < 157000000000000000ull);  // before ~2098
  CHECK(s.rip == 0x140001000);
}

TEST(cpu_bmi1_bmi2) {
  Guest g({0xC4, 0xE2, 0x78, 0xF3, 0xDF,        // blsi eax, edi        (as seen in the game)
           0xC4, 0xE2, 0x70, 0xF3, 0xCF,        // blsr ecx, edi
           0xC4, 0x62, 0xC0, 0xF2, 0xC6,        // andn r8, rdi, rsi
           0xC4, 0xE2, 0x48, 0xF5, 0xD7,        // bzhi edx, edi, esi   (n = 4)
           0xC4, 0x62, 0xC3, 0xF5, 0xCE,        // pdep r9, rdi, rsi
           0xC4, 0x62, 0xC2, 0xF5, 0xD6,        // pext r10, rdi, rsi
           0xC4, 0x62, 0xC9, 0xF7, 0xDF,        // shlx r11, rdi, rsi
           0xC4, 0x63, 0xFB, 0xF0, 0xE7, 0x04,  // rorx r12, rdi, 4
           0xF4});
  g.reg(RDI) = 0b101100;  // 44
  g.reg(RSI) = 4;
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == 0b000100);                 // lowest set bit
  CHECK(g.reg(RCX) == 0b101000);                 // lowest set bit cleared
  CHECK(g.reg(R8) == (~44ull & 4));              // ~rdi & rsi = 0
  CHECK(g.reg(RDX) == (44u & 0xF));              // keep bits [3:0]
  CHECK(g.reg(R9) == 0);                         // deposit low bits of rdi(..100) into mask 0b100 -> bit0 of rdi=0
  CHECK(g.reg(R10) == 1);                        // extract bit 2 of rdi (=1)
  CHECK(g.reg(R11) == 44ull << 4);
  CHECK(g.reg(R12) == ((44ull >> 4) | (44ull << 60)));
}

// ---------------------------------------------------------------- SIMD

TEST(sse_packed_float_arith) {
  Guest g(cat(mov_rax_data(), {0x0F, 0x10, 0x00,              // movups xmm0, [rax]
                               0x0F, 0x10, 0x48, 0x10,        // movups xmm1, [rax+16]
                               0x0F, 0x58, 0xC1,              // addps xmm0, xmm1
                               0x0F, 0x59, 0xC1,              // mulps xmm0, xmm1
                               0x0F, 0x11, 0x40, 0x20,        // movups [rax+32], xmm0
                               0xF4}));
  g.poke<float>(0, {1, 2, 3, 4, 10, 20, 30, 40});
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.peek<float>(32) == 110.0f);
  CHECK(g.peek<float>(36) == 440.0f);
  CHECK(g.peek<float>(40) == 990.0f);
  CHECK(g.peek<float>(44) == 1760.0f);
}

TEST(sse2_scalar_double_convert_compare) {
  Guest g(cat(mov_rax_data(), {0xF2, 0x0F, 0x10, 0x00,              // movsd xmm0, [rax]      2.5
                               0xF2, 0x0F, 0x10, 0x48, 0x08,        // movsd xmm1, [rax+8]    4.0
                               0xF2, 0x0F, 0x59, 0xC1,              // mulsd xmm0, xmm1       10.0
                               0xF2, 0x48, 0x0F, 0x2C, 0xD8,        // cvttsd2si rbx, xmm0    10
                               0xF2, 0x0F, 0x51, 0xD1,              // sqrtsd xmm2, xmm1      2.0
                               0x66, 0x0F, 0x2F, 0xC1,              // comisd xmm0, xmm1      10 > 4
                               0x0F, 0x97, 0xC1,                    // seta cl
                               0xF2, 0x48, 0x0F, 0x2A, 0xDB,        // cvtsi2sd xmm3, rbx     10.0
                               0x0F, 0x57, 0xE4,                    // xorps xmm4, xmm4
                               0xF3, 0x0F, 0x5E, 0xE4,              // divss xmm4, xmm4       0/0
                               0xF4}));
  g.poke<double>(0, {2.5, 4.0});
  g.reg(RCX) = 0;
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RBX) == 10);
  CHECK(g.lane<double>(2, 0) == 2.0);
  CHECK((g.reg(RCX) & 0xFF) == 1);
  CHECK(g.lane<double>(3, 0) == 10.0);
  CHECK(g.lane<uint32_t>(4, 0) == 0xFFC00000u);  // x86 default NaN, not the ARM one
}

TEST(sse2_integer_string_scan) {
  Guest g(cat(mov_rax_data(), {0xF3, 0x0F, 0x6F, 0x00,              // movdqu xmm0, [rax]
                               0x66, 0x0F, 0xEF, 0xC9,              // pxor xmm1, xmm1
                               0x66, 0x0F, 0x74, 0xC8,              // pcmpeqb xmm1, xmm0
                               0x66, 0x0F, 0xD7, 0xD1,              // pmovmskb edx, xmm1
                               0x66, 0x0F, 0xFE, 0xC0,              // paddd xmm0, xmm0
                               0x66, 0x0F, 0x70, 0xD8, 0x1B,        // pshufd xmm3, xmm0, 0x1B
                               0x66, 0x0F, 0x73, 0xD8, 0x04,        // psrldq xmm0, 4
                               0xF4}));
  g.poke<uint8_t>(0, {'h', 'e', 'l', 'l', 'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RDX) == 0xFFE0);
  CHECK(g.lane<uint32_t>(3, 3) == 0x6C6C6568u * 2);
  CHECK(g.lane<uint32_t>(0, 0) == 0xDEu);
}

TEST(avx_vex_256_and_upper_state) {
  Guest g(cat(mov_rax_data(), {0xC5, 0xFC, 0x57, 0xC0,              // vxorps ymm0, ymm0, ymm0
                               0xC4, 0xE2, 0x7D, 0x18, 0x08,        // vbroadcastss ymm1, [rax]
                               0xC5, 0xF4, 0x58, 0xD1,              // vaddps ymm2, ymm1, ymm1
                               0xC4, 0xE3, 0x7D, 0x19, 0xD3, 0x01,  // vextractf128 xmm3, ymm2, 1
                               0x0F, 0x57, 0xD2,                    // xorps xmm2, xmm2 (legacy: keeps upper)
                               0xC4, 0xE3, 0x7D, 0x19, 0xD4, 0x01,  // vextractf128 xmm4, ymm2, 1
                               0xC5, 0xF8, 0x77,                    // vzeroupper
                               0xF4}));
  g.poke<float>(0, {1.5f});
  CHECK(g.run() == StepResult::Halt);
  bool ok3 = true, ok4 = true, zero2 = true, ok1 = true;
  for (int k = 0; k < 4; ++k) {
    ok3 &= g.lane<float>(3, k) == 3.0f;
    ok4 &= g.lane<float>(4, k) == 3.0f;
    ok1 &= g.lane<float>(1, k) == 1.5f && g.lane<uint32_t>(1, k + 4) == 0;
  }
  for (int k = 0; k < 8; ++k) zero2 &= g.lane<uint32_t>(2, k) == 0;
  CHECK(ok3);
  CHECK(ok4);    // legacy SSE write preserved bits 255:128
  CHECK(zero2);  // ...until vzeroupper
  CHECK(ok1);
}

TEST(avx2_fma_vpermq_f16c) {
  Guest g({0xC4, 0xE2, 0x71, 0xA8, 0xC2,        // vfmadd213ps xmm0, xmm1, xmm2   x0 = x1*x0 + x2
           0xC4, 0xE2, 0xD9, 0xB9, 0xDC,        // vfmadd231sd xmm3, xmm4, xmm4   x3 = x4*x4 + x3
           0xC4, 0xE3, 0xFD, 0x00, 0xED, 0x1B,  // vpermq ymm5, ymm5, 0x1B (reverse qwords)
           0xC4, 0xE3, 0x79, 0x1D, 0xF6, 0x00,  // vcvtps2ph xmm6, xmm6, 0
           0xC4, 0xE2, 0x79, 0x13, 0xFE,        // vcvtph2ps xmm7, xmm6
           0xF4});
  for (int k = 0; k < 4; ++k) {
    g.set_lane<float>(0, k, 2.0f);
    g.set_lane<float>(1, k, 3.0f);
    g.set_lane<float>(2, k, 1.0f);
    g.set_lane<float>(6, k, 1.5f + k);
    g.set_lane<uint64_t>(5, k, 100 + k);
  }
  g.set_lane<double>(3, 0, 1.0);
  g.set_lane<double>(4, 0, 2.0);
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.lane<float>(0, 0) == 7.0f && g.lane<float>(0, 3) == 7.0f);  // 3*2+1
  CHECK(g.lane<double>(3, 0) == 5.0);                                   // 2*2+1
  CHECK(g.lane<uint64_t>(5, 0) == 103 && g.lane<uint64_t>(5, 3) == 100);
  CHECK(g.lane<float>(7, 0) == 1.5f && g.lane<float>(7, 3) == 4.5f);   // float -> half -> float
}

TEST(sse3_ssse3_horizontal_ops) {
  Guest g({0xC4, 0xC1, 0x3B, 0x7C, 0xC0,  // vhaddps xmm0, xmm8, xmm8   (as seen in the game)
           0xF2, 0x0F, 0xD0, 0xCA,        // addsubps xmm1, xmm2
           0xF3, 0x0F, 0x16, 0xDB,        // movshdup xmm3, xmm3
           0x66, 0x0F, 0x38, 0x02, 0xE4,  // phaddd xmm4, xmm4
           0x66, 0x0F, 0x38, 0x09, 0xEE,  // psignw xmm5, xmm6
           0xF4});
  for (int k = 0; k < 4; ++k) {
    g.set_lane<float>(8, k, float(k + 1));     // 1 2 3 4
    g.set_lane<float>(1, k, 10.0f);
    g.set_lane<float>(2, k, 1.0f);
    g.set_lane<float>(3, k, float(k));         // 0 1 2 3
    g.set_lane<int32_t>(4, k, k + 1);          // 1 2 3 4
  }
  for (int k = 0; k < 8; ++k) {
    g.set_lane<int16_t>(5, k, 5);
    g.set_lane<int16_t>(6, k, static_cast<int16_t>(k % 3 - 1));  // -1 0 1 ...
  }
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.lane<float>(0, 0) == 3.0f && g.lane<float>(0, 1) == 7.0f && g.lane<float>(0, 2) == 3.0f);
  CHECK(g.lane<float>(1, 0) == 9.0f && g.lane<float>(1, 1) == 11.0f);
  CHECK(g.lane<float>(3, 0) == 1.0f && g.lane<float>(3, 1) == 1.0f && g.lane<float>(3, 2) == 3.0f);
  CHECK(g.lane<int32_t>(4, 0) == 3 && g.lane<int32_t>(4, 1) == 7 && g.lane<int32_t>(4, 2) == 3);
  CHECK(g.lane<int16_t>(5, 0) == -5 && g.lane<int16_t>(5, 1) == 0 && g.lane<int16_t>(5, 2) == 5);
}

TEST(ssse3_pshufb_palignr) {
  Guest g({0x66, 0x0F, 0x38, 0x00, 0xC1,        // pshufb xmm0, xmm1
           0x66, 0x0F, 0x3A, 0x0F, 0xC2, 0x04,  // palignr xmm0, xmm2, 4
           0xF4});
  for (int k = 0; k < 16; ++k) {
    g.set_lane<uint8_t>(0, k, static_cast<uint8_t>(k));
    g.set_lane<uint8_t>(1, k, static_cast<uint8_t>(k == 0 ? 0x80 : 15 - k));
    g.set_lane<uint8_t>(2, k, static_cast<uint8_t>(16 + k));
  }
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.lane<uint8_t>(0, 0) == 20);
  CHECK(g.lane<uint8_t>(0, 11) == 31);
  CHECK(g.lane<uint8_t>(0, 12) == 0);
  CHECK(g.lane<uint8_t>(0, 13) == 14);
}

TEST(mxcsr_rounding_and_truncation) {
  Guest g(cat(mov_rax_data(), {0x0F, 0xAE, 0x10,                    // ldmxcsr [rax]   (round down)
                               0xF3, 0x0F, 0x2D, 0xC8,              // cvtss2si ecx, xmm0
                               0xF3, 0x0F, 0x2C, 0xD8,              // cvttss2si ebx, xmm0
                               0x0F, 0xAE, 0x58, 0x04,              // stmxcsr [rax+4]
                               0xF4}));
  g.poke<uint32_t>(0, {0x3F80});
  g.set_lane<float>(0, 0, -2.5f);
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RCX) == 0xFFFFFFFDull);  // -3 (round toward -inf)
  CHECK(g.reg(RBX) == 0xFFFFFFFEull);  // -2 (truncate)
  CHECK(g.peek<uint32_t>(4) == 0x3F80u);
}

TEST(sse_conversion_out_of_range_is_indefinite) {
  Guest g({0xF3, 0x0F, 0x2C, 0xC0,  // cvttss2si eax, xmm0
           0xF4});
  g.set_lane<float>(0, 0, 3e9f);
  CHECK(g.run() == StepResult::Halt);
  CHECK(g.reg(RAX) == 0x80000000u);
}

TEST(simd_unimplemented_reports_encoding) {
  Guest g({0x66, 0x0F, 0x38, 0xDC, 0xC1});  // aesenc - not implemented
  CHECK(g.run() == StepResult::Fault);
  CHECK(g.cpu.last_error().rfind("unimplemented opcode 66 0F 38 DC", 0) == 0);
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
