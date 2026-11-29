// SPDX-License-Identifier: GPL-3.0-or-later
#include "tools/demo_pe.h"

#include "tools/pe_builder.h"

namespace sable {

std::vector<uint8_t> build_demo_pe(const std::string& message, int exit_code) {
  PeBuilder b("demo.exe", 0x140000000, false);
  b.add_import("KERNEL32.dll", "OutputDebugStringA");
  b.add_import("KERNEL32.dll", "ExitProcess");
  // A real GDK entry point that Sable doesn't implement yet: shows up as
  // [todo] in the compatibility report.
  b.add_import("xgameruntime.dll", "XGameRuntimeInitialize");
  b.finish_imports();
  const uint32_t msg = b.add_string(message);

  b.set_entry(b.here());
  b.emit({0x48, 0x83, 0xEC, 0x28});  // sub rsp, 0x28  (shadow space + alignment)
  b.emit({0x48, 0x8D, 0x0D});        // lea rcx, [rip+msg]
  b.rel32(msg);
  b.emit({0xFF, 0x15});  // call [rip+OutputDebugStringA]
  b.rel32(b.iat("OutputDebugStringA"));
  b.emit({0x31, 0xC9});  // xor ecx, ecx
  b.emit({0xFF, 0x15});  // call [rip+XGameRuntimeInitialize]
  b.rel32(b.iat("XGameRuntimeInitialize"));
  // Compute 1+2+...+10 in eax to exercise the ALU/branches; exit code = arg + (eax - 55).
  b.emit({0x31, 0xC0});                    // xor eax, eax
  b.emit({0xB9, 0x0A, 0x00, 0x00, 0x00});  // mov ecx, 10
  b.emit({0x01, 0xC8});                    // add eax, ecx
  b.emit({0xFF, 0xC9});                    // dec ecx
  b.emit({0x75, 0xFA});                    // jnz -6
  b.emit({0x83, 0xE8, 0x37});              // sub eax, 55
  b.emit({0x8D, 0x88});                    // lea ecx, [rax + exit_code]
  b.emit32(static_cast<uint32_t>(exit_code));
  b.emit({0xFF, 0x15});  // call [rip+ExitProcess]
  b.rel32(b.iat("ExitProcess"));
  b.emit({0xF4});  // hlt (never reached)
  return b.build();
}

}  // namespace sable
