# Roadmap

Rough order. Each milestone ends with tests.

## M0: Foundation ✅
- [x] Sparse guest memory
- [x] x86-64 interpreter: integer ALU, branches, calls, stack, shifts, mul/div, cmov/setcc, rep movs/stos
- [x] PE32+ loader with import resolution
- [x] HLE thunk system plus a per-run compatibility report
- [x] Metal window
- [x] Launchers (start.command / start.sh) and the `sable` executor CLI

## M1: CPU completeness
Games hit these within the first few thousand instructions:
- [x] XMM/YMM registers, MXCSR, VEX (AVX) decoding
- [x] SSE/SSE2: moves, float arithmetic, compares, conversions, shuffles, integer vector ops
- [x] x86-exact float behaviour: NaN propagation, default NaN, MXCSR rounding, FTZ/DAZ, integer-indefinite
- [x] Common SSSE3/SSE4.1: pshufb, palignr, ptest, pmovsx/zx, pmin/pmax, pmulld, round*, blend*, pextr/pinsr, insertps
- [x] AVX/AVX2 encodings of all of the above, plus vzeroupper, broadcasts, vinsert/vextract128, vperm2*128, vpermd/ps, vpermil*, variable shifts
- [x] SSE3, SSSE3 horizontal/sign/mulhrs ops, rcp/rsqrt, masked moves, vbroadcastf128
- [ ] SSE4.2 string ops (pcmpistri), remaining SSE4.1 (dpps, mpsadbw...)
- [x] FMA3 (all forms), BMI1/BMI2, F16C, vpermq/vpermpd, vpblendd
- [ ] Remaining AVX2 (gathers, masked moves, vptest...)
- [ ] fxsave/xsave, MXCSR exception status flags
- [ ] Advertise SSSE3/SSE4.1/AVX/AVX2 in CPUID once each set is complete (currently only SSE/SSE2)
- [ ] x87 FPU (rare in x64, but CRT code uses it)
- [x] `bt/bts/btr/btc`, `bsf/bsr`, `tzcnt/lzcnt/popcnt`, `bswap`, `cmpxchg`/`cmpxchg8b`/`cmpxchg16b`, `xadd`, `shld/shrd`, `rcl/rcr`, `lods/scas/cmps` with `repe/repne`, `lahf/sahf`, `clc/stc/cmc`
- [x] 8/16-bit `mul/div`
- [ ] `movbe`, `rdrand`, `xgetbv`
- [ ] Differential testing against real hardware (run the same snippets natively on x86 and compare)

## M2: Performance (JIT)
- [ ] x86-64 to ARM64 block JIT, validated against the interpreter
- [ ] Use Apple Silicon's TSO memory-ordering mode for x86 memory semantics
- [ ] Block cache, invalidation on self-modifying code

## M3: OS layer
- [x] Basic virtual memory (`VirtualAlloc`/`VirtualFree`/`VirtualProtect`) and heaps (no protection or release yet)
- [x] C locale + stdio stream objects, kernel object handles (events/mutexes/semaphores; waits return signalled until threads exist), RtlCaptureContext, RtlLookupFunctionEntry, registry (empty)
- [x] Lazy guest memory: reserved address space only uses host RAM when touched
- [x] Xbox `XMemAlloc`/`XMemVirtualAlloc`
- [x] File I/O on the game folder, mounted read-only as G:\: `CreateFile`/`ReadFile` (including overlapped), seeking, sizes, attributes, directory searches, basic C stdio (`fopen`/`fread`/`fseek`...)
- [ ] I/O completion ports, `ReadFileEx`, and writable storage (saves, temporary files)
- [x] Emulated `xgameruntime.dll` loader entry points (`InitializeApiImplEx2`, `QueryApiImpl`, `XErrorReport`); every requested interface is logged in the run report
- [x] **GDK interfaces** behind `QueryApiImpl`: XTaskQueue, XAsync, XThread, XSystem, XGame, XGameRuntimeFeature
- [ ] More GDK interfaces (XUser, XGameSave, XPackage, XStore...), in the order titles request them
- [x] **Threads**: guest threads with their own stacks, TEBs and static TLS, cooperatively scheduled on one host thread (time slices + blocking); real waits on events/mutexes/semaphores/threads, critical sections, SRW locks, condition variables, WaitOnAddress; deadlock detection
- [x] C maths library on host libm (40+ functions, XMM argument passing)
- [ ] `printf` family (`__stdio_common_v*printf*`), `rand_s`, geo/locale names
- [ ] Parallel guest threads on host threads (after the JIT)
- [ ] Exception dispatch and unwinding (`RtlVirtualUnwind`, `RaiseException`, C++ `throw`)
- [x] DLL loading from the game folder and a user-chosen system libraries folder: exports, forwarders, base relocations, DllMain
- [x] Static TLS (`thread_local`) and TLS callbacks for the executable and DLLs
- [x] `GetModuleHandle` / `GetProcAddress` / `LoadLibrary` over loaded and emulated modules
- [x] C runtime start-up (`_initterm`, argc/argv, atexit...), process heap, `VirtualAlloc`, last-error, TLS/FLS slots, SLists, console output
- [x] Milestone: a complete real-world Rust/MSVC console program runs to completion (~280k instructions)
- [ ] Command-line arguments and environment for the guest

## M4: GPU
- [ ] Capture the D3D12 API surface used by games (via HLE of the D3D12 interface)
- [ ] Translate DXIL shaders to Metal Shading Language (e.g. via SPIR-V tooling or a custom path)
- [ ] Map resource binding, descriptor heaps, root signatures, pipelines and barriers onto Metal
- [ ] Mesh shaders, raytracing and sampler feedback (Metal has rough equivalents)

## M5: Audio / input
- [ ] Audio output via CoreAudio
- [ ] Game controllers via GameController.framework

## Non-goals
- Intel Macs, Windows or Linux. Sable is Apple Silicon only.
- Shipping or helping obtain keys, firmware, or decryption tools
- Online services
