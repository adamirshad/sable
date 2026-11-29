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
- [ ] **SSE/SSE2/SSE4 and AVX/AVX2** (XMM/YMM registers). This is the biggest gap.
- [ ] x87 FPU (rare in x64, but CRT code uses it)
- [ ] `bt/bts/btr`, `bsf/bsr`, `tzcnt/lzcnt/popcnt`, `bswap`, `cmpxchg`, `xadd`, `rcl/rcr`
- [ ] Differential testing against real hardware (run the same snippets natively on x86 and compare)

## M2: Performance (JIT)
- [ ] x86-64 to ARM64 block JIT, validated against the interpreter
- [ ] Use Apple Silicon's TSO memory-ordering mode for x86 memory semantics
- [ ] Block cache, invalidation on self-modifying code

## M3: OS layer
- [ ] Virtual memory (`VirtualAlloc`/`VirtualFree`/`VirtualProtect`), heaps
- [ ] Threads, TLS, events/mutexes/semaphores, waits (many guest threads mapped onto host threads)
- [ ] File I/O mapped onto the game folder
- [ ] DLL loading (game-shipped DLLs) with base relocations
- [ ] GDK runtime (`XGameRuntime*`, `XUser*`, `XTaskQueue*`, `XGameSave*`) implemented from the public GDK documentation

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
