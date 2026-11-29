# Contributing

## Ground rules
- **Clean-room only.** Use public documentation (Intel/AMD manuals, Microsoft's public
  Win32/GDK/D3D12 docs) and black-box behaviour of your own hardware. Do not paste
  leaked SDK code or disassembly of copyrighted system files.
- **No keys, firmware, games or links to them**, in code, issues or PRs.
- **License:** contributions are accepted under GPL-3.0-or-later. New source files
  start with `// SPDX-License-Identifier: GPL-3.0-or-later`.

## Workflow
1. `./build.sh && ./build/sable_tests` must pass.
2. New CPU instructions need a test in `tests/test_main.cpp` with hand-assembled bytes and expected registers and flags.
3. New HLE functions go in `src/kernel/hle_kernel.cpp`: write the handler, then register it in `table()`.

## Finding what to work on
Run `sable info <your-dump>` or `sable run <your-dump>`. The report lists every
`[todo]` import, and the CPU prints the exact opcode bytes it can't decode yet.
