# Sable

**An experimental, open-source Xbox Series X|S emulator for Apple Silicon Macs.**

Sable targets **only** Apple Silicon (M1 and newer). There are no Intel Mac,
Windows or Linux builds. The whole design is built around ARM64 and Metal.

> ⚠️ **Status: early research. No commercial games run yet.** Sable can currently
> load a game executable, run integer x86-64 code in its interpreter, route OS
> calls through its high-level-emulation (HLE) layer, and open a Metal window.
> See [docs/ROADMAP.md](docs/ROADMAP.md) for what's missing.

## Legal

Sable is a clean-room emulator. It **does not include, download, or derive**
encryption keys, console firmware, system files or game content. You need your
own decrypted dumps of games you own. Issues or pull requests that link to or
contain copyrighted material, keys or ROMs will be closed.

"Xbox" and "Xbox Series X|S" are trademarks of Microsoft. This project is not
affiliated with or endorsed by Microsoft.

## Quick start

Requirements: an Apple Silicon Mac on macOS 13+, plus the Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/adamirshad/sable.git
cd sable
./start.command
```

`start.command` builds the executor the first time you run it, then opens the
**Sable launcher window**. From there you can:

- Click **Open Game…** (or press ⌘O) and pick your decrypted game folder or its `.exe` in the standard macOS file picker.
- **Drag** a game folder or file onto the window.
- Click **System Libraries…** (⌘L) once to choose the folder of system DLLs you dumped from your own console. Sable remembers it for every game.
- Click **Run Demo** (⌘D) to run the built-in test program, which checks that the whole pipeline works.

### How DLLs are found

For each function a game imports, Sable uses, in order:
1. its own implementation (OS-level functions such as memory, threads and files)
2. the real DLL, loaded from the **game's folder** first, then the **system libraries folder**
3. a stub that returns 0 and is listed as `[todo]` in the run report

`api-ms-win-crt-*` imports map to `ucrtbase.dll` if you have it. Core OS DLLs
(`ntdll`, `kernel32`, `kernelbase`, `kernelx`, `user32`...) are never loaded from
disk, because they talk to the console's kernel directly; Sable emulates them instead.
The setting is stored in `~/Library/Application Support/Sable/settings.ini`.

The window shows the result of each run. The full log, including the list of
unimplemented system calls, goes to the Terminal window.

You can also double-click `start.command` in Finder. The first time, right-click it and
choose **Open** so Gatekeeper allows it.

### Launcher files

| File | What it does |
|---|---|
| `start.command` | Double-click in Finder: finds or builds `sable` and opens the launcher window. `./start.command <path>` runs a game directly. |
| `start.sh` | Same as `start.command`, for running from Terminal |
| `config/sable.ini` | `game_path=` to skip the window and always run one game, `extra_args=` for executor flags |

macOS can't run Windows `.bat` files, so `start.command` is the Mac equivalent.
The launchers find the **executor** in `bin/sable` first, then `build/sable`. To
ship a prebuilt release, put the binary in `bin/`.

## The executor (`sable`)

```
sable                                # launcher window: pick a game folder or file
sable gui  [--open <path|demo>]      # same, optionally opening a game right away
sable run  <game-folder|game.exe> [--system-libs DIR] [--window] [--max-steps N] [--trace] [--verbose]
sable info <game-folder|game.exe> [--system-libs DIR]   # modules, imports, HLE coverage
sable make-demo <out.exe>            # write a tiny test executable
sable window [--frames N]            # Metal display smoke test
```

**What you can point it at:**
- **An extracted, decrypted game folder.** Sable reads `MicrosoftGame.config` to find the executable.
- **A single `.exe` from such a folder.**
- **An XVD/XVC container.** Sable detects it and explains that it must be decrypted first.

`sable info` and the report printed after every run list each import the game uses,
marked `[ok]` (implemented) or `[todo]`. That list is the main guide for what to
implement next.

## Building manually

```bash
./build.sh                 # clang++ only, no CMake needed
./build/sable_tests        # run the test suite
```

or with CMake:

```bash
cmake -B build && cmake --build build && ctest --test-dir build
```

## Architecture

```
src/
  core/     memory.*   sparse 4 KiB-paged guest address space
            module_loader.*  DLL search, loading, relocation, export linking
            settings.*       per-user settings (system libraries folder)
            runtime.*  wires loader + CPU + kernel together, sets up stack/TEB
  cpu/      x64_interpreter.*  reference x86-64 interpreter (integer subset)
  loader/   pe.*            PE32+ parser/mapper with bounds-checked reads
            game_package.*  folder / exe / XVD detection, MicrosoftGame.config
  kernel/   hle_kernel.*    import thunks -> C++ handlers (Windows x64 ABI)
            hle_file.cpp    file access on the read-only game drive (G:\)
            hle_gdk.cpp     GDK runtime: XTaskQueue, XAsync, XSystem, XGame
  gpu/      display_metal.mm  Cocoa + MetalKit window
  tools/    pe_builder.*    writes PE32+ executables/DLLs (tests, demo)
            demo_pe.*       builds the self-test executable
tests/      test_main.cpp   CPU, loader and end-to-end tests
```

See [docs/ROADMAP.md](docs/ROADMAP.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Sable is free software under the [GNU General Public License v3.0 or later](LICENSE).
If you distribute a modified version, you must release its source under the same license.
