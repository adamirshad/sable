#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the executor and tests with clang++ directly (no CMake required).
# Apple Silicon Macs only. CMake users: cmake -B build && cmake --build build
set -euo pipefail
cd "$(dirname "$0")"

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "error: Sable builds only on Apple Silicon Macs (arm64 macOS)." >&2
  exit 1
fi

mkdir -p build/obj
CXX="${CXX:-clang++}"
CXXFLAGS="-std=c++20 -O2 -g -Wall -Wextra -arch arm64 -mmacosx-version-min=13.0 -Isrc"
CORE="src/core/memory.cpp src/core/runtime.cpp src/core/module_loader.cpp src/core/settings.cpp src/cpu/x64_interpreter.cpp src/cpu/x64_simd.cpp src/loader/pe.cpp \
      src/loader/game_package.cpp src/kernel/hle_kernel.cpp src/kernel/hle_win32.cpp src/kernel/hle_file.cpp src/kernel/hle_gdk.cpp src/kernel/hle_threads.cpp src/kernel/threads.cpp src/kernel/hle_crt_math.cpp src/kernel/guest_heap.cpp src/tools/demo_pe.cpp src/tools/pe_builder.cpp"

OBJS=()
for f in $CORE; do
  o="build/obj/$(basename "${f%.*}").o"
  "$CXX" $CXXFLAGS -c "$f" -o "$o"
  OBJS+=("$o")
done
"$CXX" $CXXFLAGS -x objective-c++ -fobjc-arc -c src/gpu/display_metal.mm -o build/obj/display.o

LIBS="-framework Cocoa -framework Metal -framework MetalKit -framework QuartzCore"
"$CXX" $CXXFLAGS src/main.cpp "${OBJS[@]}" build/obj/display.o $LIBS -o build/sable
"$CXX" $CXXFLAGS tests/test_main.cpp "${OBJS[@]}" -o build/sable_tests
echo "built build/sable and build/sable_tests"
