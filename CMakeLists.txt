# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)

# Apple Silicon only.
if(NOT APPLE)
  message(FATAL_ERROR "Sable supports only macOS on Apple Silicon.")
endif()
set(CMAKE_OSX_ARCHITECTURES arm64 CACHE STRING "" FORCE)
set(CMAKE_OSX_DEPLOYMENT_TARGET 13.0 CACHE STRING "")

project(Sable VERSION 0.1.0 LANGUAGES CXX OBJCXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

add_library(sable_core STATIC
  src/core/memory.cpp
  src/core/runtime.cpp
  src/core/module_loader.cpp
  src/core/settings.cpp
  src/cpu/x64_interpreter.cpp
  src/cpu/x64_simd.cpp
  src/loader/pe.cpp
  src/loader/game_package.cpp
  src/kernel/hle_kernel.cpp
  src/kernel/hle_win32.cpp
  src/kernel/hle_file.cpp
  src/kernel/hle_gdk.cpp
  src/kernel/hle_threads.cpp
  src/kernel/threads.cpp
  src/kernel/hle_crt_math.cpp
  src/kernel/guest_heap.cpp
  src/tools/demo_pe.cpp
  src/tools/pe_builder.cpp
)
target_include_directories(sable_core PUBLIC src)
target_compile_options(sable_core PRIVATE -Wall -Wextra)

add_library(sable_display STATIC src/gpu/display_metal.mm)
target_include_directories(sable_display PUBLIC src)
target_compile_options(sable_display PRIVATE -fobjc-arc)
target_link_libraries(sable_display PUBLIC
  "-framework Cocoa" "-framework Metal" "-framework MetalKit" "-framework QuartzCore")

add_executable(sable src/main.cpp)
target_link_libraries(sable PRIVATE sable_core sable_display)

enable_testing()
add_executable(sable_tests tests/test_main.cpp)
target_link_libraries(sable_tests PRIVATE sable_core)
add_test(NAME sable_tests COMMAND sable_tests)
