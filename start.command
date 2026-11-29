#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Sable launcher for macOS. Double-click in Finder, or run: ./start.command [game-path|demo]
# Finds (or builds) the executor, then opens the launcher window where you pick
# a game folder or file. Passing a path (or setting game_path in
# config/sable.ini) skips the picker and runs that game directly.
cd "$(dirname "$0")" || exit 1

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "Sable runs only on Apple Silicon Macs (M1 or newer)."
  read -r -n1 -p "Press any key to close."
  exit 1
fi

CONFIG="config/sable.ini"
cfg() { [ -f "$CONFIG" ] && grep -E "^$1=" "$CONFIG" | head -1 | cut -d= -f2-; }

# 1. Locate the executor (rebuild if any source is newer than the binary)
EXE=""
for candidate in ./bin/sable ./build/sable; do
  if [ -x "$candidate" ]; then EXE="$candidate"; break; fi
done
if [ "$EXE" = "./build/sable" ] && [ -n "$(find src tests -newer build/sable -type f 2>/dev/null | head -1)" ]; then
  EXE=""
fi
if [ -z "$EXE" ]; then
  echo "Building Sable..."
  ./build.sh || { echo "Build failed."; read -r -n1 -p "Press any key to close."; exit 1; }
  EXE=./build/sable
fi

# 2. Which game: argument > config > pick in the window
GAME="$1"
[ -z "$GAME" ] && GAME="$(cfg game_path)"

if [ -z "$GAME" ]; then
  "$EXE" gui
  exit $?
fi
if [ "$GAME" = "demo" ]; then
  "$EXE" gui --open demo
  exit $?
fi

# shellcheck disable=SC2086  # extra_args is intentionally word-split
"$EXE" run "$GAME" $(cfg extra_args)
STATUS=$?
echo
read -r -n1 -p "Sable exited (code $STATUS). Press any key to close."
echo
exit $STATUS
