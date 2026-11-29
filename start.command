#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Sable launcher for macOS. Double-click in Finder, or run: ./start.command [game-path]
# Finds (or builds) the executor and starts the game you choose.
cd "$(dirname "$0")" || exit 1

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "Sable runs only on Apple Silicon Macs (M1 or newer)."
  read -r -n1 -p "Press any key to close."
  exit 1
fi

CONFIG="config/sable.ini"
cfg() { [ -f "$CONFIG" ] && grep -E "^$1=" "$CONFIG" | head -1 | cut -d= -f2-; }

# 1. Locate the executor
EXE=""
for candidate in ./bin/sable ./build/sable; do
  if [ -x "$candidate" ]; then EXE="$candidate"; break; fi
done
if [ -z "$EXE" ]; then
  echo "Executor not found - building it now..."
  ./build.sh || { echo "Build failed."; read -r -n1 -p "Press any key to close."; exit 1; }
  EXE=./build/sable
fi

# 2. Work out which game to run: argument > config > prompt
GAME="$1"
[ -z "$GAME" ] && GAME="$(cfg game_path)"
if [ -z "$GAME" ]; then
  echo
  echo "Drag your game folder (or its .exe) into this window, then press Enter."
  echo "Type 'demo' to run the built-in test program instead."
  read -r -p "> " GAME
fi
# Clean up drag-and-drop paths: escaped spaces, surrounding quotes, trailing space
GAME="$(printf '%s' "$GAME" | sed -e 's/\\ / /g' -e "s/^['\"]//" -e "s/['\"] *$//" -e 's/ *$//')"

if [ "$GAME" = "demo" ]; then
  "$EXE" make-demo build/demo.exe >/dev/null && GAME="build/demo.exe"
fi

if [ -z "$GAME" ]; then
  echo "No game selected."
  exit 1
fi

# 3. Launch
# shellcheck disable=SC2086  # extra_args is intentionally word-split
"$EXE" run "$GAME" $(cfg extra_args)
STATUS=$?
echo
read -r -n1 -p "Sable exited (code $STATUS). Press any key to close."
echo
exit $STATUS
