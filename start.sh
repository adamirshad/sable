#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Same as start.command, for running from a terminal.
exec "$(dirname "$0")/start.command" "$@"
