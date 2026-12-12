#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

mkdir -p build

iverilog -g2012 -Wall -Wno-sensitivity-entire-vector \
    -o build/resample_6_7_sim.vvp \
    resample_6_7.v periodic_pause.v tb_resample_6_7.v

vvp build/resample_6_7_sim.vvp
