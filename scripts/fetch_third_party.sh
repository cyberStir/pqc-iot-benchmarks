#!/usr/bin/env bash
# Fetch the pinned third-party sources into benchmarks/third_party (see THIRD_PARTY.md).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p benchmarks/third_party
cd benchmarks/third_party

if [ ! -d PQClean ]; then git clone https://github.com/PQClean/PQClean.git; fi
git -C PQClean checkout 0586a824fc0d49df0b6b6e9179d8d15d06d0974f

if [ ! -d pico-sdk ]; then git clone https://github.com/raspberrypi/pico-sdk.git; fi
git -C pico-sdk checkout 079c6f39023649b154152db30f1d781e884879bc
git -C pico-sdk submodule update --init lib/mbedtls lib/tinyusb
echo "Done. Third-party sources are in benchmarks/third_party"
