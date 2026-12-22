#!/usr/bin/env bash
# rebuild krw.elf with official prebuilt ps5-payload-sdk v0.50
# sdk v0.50 crt already has the 14.20 branch (case 0x14200000) so no elf patch is needed
# usage: PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk ./build.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${PS5_PAYLOAD_SDK:?set PS5_PAYLOAD_SDK to ps5-payload-sdk v0.50}"
"$PS5_PAYLOAD_SDK/bin/prospero-clang" -Wall -Wextra -O2 -I"$HERE" -o "$HERE/krw_raw.elf" "$HERE/krw_payload.c"
"$PS5_PAYLOAD_SDK/bin/prospero-strip" -s "$HERE/krw_raw.elf" -o "$HERE/krw.elf"
sha256sum "$HERE/krw.elf"
