#!/bin/sh
# Builds argon2id.wasm from argon2id.c and prints its base64 (the value of ARGON2_WASM_B64 in main.js).
# Reproducible: with clang 18.1.3 (Ubuntu 24.04: apt install clang lld) the output is byte-identical.
set -e
cd "$(dirname "$0")"
clang --target=wasm32 -mcpu=mvp -O2 -nostdlib -ffreestanding -fno-builtin \
  -Wl,--no-entry -Wl,--export=__heap_base -Wl,--strip-all -Wl,-z,stack-size=65536 \
  -o argon2id.wasm argon2id.c
base64 -w0 argon2id.wasm > argon2id.wasm.b64
sha256sum argon2id.wasm
