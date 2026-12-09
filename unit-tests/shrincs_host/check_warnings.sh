#!/bin/bash
#
# Compiles src/shrincs/shrincs.c alone, with -Werror and the warnings the app is built with,
# with every C compiler found on this machine: the host's, and those that target the device
# (ARM Cortex-M35P). Prints one line per compiler and configuration; fails if one fails.
#
# Compilers that are not installed are reported as skipped, not as failures.

set -u
cd "$(dirname "$0")"

SRC=../../src/shrincs/shrincs.c
OUT=build/warnings
mkdir -p "$OUT"

# The flags asked of this module.
REQUIRED=(-std=gnu11 -Wall -Wextra -Wshadow -Wvla -Wundef -Wformat=2 -Wwrite-strings -Werror)
# More than asked: the module is also kept clean under these.
STRICT=(-Wpedantic -Wconversion -Wsign-conversion -Wcast-qual -Wcast-align -Wstrict-prototypes
        -Wmissing-prototypes -Wimplicit-fallthrough -Wdouble-promotion -Wnull-dereference)
ARM=(-mcpu=cortex-m35p -mthumb)
# What the Ledger SDK passes that changes the generated code.
SDK=(-fno-jump-tables -fshort-enums -funsigned-char -mno-unaligned-access -fdata-sections
     -ffunction-sections -fstack-protector-strong)

failures=0
n=0

# try <label> <compiler> <flags...>
try() {
    local label=$1 compiler=$2
    shift 2
    n=$((n + 1))
    if ! command -v "$compiler" >/dev/null 2>&1; then
        printf '  [SKIP] %-58s %s is not installed\n' "$label" "$compiler"
        return
    fi
    if "$compiler" "$@" -c "$SRC" -o "$OUT/$n.o" 2>"$OUT/$n.log"; then
        printf '  [ OK ] %-58s %s\n' "$label" "$("$compiler" --version | head -1)"
    else
        printf '  [FAIL] %-58s\n' "$label"
        sed 's/^/         /' "$OUT/$n.log"
        failures=$((failures + 1))
    fi
}

echo "host"
try "cc -Os"                              cc "${REQUIRED[@]}" -Os
try "cc -O2"                              cc "${REQUIRED[@]}" -O2
try "cc -O0"                              cc "${REQUIRED[@]}" -O0
try "cc -Os, stricter warnings"           cc "${REQUIRED[@]}" "${STRICT[@]}" -Os
try "cc -Os -DSHRINCS_COUNT_COMPRESSIONS" cc "${REQUIRED[@]}" -Os -DSHRINCS_COUNT_COMPRESSIONS
try "cc -Os, balanced depth 64 supported" cc "${REQUIRED[@]}" -Os -DSHRINCS_BALANCED_DEPTH_SUPPORTED=64
try "cc -Os, balanced depth 0 supported"  cc "${REQUIRED[@]}" -Os -DSHRINCS_BALANCED_DEPTH_SUPPORTED=0
try "gcc -Os"                             gcc "${REQUIRED[@]}" -Os

echo "ARM Cortex-M35P, GCC"
try "arm-none-eabi-gcc -Os"                    arm-none-eabi-gcc "${ARM[@]}" "${REQUIRED[@]}" -Os
try "arm-none-eabi-gcc -Os, SDK flags"         arm-none-eabi-gcc "${ARM[@]}" "${REQUIRED[@]}" "${SDK[@]}" -Os
try "arm-none-eabi-gcc -Os, stricter warnings" arm-none-eabi-gcc "${ARM[@]}" "${REQUIRED[@]}" "${STRICT[@]}" -Os
try "arm-none-eabi-gcc -O2"                    arm-none-eabi-gcc "${ARM[@]}" "${REQUIRED[@]}" -O2

# clang has no C library for a bare-metal target: borrow the headers of the GNU toolchain.
echo "ARM Cortex-M35P, clang"
newlib=""
if command -v arm-none-eabi-gcc >/dev/null 2>&1; then
    newlib="$(arm-none-eabi-gcc -print-sysroot)/include"
fi
CLANG_ARM=(--target=armv8m.main-none-eabi "${ARM[@]}")
if [ -n "$newlib" ] && [ -f "$newlib/string.h" ]; then
    CLANG_ARM+=(-isystem "$newlib")
fi
for clang in clang /opt/homebrew/opt/llvm/bin/clang; do
    try "$clang -Os"                    "$clang" "${CLANG_ARM[@]}" "${REQUIRED[@]}" -Os
    try "$clang -Oz, SDK flags, -fropi" "$clang" "${CLANG_ARM[@]}" "${REQUIRED[@]}" "${SDK[@]}" -fropi -Oz
    try "$clang -Os, stricter warnings" "$clang" "${CLANG_ARM[@]}" "${REQUIRED[@]}" "${STRICT[@]}" -Os
done

# The module is asked to be C11, but uses nothing that C99 lacks: an older -std of the SDK's
# would not break it.
echo "C99"
try "cc -std=gnu99 -Os"                           cc "${REQUIRED[@]}" -std=gnu99 -Os
try "cc -std=c99 -Wpedantic -Os"                  cc "${REQUIRED[@]}" -std=c99 -Wpedantic -Os
try "arm-none-eabi-gcc -std=gnu99 -Os, SDK flags" arm-none-eabi-gcc "${ARM[@]}" "${REQUIRED[@]}" "${SDK[@]}" -std=gnu99 -Os
try "clang -std=gnu99 -Oz, SDK flags, -fropi"     clang "${CLANG_ARM[@]}" "${REQUIRED[@]}" "${SDK[@]}" -std=gnu99 -fropi -Oz

echo "other GCC targets (not the device; more front ends and word sizes)"
try "x86_64-linux-musl-gcc -Os"   x86_64-linux-musl-gcc "${REQUIRED[@]}" -Os
try "riscv64-unknown-elf-gcc -Os" riscv64-unknown-elf-gcc "${REQUIRED[@]}" -Os

if command -v arm-none-eabi-size >/dev/null 2>&1; then
    echo "size of the module for the device (arm-none-eabi-gcc -Os, then with the SDK flags)"
    arm-none-eabi-size "$OUT/9.o" "$OUT/10.o" | sed 's/^/  /'
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures configuration(s) FAILED"
    exit 1
fi
echo "no warnings"
