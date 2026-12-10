#!/bin/bash
#
# Builds arm_test.c with src/shrincs for the device's CPU (ARM Cortex-M35P) in several
# configurations, and runs each on QEMU's Cortex-M33 (same instruction set, ARMv8-M Mainline):
#
#   - the code the device will run gives the reference's public keys and signatures, stateless
#     and stateful;
#   - how much stack the three public functions that compute really use there.
#
# Needs arm-none-eabi-gcc (with newlib) and qemu-system-arm; clang is used too if it can
# target ARM. Prints the per-function frame sizes the compiler reports (-fstack-usage) as well.
#
# The last configuration optimizes the module and the test together at link time, which is how
# the app is built. It needs an LLVM with llvm-lto next to its clang: set LLVM_BIN to its bin
# directory if it is not Homebrew's.

set -u
cd "$(dirname "$0")"

SRC=../../../src/shrincs
OUT=../build/arm
PYTHON=${PYTHON:-python3}
LLVM_BIN=${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}

for tool in arm-none-eabi-gcc qemu-system-arm; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIPPED: $tool is not installed"
        exit 0
    fi
done

mkdir -p "$OUT"
"$PYTHON" gen_vectors.py >"$OUT/vectors.h" || exit 1

REQUIRED=(-std=gnu11 -Wall -Wextra -Wshadow -Wvla -Wundef -Wformat=2 -Wwrite-strings -Werror)
ARM=(-mcpu=cortex-m35p -mthumb -mfloat-abi=soft)
SDK=(-fno-jump-tables -fshort-enums -funsigned-char -mno-unaligned-access -fdata-sections
     -ffunction-sections -fstack-protector-strong)
NEWLIB="$(arm-none-eabi-gcc -print-sysroot)/include"
CLANG_ARM=(--target=armv8m.main-none-eabi -isystem "$NEWLIB")

failures=0

# execute <directory>: runs the test.elf of the directory on QEMU.
execute() {
    local dir=$1
    # perl: a timeout, which macOS does not have as a command.
    perl -e 'alarm shift; exec @ARGV' 900 \
        qemu-system-arm -M mps2-an505 -cpu cortex-m33 -nographic -monitor none -serial none \
        -icount shift=0 -semihosting-config enable=on,target=native -kernel "$dir/test.elf" \
        | sed 's/^/   /'
    local status=${PIPESTATUS[0]}
    if [ "$status" -ne 0 ]; then
        echo "   FAILED (exit status $status)"
        failures=$((failures + 1))
    fi
}

# run <name> <compiler> <flags...>
run() {
    local name=$1 compiler=$2
    shift 2
    local dir="$OUT/$name"
    mkdir -p "$dir"
    echo "== $name: $compiler $*"
    if ! command -v "$compiler" >/dev/null 2>&1; then
        echo "   SKIPPED: $compiler is not installed"
        return
    fi
    "$compiler" "${ARM[@]}" "${REQUIRED[@]}" "$@" -fstack-usage -I"$SRC" \
        -c "$SRC/shrincs.c" -o "$dir/shrincs.o" || { failures=$((failures + 1)); return; }
    "$compiler" "${ARM[@]}" "${REQUIRED[@]}" "$@" -I"$SRC" -I"$OUT" \
        -c arm_test.c -o "$dir/arm_test.o" || { failures=$((failures + 1)); return; }
    arm-none-eabi-gcc "${ARM[@]}" -nostartfiles -Wl,--gc-sections -T mps2_an505.ld \
        "$dir/arm_test.o" "$dir/shrincs.o" -lc -lgcc -o "$dir/test.elf" \
        || { failures=$((failures + 1)); return; }

    execute "$dir"
    echo "   code size: $(arm-none-eabi-size "$dir/shrincs.o" | tail -1 | awk '{print $1}') bytes of text"
    echo "   frames (-fstack-usage), bytes:"
    sort -t "$(printf '\t')" -k2 -n -r "$dir/shrincs.su" | awk -F'\t' '{n=split($1,a,":"); printf "     %5d  %s\n", $2, a[n]}'
}

# run_lto <name> <flags...>: the same with $LLVM_BIN/clang -flto. There is no LLVM linker for
# this target here: llvm-lto does the link-time optimization of the two modules into one
# object, and the GNU linker the rest.
run_lto() {
    local name=$1
    shift
    local dir="$OUT/$name"
    mkdir -p "$dir"
    echo "== $name: $LLVM_BIN/clang $* -flto, then llvm-lto"
    if [ ! -x "$LLVM_BIN/clang" ] || [ ! -x "$LLVM_BIN/llvm-lto" ]; then
        echo "   SKIPPED: no clang and llvm-lto in $LLVM_BIN"
        return
    fi
    "$LLVM_BIN/clang" "${ARM[@]}" "${REQUIRED[@]}" "$@" -flto -I"$SRC" \
        -c "$SRC/shrincs.c" -o "$dir/shrincs.bc" || { failures=$((failures + 1)); return; }
    "$LLVM_BIN/clang" "${ARM[@]}" "${REQUIRED[@]}" "$@" -flto -I"$SRC" -I"$OUT" \
        -c arm_test.c -o "$dir/arm_test.bc" || { failures=$((failures + 1)); return; }
    "$LLVM_BIN/llvm-lto" -O2 --relocation-model=ropi --function-sections --data-sections \
        --exported-symbol=Reset_Handler --exported-symbol=main \
        --exported-symbol=__stack_chk_fail --exported-symbol=__stack_chk_guard \
        -o "$dir/lto.o" "$dir/arm_test.bc" "$dir/shrincs.bc" \
        || { failures=$((failures + 1)); return; }
    arm-none-eabi-gcc "${ARM[@]}" -nostartfiles -Wl,--gc-sections -T mps2_an505.ld \
        "$dir/lto.o" -lc -lgcc -o "$dir/test.elf" || { failures=$((failures + 1)); return; }
    execute "$dir"
}

run gcc-Os       arm-none-eabi-gcc -Os
run gcc-Os-sdk   arm-none-eabi-gcc -Os "${SDK[@]}"
run gcc-O2       arm-none-eabi-gcc -O2
run clang-Os     clang "${CLANG_ARM[@]}" -Os
run clang-Oz-sdk clang "${CLANG_ARM[@]}" -Oz "${SDK[@]}" -fropi
run_lto llvm-Oz-sdk-lto "${CLANG_ARM[@]}" -Oz "${SDK[@]}" -fropi

if [ "$failures" -ne 0 ]; then
    echo "$failures configuration(s) FAILED"
    exit 1
fi
echo "all ARM configurations passed"
