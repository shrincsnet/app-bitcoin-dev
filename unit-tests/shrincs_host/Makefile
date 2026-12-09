# Host tests of src/shrincs against the reference implementation of SHRINCS.
#
#   make            build the two host test programs into build/
#   make test       build, then run the whole comparison with the reference (a few minutes)
#   make quick      build, then run a reduced comparison (half a minute)
#   make sanitize   the reduced comparison, with the module built with ASan and UBSan
#   make warnings   compile the module alone with every available compiler, host and ARM
#   make arm        run the module, built for the device's CPU, on QEMU: same comparison,
#                   plus its real stack usage and instruction counts
#                   (needs arm-none-eabi-gcc and qemu-system-arm)
#   make check      all of the above
#   make clean
#
# This is not part of the CMake unit tests of the parent directory, on purpose.

SRC_DIR := ../../src/shrincs
BUILD   := build

CC      ?= cc
PYTHON  ?= python3
OPT     ?= -Os
WARN    := -std=gnu11 -Wall -Wextra -Wshadow -Wvla -Wundef -Wformat=2 -Wwrite-strings -Werror

SANITIZE := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g

.PHONY: all test quick sanitize warnings arm check clean

all: $(BUILD)/shrincs_host $(BUILD)/shrincs_internals

$(BUILD):
	mkdir -p $(BUILD)

# The module, compiled as the app compiles it, plus the compression counter.
$(BUILD)/shrincs.o: $(SRC_DIR)/shrincs.c $(SRC_DIR)/shrincs.h | $(BUILD)
	$(CC) $(WARN) $(OPT) -DSHRINCS_COUNT_COMPRESSIONS -I$(SRC_DIR) -c $< -o $@

$(BUILD)/shrincs_host: shrincs_host.c $(BUILD)/shrincs.o $(SRC_DIR)/shrincs.h
	$(CC) $(WARN) $(OPT) -I$(SRC_DIR) shrincs_host.c $(BUILD)/shrincs.o -o $@

# Includes shrincs.c to reach its static functions; some are unused there.
$(BUILD)/shrincs_internals: shrincs_internals.c $(SRC_DIR)/shrincs.c $(SRC_DIR)/shrincs.h | $(BUILD)
	$(CC) $(WARN) -Wno-unused-function $(OPT) -I$(SRC_DIR) shrincs_internals.c -o $@

# The same two programs, instrumented.
$(BUILD)/san/shrincs_host: shrincs_host.c $(SRC_DIR)/shrincs.c $(SRC_DIR)/shrincs.h | $(BUILD)
	mkdir -p $(BUILD)/san
	$(CC) $(WARN) -O1 $(SANITIZE) -DSHRINCS_COUNT_COMPRESSIONS -I$(SRC_DIR) \
		shrincs_host.c $(SRC_DIR)/shrincs.c -o $@

$(BUILD)/san/shrincs_internals: shrincs_internals.c $(SRC_DIR)/shrincs.c $(SRC_DIR)/shrincs.h | $(BUILD)
	mkdir -p $(BUILD)/san
	$(CC) $(WARN) -Wno-unused-function -O1 $(SANITIZE) -I$(SRC_DIR) shrincs_internals.c -o $@

test: all
	$(PYTHON) test_shrincs_host.py

quick: all
	$(PYTHON) test_shrincs_host.py --quick

sanitize: $(BUILD)/san/shrincs_host $(BUILD)/san/shrincs_internals
	$(PYTHON) test_shrincs_host.py --quick --bindir $(BUILD)/san

warnings: | $(BUILD)
	./check_warnings.sh

arm: | $(BUILD)
	./arm/run.sh

check: warnings test sanitize arm

clean:
	rm -rf $(BUILD)
