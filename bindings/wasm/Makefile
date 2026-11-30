CLANG   ?= clang
WASM_LD ?= wasm-ld

C_ROOT = ../../c
BUILD  = build
DIST   = dist

WASM_CFLAGS = \
	--target=wasm32 \
	-std=c99 -O3 -ffreestanding -nostdlib \
	-Wall -Wextra -Werror -Wpedantic \
	-DPOLARON_NO_SIMD \
	-Ic_shim -I$(C_ROOT)/include -I$(C_ROOT)/src

CORE_SRCS = \
	cpu_features.c \
	keccak.c \
	keccak_x4.c \
	polaron_arith.c \
	aes128.c \
	gf2_136.c \
	sha512.c \
	ed25519.c \
	polaron128f.c \
	polaron128s.c \
	polaron_hybrid.c

CORE_OBJS = $(patsubst %.c,$(BUILD)/%.o,$(CORE_SRCS))
ENTRY_OBJ = $(BUILD)/wasm_entry.o
WASM_OUT  = $(DIST)/polaron.wasm

.PHONY: all test clean

all: $(WASM_OUT)

$(BUILD) $(DIST):
	mkdir -p $@

$(BUILD)/%.o: $(C_ROOT)/src/%.c | $(BUILD)
	$(CLANG) $(WASM_CFLAGS) -c $< -o $@

$(ENTRY_OBJ): c_shim/wasm_entry.c c_shim/string.h | $(BUILD)
	$(CLANG) $(WASM_CFLAGS) -fno-builtin -c $< -o $@

$(WASM_OUT): $(CORE_OBJS) $(ENTRY_OBJ) | $(DIST)
	$(WASM_LD) \
		--no-entry \
		--export-dynamic \
		--gc-sections \
		--strip-all \
		-z stack-size=1048576 \
		--initial-memory=2097152 \
		--max-memory=16777216 \
		$(CORE_OBJS) $(ENTRY_OBJ) -o $@
	@ls -lh $@

test: $(WASM_OUT)
	node --test test/kat.test.mjs

clean:
	rm -rf $(BUILD) $(DIST)
