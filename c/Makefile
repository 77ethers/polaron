CC      ?= gcc
CFLAGS  ?= -std=c99 -O3 -fPIC -Wall -Wextra -Werror -Wpedantic -Iinclude -Isrc
AR      ?= ar
SIMD    ?= auto

UNAME_M := $(shell uname -m)
ifeq ($(SIMD),auto)
  ifneq (,$(filter x86_64 amd64,$(UNAME_M)))
    USE_X86_SIMD = 1
  else
    USE_X86_SIMD = 0
  endif
else ifeq ($(SIMD),portable)
  USE_X86_SIMD = 0
else
  USE_X86_SIMD = 1
endif

PORTABLE_SRCS = \
	src/cpu_features.c \
	src/keccak.c \
	src/keccak_x4.c \
	src/polaron_arith.c \
	src/aes128.c \
	src/gf2_136.c \
	src/sha512.c \
	src/ed25519.c \
	src/polaron128f.c \
	src/polaron128s.c \
	src/polaron_hybrid.c

AVX2_SRCS   = src/keccak_x4_avx2.c src/polaron_arith_avx2.c src/polaron128s_avx2.c
AESNI_SRCS  = src/aes128_aesni.c
PCLMUL_SRCS = src/gf2_136_pclmul.c

ifeq ($(USE_X86_SIMD),1)
  OBJS = $(PORTABLE_SRCS:.c=.o) $(AVX2_SRCS:.c=.o) $(AESNI_SRCS:.c=.o) $(PCLMUL_SRCS:.c=.o)
  BASE_CFLAGS = $(CFLAGS)
else
  OBJS = $(PORTABLE_SRCS:.c=.o)
  BASE_CFLAGS = $(CFLAGS) -DPOLARON_NO_SIMD
endif

LIB              = libpolaron.a
TEST_BIN         = tests/test_polaron
TEST_128S_BIN    = tests/test_polaron128s
TEST_HYBRID_BIN  = tests/test_hybrid
TEST_SIMD_BIN    = tests/test_simd
TEST_DUDECT_BIN  = tests/test_dudect
TEST_CTGRIND_BIN = tests/test_ctgrind
CTGRIND_DIR      = ctgrind_build
DUDECT_FLAGS     ?=

ifeq ($(USE_X86_SIMD),1)
  CTGRIND_OBJS = \
	$(patsubst src/%.c,$(CTGRIND_DIR)/%.o,$(PORTABLE_SRCS)) \
	$(patsubst src/%.c,$(CTGRIND_DIR)/%.o,$(AVX2_SRCS)) \
	$(patsubst src/%.c,$(CTGRIND_DIR)/%.o,$(AESNI_SRCS)) \
	$(patsubst src/%.c,$(CTGRIND_DIR)/%.o,$(PCLMUL_SRCS))
else
  CTGRIND_OBJS = $(patsubst src/%.c,$(CTGRIND_DIR)/%.o,$(PORTABLE_SRCS))
endif

CTGRIND_CFLAGS = $(BASE_CFLAGS) -g -DPOLARON_CTGRIND

.PHONY: all test test-simd test-128s test-hybrid test-dudect test-ctgrind clean

all: $(LIB)

src/%_avx2.o: src/%_avx2.c
	$(CC) $(BASE_CFLAGS) -mavx2 -c $< -o $@

src/%_aesni.o: src/%_aesni.c
	$(CC) $(BASE_CFLAGS) -maes -c $< -o $@

src/%_pclmul.o: src/%_pclmul.c
	$(CC) $(BASE_CFLAGS) -mpclmul -c $< -o $@

%.o: %.c
	$(CC) $(BASE_CFLAGS) -c $< -o $@

$(CTGRIND_DIR):
	mkdir -p $(CTGRIND_DIR)

$(CTGRIND_DIR)/%_avx2.o: src/%_avx2.c | $(CTGRIND_DIR)
	$(CC) $(CTGRIND_CFLAGS) -mavx2 -c $< -o $@

$(CTGRIND_DIR)/%_aesni.o: src/%_aesni.c | $(CTGRIND_DIR)
	$(CC) $(CTGRIND_CFLAGS) -maes -c $< -o $@

$(CTGRIND_DIR)/%_pclmul.o: src/%_pclmul.c | $(CTGRIND_DIR)
	$(CC) $(CTGRIND_CFLAGS) -mpclmul -c $< -o $@

$(CTGRIND_DIR)/%.o: src/%.c | $(CTGRIND_DIR)
	$(CC) $(CTGRIND_CFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

$(TEST_BIN): $(LIB) tests/test_polaron.c
	$(CC) $(BASE_CFLAGS) tests/test_polaron.c $(LIB) -o $@

$(TEST_128S_BIN): $(LIB) tests/test_polaron128s.c
	$(CC) $(BASE_CFLAGS) tests/test_polaron128s.c $(LIB) -o $@

$(TEST_HYBRID_BIN): $(LIB) tests/test_hybrid.c
	$(CC) $(BASE_CFLAGS) tests/test_hybrid.c $(LIB) -o $@

$(TEST_SIMD_BIN): $(LIB) tests/test_simd.c
	$(CC) $(BASE_CFLAGS) tests/test_simd.c $(LIB) -o $@

$(TEST_DUDECT_BIN): $(LIB) tests/test_dudect.c
	$(CC) $(BASE_CFLAGS) tests/test_dudect.c $(LIB) -lm -o $@

$(TEST_CTGRIND_BIN): $(CTGRIND_OBJS) tests/test_ctgrind.c
	$(CC) $(CTGRIND_CFLAGS) tests/test_ctgrind.c $(CTGRIND_OBJS) -o $@

test-simd: $(TEST_SIMD_BIN)
	./$(TEST_SIMD_BIN)

test-128s: $(TEST_128S_BIN)
	./$(TEST_128S_BIN) ../test_vectors/polaron128s_kat.json

test-hybrid: $(TEST_HYBRID_BIN)
	./$(TEST_HYBRID_BIN) ../test_vectors/polaron_hybrid_kat.json

test-dudect: $(TEST_DUDECT_BIN)
	./$(TEST_DUDECT_BIN) --selftest
	./$(TEST_DUDECT_BIN) $(DUDECT_FLAGS)

test-ctgrind: $(TEST_CTGRIND_BIN)
	valgrind --error-exitcode=1 --track-origins=yes --leak-check=full ./$(TEST_CTGRIND_BIN)

test: $(TEST_BIN) $(TEST_128S_BIN) $(TEST_HYBRID_BIN) $(TEST_SIMD_BIN)
	./$(TEST_SIMD_BIN)
	./$(TEST_BIN) ../test_vectors/polaron128f_kat.json
	./$(TEST_128S_BIN) ../test_vectors/polaron128s_kat.json
	./$(TEST_HYBRID_BIN) ../test_vectors/polaron_hybrid_kat.json

clean:
	rm -rf $(CTGRIND_DIR)
	rm -f $(PORTABLE_SRCS:.c=.o) $(AVX2_SRCS:.c=.o) $(AESNI_SRCS:.c=.o) $(PCLMUL_SRCS:.c=.o) $(LIB) $(TEST_BIN) $(TEST_128S_BIN) $(TEST_HYBRID_BIN) $(TEST_SIMD_BIN) $(TEST_DUDECT_BIN) $(TEST_CTGRIND_BIN)
