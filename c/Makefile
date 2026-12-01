CC           ?= gcc
CFLAGS       ?= -std=c99 -O3 -fPIC -Wall -Wextra -Werror -Wpedantic
EXTRA_CFLAGS ?=
LDFLAGS      ?=
AR           ?= ar
SIMD         ?= auto

UNAME_M := $(shell uname -m)
ifeq ($(SIMD),auto)
  ifneq (,$(filter x86_64 amd64,$(UNAME_M)))
    USE_X86_SIMD = 1
  else
    USE_X86_SIMD = 0
  endif
else ifneq (,$(filter portable 0,$(SIMD)))
  USE_X86_SIMD = 0
else ifneq (,$(filter x86 simd 1,$(SIMD)))
  USE_X86_SIMD = 1
else
  $(error Unsupported SIMD='$(SIMD)'. Expected: auto, portable, 0, x86, simd, or 1)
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

INC_CFLAGS = -Iinclude -Isrc

ifeq ($(USE_X86_SIMD),1)
  ALL_SRCS = $(PORTABLE_SRCS) $(AVX2_SRCS) $(AESNI_SRCS) $(PCLMUL_SRCS)
  OBJS = $(ALL_SRCS:.c=.o)
  BASE_CFLAGS = $(CFLAGS) $(INC_CFLAGS) $(EXTRA_CFLAGS)
  SAN_BASE_CFLAGS = -std=c99 -O2 -g -fPIC -Wall -Wextra -Werror -Wpedantic $(INC_CFLAGS) $(EXTRA_CFLAGS)
else
  ALL_SRCS = $(PORTABLE_SRCS)
  OBJS = $(ALL_SRCS:.c=.o)
  BASE_CFLAGS = $(CFLAGS) $(INC_CFLAGS) $(EXTRA_CFLAGS) -DPOLARON_NO_SIMD
  SAN_BASE_CFLAGS = -std=c99 -O2 -g -fPIC -Wall -Wextra -Werror -Wpedantic $(INC_CFLAGS) $(EXTRA_CFLAGS) -DPOLARON_NO_SIMD
endif

LIB                = libpolaron.a
TEST_BIN           = tests/test_polaron
TEST_128S_BIN      = tests/test_polaron128s
TEST_HYBRID_BIN    = tests/test_hybrid
TEST_SIMD_BIN      = tests/test_simd
TEST_STRESS_BIN    = tests/test_stress
TEST_DUDECT_BIN    = tests/test_dudect
TEST_CTGRIND_BIN   = tests/test_ctgrind
TEST_TSAN_BIN      = tests/test_tsan
FUZZ_VERIFY_LF_BIN = tests/fuzz_verify_lf

CTGRIND_DIR        = ctgrind_build
ASAN_DIR           = asan_build
TSAN_DIR           = tsan_build
FUZZ_DIR           = fuzz_build

DUDECT_FLAGS          ?=
FUZZ_FLAGS            ?= -max_total_time=30 -max_len=8192 -seed=1
FUZZ_STANDALONE_ITERS ?= $(if $(filter 1,$(USE_X86_SIMD)),1500,350)

CTGRIND_OBJS = $(patsubst src/%.c,$(CTGRIND_DIR)/%.o,$(ALL_SRCS))
ASAN_OBJS    = $(patsubst src/%.c,$(ASAN_DIR)/%.o,$(ALL_SRCS))
TSAN_OBJS    = $(patsubst src/%.c,$(TSAN_DIR)/%.o,$(ALL_SRCS))
FUZZ_OBJS    = $(patsubst src/%.c,$(FUZZ_DIR)/%.o,$(ALL_SRCS))

CTGRIND_CFLAGS  = $(BASE_CFLAGS) -g -DPOLARON_CTGRIND
ASAN_CFLAGS     = $(SAN_BASE_CFLAGS) -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
TSAN_CFLAGS     = $(SAN_BASE_CFLAGS) -fsanitize=thread -pthread
FUZZ_OBJ_CFLAGS = $(SAN_BASE_CFLAGS) -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
FUZZ_BIN_CFLAGS = $(SAN_BASE_CFLAGS) -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all

ASAN_ENV = ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:strict_string_checks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1

ASAN_BINS = \
	$(ASAN_DIR)/test_simd \
	$(ASAN_DIR)/test_polaron \
	$(ASAN_DIR)/test_polaron128s \
	$(ASAN_DIR)/test_hybrid \
	$(ASAN_DIR)/test_stress \
	$(ASAN_DIR)/fuzz_verify

.PHONY: all test test-simd test-128s test-hybrid test-stress test-dudect test-ctgrind test-asan test-tsan fuzz-libfuzzer clean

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

$(ASAN_DIR):
	mkdir -p $(ASAN_DIR)

$(ASAN_DIR)/%_avx2.o: src/%_avx2.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) -mavx2 -c $< -o $@

$(ASAN_DIR)/%_aesni.o: src/%_aesni.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) -maes -c $< -o $@

$(ASAN_DIR)/%_pclmul.o: src/%_pclmul.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) -mpclmul -c $< -o $@

$(ASAN_DIR)/%.o: src/%.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) -c $< -o $@

$(TSAN_DIR):
	mkdir -p $(TSAN_DIR)

$(TSAN_DIR)/%_avx2.o: src/%_avx2.c | $(TSAN_DIR)
	$(CC) $(TSAN_CFLAGS) -mavx2 -c $< -o $@

$(TSAN_DIR)/%_aesni.o: src/%_aesni.c | $(TSAN_DIR)
	$(CC) $(TSAN_CFLAGS) -maes -c $< -o $@

$(TSAN_DIR)/%_pclmul.o: src/%_pclmul.c | $(TSAN_DIR)
	$(CC) $(TSAN_CFLAGS) -mpclmul -c $< -o $@

$(TSAN_DIR)/%.o: src/%.c | $(TSAN_DIR)
	$(CC) $(TSAN_CFLAGS) -c $< -o $@

$(FUZZ_DIR):
	mkdir -p $(FUZZ_DIR)

$(FUZZ_DIR)/%_avx2.o: src/%_avx2.c | $(FUZZ_DIR)
	$(CC) $(FUZZ_OBJ_CFLAGS) -mavx2 -c $< -o $@

$(FUZZ_DIR)/%_aesni.o: src/%_aesni.c | $(FUZZ_DIR)
	$(CC) $(FUZZ_OBJ_CFLAGS) -maes -c $< -o $@

$(FUZZ_DIR)/%_pclmul.o: src/%_pclmul.c | $(FUZZ_DIR)
	$(CC) $(FUZZ_OBJ_CFLAGS) -mpclmul -c $< -o $@

$(FUZZ_DIR)/%.o: src/%.c | $(FUZZ_DIR)
	$(CC) $(FUZZ_OBJ_CFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

$(TEST_BIN): $(LIB) tests/test_polaron.c
	$(CC) $(BASE_CFLAGS) tests/test_polaron.c $(LIB) $(LDFLAGS) -o $@

$(TEST_128S_BIN): $(LIB) tests/test_polaron128s.c
	$(CC) $(BASE_CFLAGS) tests/test_polaron128s.c $(LIB) $(LDFLAGS) -o $@

$(TEST_HYBRID_BIN): $(LIB) tests/test_hybrid.c
	$(CC) $(BASE_CFLAGS) tests/test_hybrid.c $(LIB) $(LDFLAGS) -o $@

$(TEST_SIMD_BIN): $(LIB) tests/test_simd.c
	$(CC) $(BASE_CFLAGS) tests/test_simd.c $(LIB) $(LDFLAGS) -o $@

$(TEST_STRESS_BIN): $(LIB) tests/test_stress.c
	$(CC) $(BASE_CFLAGS) tests/test_stress.c $(LIB) $(LDFLAGS) -o $@

$(TEST_DUDECT_BIN): $(LIB) tests/test_dudect.c
	$(CC) $(BASE_CFLAGS) tests/test_dudect.c $(LIB) -lm $(LDFLAGS) -o $@

$(TEST_CTGRIND_BIN): $(CTGRIND_OBJS) tests/test_ctgrind.c
	$(CC) $(CTGRIND_CFLAGS) tests/test_ctgrind.c $(CTGRIND_OBJS) $(LDFLAGS) -o $@

$(ASAN_DIR)/test_simd: $(ASAN_OBJS) tests/test_simd.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_simd.c $(ASAN_OBJS) $(LDFLAGS) -o $@

$(ASAN_DIR)/test_polaron: $(ASAN_OBJS) tests/test_polaron.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_polaron.c $(ASAN_OBJS) $(LDFLAGS) -o $@

$(ASAN_DIR)/test_polaron128s: $(ASAN_OBJS) tests/test_polaron128s.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_polaron128s.c $(ASAN_OBJS) $(LDFLAGS) -o $@

$(ASAN_DIR)/test_hybrid: $(ASAN_OBJS) tests/test_hybrid.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_hybrid.c $(ASAN_OBJS) $(LDFLAGS) -o $@

$(ASAN_DIR)/test_stress: $(ASAN_OBJS) tests/test_stress.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_stress.c $(ASAN_OBJS) $(LDFLAGS) -o $@

$(ASAN_DIR)/fuzz_verify: $(ASAN_OBJS) tests/fuzz_verify.c | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) -DPOLARON_FUZZ_STANDALONE tests/fuzz_verify.c $(ASAN_OBJS) $(LDFLAGS) -o $@

$(TEST_TSAN_BIN): $(TSAN_OBJS) tests/test_tsan.c
	$(CC) $(TSAN_CFLAGS) tests/test_tsan.c $(TSAN_OBJS) $(LDFLAGS) -o $@

$(FUZZ_VERIFY_LF_BIN): $(FUZZ_OBJS) tests/fuzz_verify.c
	$(CC) $(FUZZ_BIN_CFLAGS) tests/fuzz_verify.c $(FUZZ_OBJS) $(LDFLAGS) -o $@

test-simd: $(TEST_SIMD_BIN)
	./$(TEST_SIMD_BIN)

test-128s: $(TEST_128S_BIN)
	./$(TEST_128S_BIN) ../test_vectors/polaron128s_kat.json

test-hybrid: $(TEST_HYBRID_BIN)
	./$(TEST_HYBRID_BIN) ../test_vectors/polaron_hybrid_kat.json

test-stress: $(TEST_STRESS_BIN)
	./$(TEST_STRESS_BIN)

test-dudect: $(TEST_DUDECT_BIN)
	./$(TEST_DUDECT_BIN) --selftest
	./$(TEST_DUDECT_BIN) $(DUDECT_FLAGS)

test-ctgrind: $(TEST_CTGRIND_BIN)
	valgrind --error-exitcode=1 --track-origins=yes --leak-check=full ./$(TEST_CTGRIND_BIN)

test-asan: $(ASAN_BINS)
	$(ASAN_ENV) ./$(ASAN_DIR)/test_simd
	$(ASAN_ENV) ./$(ASAN_DIR)/test_polaron ../test_vectors/polaron128f_kat.json
	$(ASAN_ENV) ./$(ASAN_DIR)/test_polaron128s ../test_vectors/polaron128s_kat.json
	$(ASAN_ENV) ./$(ASAN_DIR)/test_hybrid ../test_vectors/polaron_hybrid_kat.json
	$(ASAN_ENV) ./$(ASAN_DIR)/test_stress
	$(ASAN_ENV) ./$(ASAN_DIR)/fuzz_verify -n $(FUZZ_STANDALONE_ITERS)

test-tsan: $(TEST_TSAN_BIN)
	./$(TEST_TSAN_BIN)

fuzz-libfuzzer: $(FUZZ_VERIFY_LF_BIN)
	./$(FUZZ_VERIFY_LF_BIN) $(FUZZ_FLAGS)

test: $(TEST_BIN) $(TEST_128S_BIN) $(TEST_HYBRID_BIN) $(TEST_SIMD_BIN)
	./$(TEST_SIMD_BIN)
	./$(TEST_BIN) ../test_vectors/polaron128f_kat.json
	./$(TEST_128S_BIN) ../test_vectors/polaron128s_kat.json
	./$(TEST_HYBRID_BIN) ../test_vectors/polaron_hybrid_kat.json

clean:
	rm -rf $(CTGRIND_DIR) $(ASAN_DIR) $(TSAN_DIR) $(FUZZ_DIR)
	rm -f $(PORTABLE_SRCS:.c=.o) $(AVX2_SRCS:.c=.o) $(AESNI_SRCS:.c=.o) $(PCLMUL_SRCS:.c=.o) \
		$(LIB) $(TEST_BIN) $(TEST_128S_BIN) $(TEST_HYBRID_BIN) $(TEST_SIMD_BIN) \
		$(TEST_STRESS_BIN) $(TEST_DUDECT_BIN) $(TEST_CTGRIND_BIN) $(TEST_TSAN_BIN) $(FUZZ_VERIFY_LF_BIN)
