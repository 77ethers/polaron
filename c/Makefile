CC      ?= gcc
CFLAGS  ?= -std=c99 -O3 -Wall -Wextra -Werror -Wpedantic -Iinclude -Isrc
AR      ?= ar

SRCS     = src/keccak.c src/polaron128f.c
OBJS     = $(SRCS:.c=.o)
LIB      = libpolaron.a
TEST_BIN = tests/test_polaron

.PHONY: all test clean

all: $(LIB)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

$(TEST_BIN): $(LIB) tests/test_polaron.c
	$(CC) $(CFLAGS) tests/test_polaron.c $(LIB) -o $@

test: $(TEST_BIN)
	./$(TEST_BIN) ../test_vectors/polaron128f_kat.json

clean:
	rm -f $(OBJS) $(LIB) $(TEST_BIN)
