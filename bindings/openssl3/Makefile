CC     ?= gcc
CFLAGS ?= -std=c99 -O3 -fPIC -Wall -Wextra -Werror -I../../c/include

PROV_SO  = polaron_provider.so
TEST_BIN = test_evp

.PHONY: all test clean

all: $(PROV_SO)

../../c/libpolaron.a:
	$(MAKE) -C ../../c libpolaron.a

$(PROV_SO): polaron_provider.c ../../c/libpolaron.a
	$(CC) $(CFLAGS) -shared polaron_provider.c ../../c/libpolaron.a -lcrypto -o $@

$(TEST_BIN): test_evp.c $(PROV_SO)
	$(CC) $(CFLAGS) test_evp.c -lcrypto -o $@

test: $(PROV_SO) $(TEST_BIN)
	openssl list -provider-path . -provider polaron_provider -providers
	openssl list -provider-path . -provider polaron_provider -signature-algorithms
	./$(TEST_BIN)

clean:
	rm -f $(PROV_SO) $(TEST_BIN)
