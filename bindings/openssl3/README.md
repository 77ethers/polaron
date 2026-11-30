# OpenSSL 3.0 Provider for Polaron (`polaron_provider.so`)

Dynamically loadable OpenSSL 3.0 provider exposing `POLARON-128F`, `POLARON-128S`, `ED25519-POLARON-128F`, and `ED25519-POLARON-128S` through standard `EVP_PKEY` (`OSSL_OP_KEYMGMT` + `OSSL_OP_SIGNATURE`) APIs.

## Build & Verify

```bash
make -C bindings/openssl3 test
```

## Inspect Registered Algorithms via `openssl` CLI

```bash
openssl list -provider-path bindings/openssl3 -provider polaron_provider -providers -signature-algorithms
```
