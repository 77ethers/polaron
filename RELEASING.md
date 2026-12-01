# Releasing & Publishing Polaron

This repository uses a single canonical C99 + x86_64 SIMD core in `c/` synchronized into standalone registry vendor trees via [`scripts/sync_vendor.py`](./scripts/sync_vendor.py) (enforced in CI via `--check`).

## 1. Pre-Release Checklist

```bash
# 1. Sync vendored C sources and verify parity
python3 scripts/sync_vendor.py
python3 scripts/sync_vendor.py --check

# 2. Run C99, side-channel, and research verifications
make -C c clean && make -C c test
make -C c test-ctgrind
make -C c DUDECT_FLAGS="--quick" test-dudect
python3 research/security_estimator.py --verify
python3 research/quasicrystal.py --verify
python3 challenges/generate_challenges.py --check
python3 challenges/baseline_solvers.py

# 3. Verify standalone registry packaging
(cd bindings/rust && cargo package --workspace)
(cd bindings/python && python3 setup.py sdist && python3 -m pip wheel --no-build-isolation --no-deps -w dist .)
(make -C bindings/wasm test && cd bindings/wasm && npm pack --dry-run)
(cd bindings/go && go test -v -race ./...)
```

## 2. Cutting a GitHub Release (`vX.Y.Z`)

Tag both the repository root (`vX.Y.Z`) and the Go submodule (`bindings/go/vX.Y.Z`):

```bash
git tag -a v0.2.0 -m "Polaron v0.2.0-experimental"
git tag -a bindings/go/v0.2.0 -m "Polaron Go crypto.Signer bindings v0.2.0"
git push origin v0.2.0 bindings/go/v0.2.0
```

Pushing a `v*` tag triggers [`.github/workflows/release.yml`](./.github/workflows/release.yml), which builds and attaches prebuilt artifacts (`polaron_pqc` wheel + sdist, `@polaron-pqc/wasm` npm tarball, `polaron-sys`/`polaron-pqc` `.crate` archives, PQClean clean exports, and `SHA256SUMS.txt`) to the GitHub Release.

## 3. Publishing to External Registries

Add optional repository secrets (`PYPI_API_TOKEN`, `CARGO_REGISTRY_TOKEN`, `NPM_TOKEN`) for automated release publishing, or publish manually:

- **PyPI (`polaron-pqc`):**
  ```bash
  cd bindings/python
  python3 setup.py sdist
  python3 -m pip wheel --no-build-isolation --no-deps -w dist .
  twine upload dist/polaron_pqc-*.tar.gz dist/polaron_pqc-*.whl
  ```
- **crates.io (`polaron-sys`, then `polaron-pqc`):**
  ```bash
  cd bindings/rust
  cargo publish -p polaron-sys
  cargo publish -p polaron-pqc
  ```
- **npm (`@polaron-pqc/wasm`):**
  ```bash
  make -C bindings/wasm test
  cd bindings/wasm && npm publish --access public
  ```
- **Go Module Proxy (`pkg.go.dev`):**
  Once `bindings/go/v0.2.0` is pushed, Go consumers install directly with zero Makefile:
  ```bash
  go get github.com/77ethers/polaron/bindings/go/polaron@v0.2.0
  ```
- **IACR ePrint (`paper/polaron_eprint.tex`):**
  Add author names/affiliations/emails, expand Theorem 1–3 proof sketches into full game-hopping proofs, compile PDF (`pdflatex` + `bibtex`), and upload to https://eprint.iacr.org.
