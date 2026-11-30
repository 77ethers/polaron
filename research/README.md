# Polaron Research Prototypes & Red-Team Simulations

This folder preserves the experimental progression that led to the frozen `Polaron-128f` specification in [`../SPEC.md`](../SPEC.md), including intentional attack demonstrations showing why naive physical models fail and how each cryptographic hardening step works.

## Files

| File | What It Demonstrates |
|---|---|
| `physical_toy.py` | 3D layered anisotropic crystal simulator (`[100]`, `[010]`, `[001]` directional conductivity switching) + continuous real-number gradient-descent attack recovering 27/32 secret electron sites |
| `ccat_core.py` | Initial $\mathbb{F}_{251}$ Coulomb-polaron crystal engine & exact bilinear polar identity $G(\mathbf{x}+\mathbf{y}) = G(\mathbf{x}) + G(\mathbf{y}) + B(\mathbf{x}, \mathbf{y})$ |
| `ccat_sign.py` | Prototype v1: 2-cloud 5-pass SSH Zero-Knowledge signature (`~20.9–22.7 KB`, $R = 157$ rounds for Kales–Zaverucha soundness) |
| `ccat_vole_sign.py` | Prototype v2: 17-tree VOLE-in-the-Head over $\mathbb{F}_{251^{17}}$ (`4,363 B` signature, `88 B` PK) — evolved directly into `Polaron-128f` |
| `ccat_binary.py` | Strict Pauli-exclusion binary crystal ($\mathbb{F}_2$, $N=256, m=256$, `64 B` PK, `3,680 B` signature over AES-GCM field $\text{GF}(2^{128})$) — blueprint for Phase 2 `Polaron-128s` |
| `ccat_kem.py` | Companion Anisotropic Crystal-Phonon Key Encapsulation Mechanism (LWE + Metal–Insulator threshold decoding + Fujisaki–Okamoto IND-CCA2) |
| `experiments.py` | Runs all physics, avalanche (`~50%`), linear Gaussian elimination failure, modular local-search failure, and KEM noise-margin checks |
| `benchmark_v2.py` | Head-to-head NIST Level-1 comparison (`v1` vs `VOLE F_251^17` vs `Binary Pauli F_2`) + active cheating-prover forgery tests |

## Run Locally

```bash
python3 research/experiments.py
python3 research/benchmark_v2.py
```
