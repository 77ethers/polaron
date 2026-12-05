# Polaron Specification (`v0.2-draft`)

> **Status:** Experimental Draft — `Polaron-128f`, `Polaron-128s`, and built-in `Ed25519 + Polaron-128f / Polaron-128s` hybrid composites all have zero-dependency Python references (`reference_py/`) and constant-time C99 + x86_64 SIMD cores (`libpolaron`) cross-verified bit-for-bit against deterministic JSON KATs in `test_vectors/`.

---

## 1. Overview & Mathematical Classification

**Polaron** is a post-quantum digital signature family inspired by **anisotropic electrical transport in defect-doped crystals** (where localized electrons form small polarons and interact via long-range Coulomb repulsion to modulate directional conductivity).

Mathematically, Polaron's conservative baseline (`Polaron-128f`, `Polaron-128s`) instantiates **unstructured Multivariate Quadratic (MQ) one-way functions** compiled into zero-knowledge signatures via **VOLE-in-the-Head (VOLEitH)** and the Fiat–Shamir transform (same cryptographic family as NIST Round 2 Additional Signatures candidate MQOM). It has:
- **No hidden abelian periodicity** (immune to Shor's algorithm / QFT).
- **No secret algebraic trapdoor** (immune to Rainbow-style MinRank / Oil-and-Vinegar attacks).
- **Compact public keys** (`64–88` bytes) and **3.9–4.3 KB** signatures.

---

## 2. Parameter Sets

| Parameter Set | Status | Base Field | Extension Field $\mathbb{K}$ | Sites $N$ | Axes $m$ | GGM Trees $\tau$ | SK | PK | Signature | One-Shot Soundness |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`Polaron-128f`** | **Implemented (Py + C99 + AVX2)** | $\mathbb{F}_{251}$ | $\mathbb{F}_{251}[X]/(X^{17}+X+14)$ | 56 | 56 | 17 (250 leaves) | 32 B | **88 B** | **4,363 B** | **133.6 bits** |
| **`Polaron-128s`** | **Implemented (Py + C99 + AES-NI/PCLMUL/AVX2)** | $\mathbb{F}_2$ (Pauli) | $\mathbb{F}_2[X]/(X^{136}+X^5+X^3+X^2+1)$ | 256 | 256 | 17 (256 leaves) | 32 B | **64 B** | **3,955 B** | **134.2 bits** |

---

## 3. Normative Specification: `Polaron-128f` (`v0.1`, Pure FIPS-202)

### 3.1 Constants
- `Q = 251` (prime modulus; each base-field element is canonically encoded as a single byte in `[0, 250]`).
- `N = 56`, `M = 56`, `NUM_PAIRS = N * (N + 1) / 2 = 1596`.
- `TAU = 17`, irreducible polynomial $f(X) = X^{17} + X + 14 \in \mathbb{F}_{251}[X]$ ($|\mathbb{K}| = 251^{17} \approx 2^{135.5}$).
- `TREE_DEPTH = 8`, `M_LEAVES = 250` active leaves indexed `leaf ∈ {0, ..., 249}` representing nonzero field elements `p = leaf + 1 ∈ {1, ..., 250}`.
- `PAD_LEN = 18` universal consistency hash rows ($251^{18} \approx 2^{143.5}$), `MAIN_LEN = N + TAU = 73`, `VEC_LEN = MAIN_LEN + PAD_LEN = 91`.

### 3.2 Cryptographic Primitives & Rejection Sampling
All hashing and XOF expansion use **FIPS-202**:
- `SHA3-256(x)` $\to$ 32 bytes.
- `SHAKE256(x, L)` $\to$ `L` bytes.
- `SampleFq(domain, data, count, bound)`: Absorb `domain || data` into a single `SHAKE256` sponge, then squeeze bytes continuously; keep byte `b` iff `b < bound` until `count` elements are obtained.

### 3.3 Crystal Conductivity Operator
From `crystal_seed[32]`:
- `H = SampleFq("POLARON128F-V1-H", crystal_seed, 56 * 56, 251)` reshaped row-major as `H[56][56]`.
- `J = SampleFq("POLARON128F-V1-J", crystal_seed, 56 * 1596, 251)` reshaped row-major as `J[56][1596]`, ordering upper-triangular pairs `(i, j)` lexicographically for `0 <= i <= j < 56`.

For charge vector $\mathbf{s} \in \mathbb{F}_{251}^{56}$, the directional conductivity vector $G(\mathbf{s}) \in \mathbb{F}_{251}^{56}$ is:
$$G_k(\mathbf{s}) = \sum_{i=0}^{55} H_{k, i}\, s_i + \sum_{0 \le i \le j < 56} J_{k, (i, j)}\, s_i s_j \pmod{251}$$

### 3.4 Key Generation (`keygen_seed`)
Input: 32-byte secret seed `sk_seed[32]`.
1. `crystal_seed = SHAKE256("POLARON128F-V1-CSEED" || sk_seed, 32)`
2. `s = SampleFq("POLARON128F-V1-SK", sk_seed, 56, 251)`
3. `v = G(s)`
4. Output `pk[88] = crystal_seed[32] || v[56]` and `sk[32] = sk_seed[32]`.

### 3.5 Hedged Deterministic Signing (`sign_hedged`)
Inputs: `sk_seed[32]`, `msg`, `opt_rand[32]` (`0^32` for pure deterministic mode; 32 OS-CSPRNG bytes for hedged mode).
1. Recompute `(crystal_seed, s, pk)` from `sk_seed`.
2. `msg_hash = SHA3-256("POLARON128F-V1-MSG" || msg)`
3. `sig_salt = SHA3-256("POLARON128F-V1-SALT" || sk_seed || opt_rand || msg_hash)`
4. For each tree `j ∈ {0, ..., 16}`:
   - `root[j] = SHAKE256("POLARON128F-V1-ROOT" || sk_seed || sig_salt || byte(j), 16)`
   - Build 1-indexed binary heap `nodes[1..511]` via:
     `(L, R) = SHAKE256("POLARON128F-V1-GGM" || sig_salt || byte(j) || u16le(idx) || nodes[idx], 32)`
   - For each active leaf `l ∈ {0, ..., 249}` (`p = l + 1`):
     - `lc[j][l] = SHA3-256("POLARON128F-V1-LC" || sig_salt || byte(j) || byte(l) || nodes[256 + l])`
     - `r_vec = SampleFq("POLARON128F-V1-LV" || sig_salt || byte(j) || byte(l), nodes[256 + l], 91, 251)`
     - Accumulate `u_j[i] += r_vec[i]`, `V_j[i] -= p * r_vec[i]` (mod 251).
   - `tcom[j] = SHA3-256("POLARON128F-V1-TCOM" || byte(j) || lc[j][0] || ... || lc[j][249])`
5. Alignment masks:
   - `delta_0[i] = (s[i] - u_0[i]) mod 251` (`i = 0..55`)
   - `delta_align[j-1][i] = (u_0[i] - u_j[i]) mod 251` (`j = 1..16`, `i = 0..90`)
6. `h_com = SHA3-256("POLARON128F-V1-HCOM" || sig_salt || pk || msg_hash || tcom[0..16] || delta_0 || delta_align[0..15])`
7. Challenge 1: `SampleFq("POLARON128F-V1-CH1", h_com || msg_hash || pk, 18*73 + 56*17, 251)` splits into `H_prime[18][73]` and `gamma_k[56][17]`.
8. Consistency check: `u_tilde = [H_prime | I_18] u_0`, `V_tilde[j] = [H_prime | I_18] V_j`.
9. Extension-field quadratic proof in $\mathbb{K}$:
   - Mask VOLE: `u_star = u_0[56..72]`, `V_star = sum_{r=0}^{16} V_star_r * X^r in K`.
   - `A1_tilde = sum_k gamma_k * (B_k(V, s) + H_k · V) + u_star in K`
   - `A0_tilde = sum_k gamma_k * (V^T J_k V) + V_star in K`
10. `h_eval = SHA3-256("POLARON128F-V1-HEVAL" || h_com || u_tilde || V_tilde[0..16] || A1_tilde || A0_tilde)`
11. Challenge 2: `Delta[j] = SampleFq("POLARON128F-V1-DELTA", h_eval || msg_hash || pk, 17, 250)[j] + 1 ∈ {1, ..., 250}`.
12. Serialize `sig[4363]`:
    ```text
    sig_salt[32] || h_com[32] || h_eval[32] || delta_0[56] || delta_align[16*91]
    || u_tilde[18] || A1_tilde[17] || (ggm_path[128] || hidden_lc[32]) * 17
    ```

### 3.6 Verification (`verify`)
1. Reject immediately if `len(pk) != 88`, `len(sig) != 4363`, or any field byte in `v_pub`, `delta_0`, `delta_align`, `u_tilde`, or `A1_tilde` is `>= 251`.
2. Re-derive `msg_hash`, `(H_prime, gamma_k)`, and `Delta[0..16]`.
3. Reconstruct all 17 GGM trees except hidden leaf `Delta[j] - 1`, recompute `h_com'`, and verify `ct_memcmp(h_com', h_com) == 0`.
4. Compute aligned `Q_aligned[j]`, reconstruct `V_tilde'[j] = [H_prime | I_18] Q_aligned[j] - Delta[j] * u_tilde`, and assemble `Q_s`, `Q_star` in $\mathbb{K}$.
5. Compute `A0_tilde' = sum_k gamma_k * (Q_s^T J_k Q_s + Delta * H_k · Q_s - Delta^2 * v_k) + Q_star - Delta * A1_tilde` in $\mathbb{K}$.
6. Recompute `h_eval'` and accept iff `ct_memcmp(h_eval', h_eval) == 0`.

---

## 4. Normative Specification: `Polaron-128s` (`v0.2`, Pauli $\mathbb{F}_2$ + AES-128 PRG)

### 4.1 Constants & Bit Ordering
- Base field $\mathbb{F}_2$ (Pauli exclusion: $s_i \in \{0, 1\}$, $s_i^2 = s_i$; zero rejection sampling, every bit string is canonical).
- `N = 256` sites (`N_BYTES = 32`), `M = 256` axes (`M_BYTES = 32`), `NUM_PAIRS = N * (N - 1) / 2 = 32,640` strictly upper-triangular pairs `(i, j)` ordered lexicographically for `0 <= i < j < 256`.
- `TAU = 17` depth-8 GGM trees (`M_LEAVES = 256` leaves per tree), `EXT_BITS = 136` (`EXT_BYTES = 17`).
- Irreducible extension polynomial: $P(X) = X^{136} + X^5 + X^3 + X^2 + 1 \in \mathbb{F}_2[X]$ ($|\mathbb{K}| = 2^{136}$). Elements are serialized as 17 bytes in little-endian bit order (bit `b` is `(buf[b >> 3] >> (b & 7)) & 1`).
- `PAD_BITS = 144` (`PAD_BYTES = 18`), `MAIN_BITS = N + EXT_BITS = 392` (`MAIN_BYTES = 49`), `VEC_BITS = MAIN_BITS + PAD_BITS = 536` (`VEC_BYTES = 67`).
- Key & signature sizes: `SK = 32 B`, `PK = 64 B`, `SIG = 3,955 B`.

### 4.2 Cryptographic Primitives (FIPS-202 + FIPS-197 AES-128)
- Fiat–Shamir transcripts & tree hashing use **FIPS-202** (`SHA3-256` and `SHAKE256`).
- Public crystal expansion uses **AES-128-CTR** with a 32-bit little-endian counter in `iv[0..3]` starting at `0` (`iv = 0^16`), incrementing by `1` per 16-byte block.
- GGM trees, leaf commitments, and leaf vector expansion use a per-signature **fixed-key AES-128 Matyas–Meyer–Oseas (MMO)** tweakable PRG with key `K_ggm = SHA3-256("POLARON128S-V1-GGMK" || sig_salt)[0..15]`:
  $$\text{MMO}_{K_{\text{ggm}}}(\text{seed}, \text{dom}, \text{tid}, \text{idx}) = \text{AES}_{K_{\text{ggm}}}(x) \oplus x, \quad x = \text{seed} \oplus (\text{dom} \parallel \text{tid} \parallel \text{u16le}(\text{idx}) \parallel 0^{12})$$
  Domain separation bytes `dom`:
  - `0x00` / `0x01`: GGM left / right child (`idx ∈ {1, ..., 255}`)
  - `0x02` / `0x03`: 32-byte leaf commitment `lc = MMO(0x02) || MMO(0x03)` (`idx ∈ {0, ..., 255}`)
  - `0x04..0x08`: 67-byte leaf vector `r_vec = (MMO(0x04) || ... || MMO(0x08))[0..66]`

### 4.3 Pauli Crystal Conductivity Operator (Axis-Packed Streaming Layout)
From `crystal_seed[32]`:
- `k_h = SHAKE256("POLARON128S-V1-HK" || crystal_seed, 16)`
- `k_j = SHAKE256("POLARON128S-V1-JK" || crystal_seed, 16)`
- `H[0..255][32] = AES128_CTR(k_h, 0^16, 256 * 32)`: `H[i]` holds the 256 axis bits $(H^{(0)}_i, \dots, H^{(255)}_i)$ for site `i`.
- `J[0..32639][32] = AES128_CTR(k_j, 0^16, 32640 * 32)`: `J[p]` (exactly 2 AES blocks per pair `p = (i, j)`) holds the 256 axis bits $(J^{(0)}_{i,j}, \dots, J^{(255)}_{i,j})$.

For Pauli occupancy vector $\mathbf{s} \in \mathbb{F}_2^{256}$, the 256-bit directional conductivity vector $G(\mathbf{s}) \in \mathbb{F}_2^{256}$ is:
$$G(\mathbf{s}) = \bigoplus_{i=0}^{255} s_i\, H[i] \;\oplus\; \bigoplus_{0 \le i < j < 256} (s_i \land s_j)\, J[(i, j)]$$

### 4.4 Key Generation (`polaron128s_keygen_seed`)
Input: 32-byte secret seed `sk_seed[32]`.
1. `crystal_seed = SHAKE256("POLARON128S-V1-CSEED" || sk_seed, 32)`
2. `s = SHAKE256("POLARON128S-V1-SK" || sk_seed, 32)`
3. `v = G(s)` (`32` bytes)
4. Output `pk[64] = crystal_seed[32] || v[32]` and `sk[32] = sk_seed[32]`.

### 4.5 Hedged Deterministic Signing (`polaron128s_sign_hedged`)
Inputs: `sk_seed[32]`, `msg`, `opt_rand[32]`.
1. Recompute `(crystal_seed, s, pk)` from `sk_seed`.
2. `msg_hash = SHA3-256("POLARON128S-V1-MSG" || msg)`
3. `sig_salt = SHA3-256("POLARON128S-V1-SALT" || sk_seed || opt_rand || msg_hash)`
4. `K_ggm = SHA3-256("POLARON128S-V1-GGMK" || sig_salt)[0..15]`
5. For each tree `j ∈ {0, ..., 16}`:
   - `root[j] = SHAKE256("POLARON128S-V1-ROOT" || sk_seed || sig_salt || byte(j), 16)`
   - Expand `nodes[j][1..511]` via `MMO(dom=0x00/0x01)`.
   - For each leaf `l ∈ {0, ..., 255}`:
     - `lc[j][l] = MMO(lseed, 0x02, j, l) || MMO(lseed, 0x03, j, l)`
     - `r_vec = (MMO(lseed, 0x04..0x08, j, l))[0..66]`
     - Accumulate `u_j ^= r_vec`, and for `b ∈ {0..7}`: `V_planes[8*j + b] ^= ((l >> b) & 1) ? r_vec : 0`.
   - `tcom[j] = SHA3-256("POLARON128S-V1-TCOM" || byte(j) || lc[j][0] || ... || lc[j][255])`
6. Alignment masks: `delta_0 = s ^ u_0[0..31]`, `delta_align[j-1] = u_0 ^ u_j` (`j = 1..16`, `67` B each).
7. `h_com = SHA3-256("POLARON128S-V1-HCOM" || sig_salt || pk || msg_hash || tcom[0..16] || delta_0 || delta_align[0..15])`
8. Challenge 1: `SHAKE256("POLARON128S-V1-CH1" || h_com || msg_hash || pk, 144 * 49 + 256 * 17)` splits into `H_prime[144][49]` and `gamma_k[256] ∈ GF(2^136)`.
9. Consistency check: `u_tilde = [H_prime | I_144] u_0`, `V_tilde[t] = [H_prime | I_144] V_planes[t]` (`t = 0..135`, `18` B each).
10. Extension-field quadratic proof in $\text{GF}(2^{136})$:
    - Assemble `V_s[0..255] ∈ GF(2^136)` (bit `t` of `V_s[i]` is bit `i` of `V_planes[t]`), `u_star = u_0[32..48]`, and `V_star = XOR_{r=0}^{135} (v_star_r * X^r)` (bit `t` of `v_star_r` is bit `256+r` of `V_planes[t]`).
    - Define combined public coefficients $\widetilde{H}_i = \bigoplus_{k} H^{(k)}_i \gamma_k$ and $\widetilde{J}_{i,j} = \bigoplus_{k} J^{(k)}_{i,j} \gamma_k \in \text{GF}(2^{136})$.
    - `A1_tilde = XOR_i V_s[i] * (H_tilde[i] ^ XOR_{j>i} s_j*J_tilde[i,j] ^ XOR_{l<i} s_l*J_tilde[l,i]) ^ u_star`
    - `A0_tilde = XOR_{i=0}^{254} V_s[i] * (XOR_{j=i+1}^{255} J_tilde[i,j] * V_s[j]) ^ V_star`
11. `h_eval = SHA3-256("POLARON128S-V1-HEVAL" || h_com || u_tilde || V_tilde[0..135] || A1_tilde || A0_tilde)`
12. Challenge 2: `delta_bytes = SHAKE256("POLARON128S-V1-DELTA" || h_eval || msg_hash || pk, 17)` (defining $\Delta \in \text{GF}(2^{136})$).
13. Serialize `sig[3955]`:
    ```text
    sig_salt[32] || h_com[32] || h_eval[32] || delta_0[32] || delta_align[16*67]
    || u_tilde[18] || A1_tilde[17] || (ggm_path[128] || hidden_lc[32]) * 17
    ```

### 4.6 Verification (`polaron128s_verify`)
1. Re-derive `msg_hash`, `(H_prime, gamma_k)`, `delta_bytes`, and `K_ggm`.
2. Reconstruct all 17 GGM trees except hidden leaf `delta_bytes[j]`, accumulate `q_raw[b] ^= ((leaf ^ hidden) >> b & 1) ? r_vec : 0`, recompute `h_com'`, and verify `ct_memcmp(h_com', h_com) == 0`.
3. Compute `Q_aligned[8*j+b] = q_raw[b] ^ (dbit ? d_align : 0)` and `V_tilde'[t] = [H_prime | I_144] Q_aligned[t] ^ (dbit ? u_tilde : 0)`.
4. Assemble `Q_s[0..255]` from `Q_aligned[t][0..31] ^ (dbit ? delta_0 : 0)` and `Q_star` from bits `256..391` of `Q_aligned`.
5. Compute `A0_tilde' = (XOR_{i<j} J_tilde[i,j] * Q_s[i] * Q_s[j]) ^ Delta * (XOR_i H_tilde[i] * Q_s[i]) ^ Delta^2 * (XOR_k v_k * gamma_k) ^ Q_star ^ Delta * A1_tilde` in $\text{GF}(2^{136})$.
6. Recompute `h_eval'` and accept iff `ct_memcmp(h_eval', h_eval) == 0`.

---

## 5. Normative Specification: Hybrid Composite Signatures (`v1`)

To guarantee classical security (128-bit elliptic-curve discrete log) simultaneously with post-quantum security (`Polaron-128f` / `Polaron-128s`), `libpolaron` specifies two non-separable, domain-separated, public-key-bound composite signature profiles built over standalone **RFC 8032 PureEdDSA (Ed25519)**:

| Hybrid Profile | SK | PK Layout | Sig Layout | Domain Label (30 B) |
|---|---:|---|---|---|
| **`Ed25519 + Polaron-128f`** | 32 B | **120 B** (`ed_pk[32] \|\| pq_pk[88]`) | **4,427 B** (`ed_sig[64] \|\| pq_sig[4363]`) | `"POLARON-HYBRID-ED25519-128F-V1"` |
| **`Ed25519 + Polaron-128s`** | 32 B | **96 B** (`ed_pk[32] \|\| pq_pk[64]`) | **4,019 B** (`ed_sig[64] \|\| pq_sig[3955]`) | `"POLARON-HYBRID-ED25519-128S-V1"` |

### 5.1 Master Seed Key Derivation (`keygen_seed`)
From a single 32-byte master seed `sk_seed[32]`, independent component seeds are derived via `SHAKE256` with distinct 36-byte ASCII domain labels (`X ∈ {"F", "S"}`):
1. `ed_seed[32] = SHAKE256("POLARON-HYBRID-ED25519-128" || X || "-V1-SK-ED" || sk_seed, 32)`
2. `pq_seed[32] = SHAKE256("POLARON-HYBRID-ED25519-128" || X || "-V1-SK-PQ" || sk_seed, 32)`
3. `ed_pk[32]   = Ed25519.KeyGen(ed_seed)` (RFC 8032 Section 5.1.5)
4. `pq_pk       = Polaron128{f,s}.KeyGen(pq_seed)`
5. Output `pk_hybrid = ed_pk || pq_pk` and `sk = sk_seed`.

### 5.2 Domain-Separated, PK-Bound Signing (`sign_hedged`)
Inputs: `sk_seed[32]`, `msg`, `opt_rand[32]` (`0^32` for deterministic KAT mode; 32 CSPRNG bytes for hedged mode).
1. Re-derive `(ed_seed, pq_seed)` and `pk_hybrid = ed_pk || pq_pk` from `sk_seed`.
2. Pre-hash the user message once:
   $$\text{msg\_digest}[32] = \text{SHA3-256}(\texttt{"POLARON-HYBRID-MSG"} \parallel \text{msg})$$
3. Form the fixed-size, domain-separated, PK-bound composite message `M'` (`182 B` for `128f`, `158 B` for `128s`):
   $$M' = \text{DOMAIN\_LABEL}[30] \parallel \text{pk\_hybrid} \parallel \text{msg\_digest}[32]$$
4. Sign `M'` with both component algorithms:
   - `ed_sig[64] = Ed25519.Sign(ed_seed, M')` (deterministic RFC 8032 PureEdDSA)
   - `pq_sig     = Polaron128{f,s}.SignHedged(pq_seed, M', opt_rand)`
5. Output `sig_hybrid = ed_sig || pq_sig`.

Binding `DOMAIN_LABEL || pk_hybrid || msg_digest` inside both signatures prevents cross-protocol stripping (a standalone Ed25519 or standalone Polaron signature over `msg` cannot validate as a hybrid component), mitigates key-substitution attacks, and keeps `M'` constant-size so C99 signing/verification require zero heap allocation for arbitrary message lengths.

### 5.3 Strict AND-Verification (`verify`)
1. Recompute `M' = DOMAIN_LABEL || pk_hybrid || SHA3-256("POLARON-HYBRID-MSG" || msg)`.
2. Verify `sig_hybrid[0..63]` over `M'` under `pk_hybrid[0..31]` using **strict canonical RFC 8032 Ed25519** verification:
   - Reject non-canonical scalars $S \ge L$ ($L = 2^{252} + 27742317777372353535851937790883648493$).
   - Reject non-canonical point coordinates $y \ge 2^{255} - 19$ and invalid $x = 0$ with sign bit $1$ for both $A$ (`ed_pk`) and $R$ (`ed_sig[0..31]`).
   - Enforce the exact cofactorless group equation $[S]B = R + [k]A$.
3. Verify `sig_hybrid[64..]` over `M'` under `pk_hybrid[32..]` using `Polaron128{f,s}.Verify`.
4. Accept **if and only if** both verifications succeed.

---

## 6. Soundness Bounds

For any cheating prover who does not know $\mathbf{s}$ satisfying $G(\mathbf{s}) = \mathbf{v}$, the interactive one-shot soundness error in the Random Oracle Model (accounting for adaptive choice of $\tilde{\mathbf{u}}$ across all $\binom{\tau}{2} = 136$ unordered tree pairs and selective-failure cancellation across witness equivalence classes) satisfies:
- **`Polaron-128f`:**
  $$\varepsilon_{\text{1-shot,128f}} \le \frac{\binom{17}{2}}{251^{18}} + \frac{1}{251^{17}} + \frac{2}{250^{17}} \approx 2^{-133.64}$$
  with 5-pass round-by-round errors $\varepsilon_{1} = \frac{136}{251^{18}} + \frac{17}{251^{17}} \approx 2^{-131.38}$ and $\varepsilon_{2} = \frac{2}{250^{17}} \approx 2^{-134.42}$.
- **`Polaron-128s`:**
  $$\varepsilon_{\text{1-shot,128s}} \le \frac{\binom{17}{2}}{2^{144}} + \frac{1}{2^{136}} + \frac{2}{2^{136}} = \frac{904}{2^{144}} \approx 2^{-134.18}$$
  with 5-pass round-by-round errors $\varepsilon_{1} = \frac{136}{2^{144}} + \frac{17}{2^{136}} = \frac{4488}{2^{144}} \approx 2^{-131.87}$ and $\varepsilon_{2} = \frac{2}{2^{136}} = 2^{-135.00}$.

In both parameter sets, Challenge 1 (`H_prime, gamma_k`) and Challenge 2 (`Delta`) independently satisfy $\varepsilon_1, \varepsilon_2 < 2^{-131}$, preventing the multi-round Kales–Zaverucha split-forging attack.
