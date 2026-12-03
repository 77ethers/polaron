/**
 * Polaron Public Cryptanalysis Challenge Verifier & Warm-Up Solver
 *
 * Pure zero-dependency ES module implementing:
 *  - FIPS-202 Keccak-f[1600], SHA3-256, and SHAKE256 (32-bit lane pairs, endian-independent)
 *  - Bit-exact crystal expansion for all 3 Polaron challenge tracks:
 *      1. F251-unstructured      (SPEC.md §3.2/§3.3 continuous SHAKE256 rejection sampling)
 *      2. F2-pauli-unstructured  (Pauli F_2 SHAKE256 expansion)
 *      3. Quasicrystal-lifted    (research/quasicrystal.py Fibonacci cut-and-project + 3-round ARX lift)
 *  - Exact evaluation G(s) over F_251 and F_2, canonical pack/unpack, and witness verification
 *  - In-browser Tier-0 warm-up solvers:
 *      * Bit-packed Gray-code search over F_2 (POLARON-F2-N8, POLARON-F2-N14)
 *      * Hybrid Degree-3 Macaulay XL over F_251 (POLARON-F251-N3)
 */

const textEncoder = new TextEncoder();

// =============================================================================
// Byte & Hex Utilities
// =============================================================================

export function utf8ToBytes(str) {
  return textEncoder.encode(str);
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string") {
    throw new Error("Witness hex must be a string.");
  }
  const clean = hex.trim().replace(/^0x/i, "").replace(/\s+/g, "");
  if (clean.length === 0) {
    throw new Error("Witness hex is empty.");
  }
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex encoding (must be an even number of 0-9a-f characters).");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytes(...arrays) {
  let total = 0;
  for (let i = 0; i < arrays.length; i++) {
    total += arrays[i].length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (let i = 0; i < arrays.length; i++) {
    out.set(arrays[i], off);
    off += arrays[i].length;
  }
  return out;
}

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return utf8ToBytes(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError("Expected Uint8Array or string");
}

// =============================================================================
// FIPS-202 Keccak-f[1600], SHA3-256, and SHAKE256
// =============================================================================

const KECCAK_RC_LO = new Uint32Array([
  0x00000001, 0x00008082, 0x0000808a, 0x80008000,
  0x0000808b, 0x80000001, 0x80008081, 0x00008009,
  0x0000008a, 0x00000088, 0x80008009, 0x8000000a,
  0x8000808b, 0x0000008b, 0x00008089, 0x00008003,
  0x00008002, 0x00000080, 0x0000800a, 0x8000000a,
  0x80008081, 0x00008080, 0x80000001, 0x80008008,
]);

const KECCAK_RC_HI = new Uint32Array([
  0x00000000, 0x00000000, 0x80000000, 0x80000000,
  0x00000000, 0x00000000, 0x80000000, 0x80000000,
  0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x80000000, 0x80000000, 0x80000000,
  0x80000000, 0x80000000, 0x00000000, 0x80000000,
  0x80000000, 0x80000000, 0x00000000, 0x80000000,
]);

const KECCAK_PI = new Uint8Array([
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
]);

const KECCAK_RHO = new Uint8Array([
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
]);

const _bcLo = new Uint32Array(5);
const _bcHi = new Uint32Array(5);

function keccakF1600(s) {
  for (let round = 0; round < 24; round++) {
    // Theta
    for (let x = 0; x < 5; x++) {
      const i = x << 1;
      _bcLo[x] = s[i] ^ s[i + 10] ^ s[i + 20] ^ s[i + 30] ^ s[i + 40];
      _bcHi[x] = s[i + 1] ^ s[i + 11] ^ s[i + 21] ^ s[i + 31] ^ s[i + 41];
    }
    for (let x = 0; x < 5; x++) {
      const prev = (x + 4) % 5;
      const next = (x + 1) % 5;
      const tLo = _bcLo[prev] ^ ((_bcLo[next] << 1) | (_bcHi[next] >>> 31));
      const tHi = _bcHi[prev] ^ ((_bcHi[next] << 1) | (_bcLo[next] >>> 31));
      for (let y = 0; y < 50; y += 10) {
        s[y + (x << 1)] ^= tLo;
        s[y + (x << 1) + 1] ^= tHi;
      }
    }

    // Rho & Pi
    let curLo = s[2];
    let curHi = s[3];
    for (let t = 0; t < 24; t++) {
      const j = KECCAK_PI[t] << 1;
      const tmpLo = s[j];
      const tmpHi = s[j + 1];
      const r = KECCAK_RHO[t];
      if (r < 32) {
        s[j] = (curLo << r) | (curHi >>> (32 - r));
        s[j + 1] = (curHi << r) | (curLo >>> (32 - r));
      } else {
        const sh = r - 32;
        s[j] = (curHi << sh) | (curLo >>> (32 - sh));
        s[j + 1] = (curLo << sh) | (curHi >>> (32 - sh));
      }
      curLo = tmpLo;
      curHi = tmpHi;
    }

    // Chi
    for (let y = 0; y < 50; y += 10) {
      for (let x = 0; x < 5; x++) {
        _bcLo[x] = s[y + (x << 1)];
        _bcHi[x] = s[y + (x << 1) + 1];
      }
      for (let x = 0; x < 5; x++) {
        const x1 = (x + 1) % 5;
        const x2 = (x + 2) % 5;
        s[y + (x << 1)] = _bcLo[x] ^ (~_bcLo[x1] & _bcLo[x2]);
        s[y + (x << 1) + 1] = _bcHi[x] ^ (~_bcHi[x1] & _bcHi[x2]);
      }
    }

    // Iota
    s[0] ^= KECCAK_RC_LO[round];
    s[1] ^= KECCAK_RC_HI[round];
  }
}

function keccakAbsorbFinal(inputBytes, rateBytes, domainSep) {
  const s = new Uint32Array(50);
  const len = inputBytes.length;
  let offset = 0;

  while (len - offset >= rateBytes) {
    for (let i = 0; i < rateBytes; i++) {
      s[i >>> 2] ^= inputBytes[offset + i] << ((i & 3) << 3);
    }
    keccakF1600(s);
    offset += rateBytes;
  }

  const rem = len - offset;
  for (let i = 0; i < rem; i++) {
    s[i >>> 2] ^= inputBytes[offset + i] << ((i & 3) << 3);
  }
  s[rem >>> 2] ^= domainSep << ((rem & 3) << 3);
  const last = rateBytes - 1;
  s[last >>> 2] ^= 0x80 << ((last & 3) << 3);
  keccakF1600(s);
  return s;
}

function keccakSqueeze(state, rateBytes, outLen) {
  const out = new Uint8Array(outLen);
  let pos = 0;
  while (pos < outLen) {
    const chunk = Math.min(rateBytes, outLen - pos);
    for (let i = 0; i < chunk; i++) {
      out[pos + i] = (state[i >>> 2] >>> ((i & 3) << 3)) & 0xff;
    }
    pos += chunk;
    if (pos < outLen) {
      keccakF1600(state);
    }
  }
  return out;
}

/**
 * FIPS-202 SHA3-256 (rate = 136 bytes, domain = 0x06, output = 32 bytes).
 */
export function sha3_256(bytes) {
  const data = toBytes(bytes);
  const state = keccakAbsorbFinal(data, 136, 0x06);
  return keccakSqueeze(state, 136, 32);
}

/**
 * FIPS-202 SHAKE256 XOF (rate = 136 bytes, domain = 0x1F, arbitrary outLen bytes).
 */
export function shake256(bytes, outLen) {
  const data = toBytes(bytes);
  const state = keccakAbsorbFinal(data, 136, 0x1f);
  return keccakSqueeze(state, 136, outLen);
}

// =============================================================================
// Normative Field Samplers & Crystal Expansion (Tracks A, B, and C)
// =============================================================================

/**
 * Normative SPEC.md §3.2 continuous SHAKE256 rejection sampler (bound = q).
 * Bit-identical to challenges/generate_challenges.py:sample_fq_shake.
 */
export function sample_fq_shake(domain, seed, count, q) {
  const domBytes = toBytes(domain);
  const seedBytes = toBytes(seed);
  const input = concatBytes(domBytes, seedBytes);

  if (q === 2) {
    const raw = shake256(input, (count + 7) >> 3);
    const out = new Uint8Array(count);
    for (let i = 0; i < count; i++) {
      out[i] = (raw[i >> 3] >> (i & 7)) & 1;
    }
    return out;
  }

  // Stream SHAKE256 blocks directly without re-absorbing (identical prefix to digest(need_bytes))
  const state = keccakAbsorbFinal(input, 136, 0x1f);
  const out = new Uint8Array(count);
  let filled = 0;
  while (filled < count) {
    for (let i = 0; i < 136 && filled < count; i++) {
      const b = (state[i >>> 2] >>> ((i & 3) << 3)) & 0xff;
      if (b < q) {
        out[filled++] = b;
      }
    }
    if (filled < count) {
      keccakF1600(state);
    }
  }
  return out;
}

// --- Track C (research/quasicrystal.py:quasicrystal_lifted) exact helpers ---

const PHI = (1.0 + Math.sqrt(5.0)) / 2.0;

/**
 * Python 3 banker's rounding (round-half-to-even) for non-negative IEEE-754 floats.
 */
function pyRound(x) {
  const f = Math.floor(x);
  const diff = x - f;
  if (diff > 0.5) return f + 1;
  if (diff < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

function fibonacciCutAndProject(n) {
  const xPar = new Float64Array(n);
  const xPerp = new Float64Array(n);
  let pos = 0.0;
  for (let i = 0; i < n; i++) {
    const perp = (((i + 1) * PHI) % 1.0) - 0.5;
    const step = perp >= 0.0 ? 1.0 : 1.0 / PHI;
    pos += step;
    xPar[i] = pos;
    xPerp[i] = perp;
  }
  return { xPar, xPerp };
}

function qcSampleFq(domain, seed, count, q) {
  const domBytes = toBytes(domain);
  const seedBytes = toBytes(seed);
  if (q === 2) {
    const raw = shake256(concatBytes(domBytes, seedBytes), (count + 7) >> 3);
    const out = new Uint8Array(count);
    for (let i = 0; i < count; i++) {
      out[i] = (raw[i >> 3] >> (i & 7)) & 1;
    }
    return out;
  }
  // Matches research/quasicrystal.py:_sample_fq block-counter mode for q > 2
  const out = new Uint8Array(count);
  const buf = new Uint8Array(domBytes.length + seedBytes.length + 4);
  buf.set(domBytes, 0);
  buf.set(seedBytes, domBytes.length);
  const blkOff = domBytes.length + seedBytes.length;

  let filled = 0;
  let blk = 0;
  while (filled < count) {
    buf[blkOff] = blk & 0xff;
    buf[blkOff + 1] = (blk >>> 8) & 0xff;
    buf[blkOff + 2] = (blk >>> 16) & 0xff;
    buf[blkOff + 3] = (blk >>> 24) & 0xff;
    blk++;
    const chunk = shake256(buf, 256);
    for (let i = 0; i < 256 && filled < count; i++) {
      if (chunk[i] < q) {
        out[filled++] = chunk[i];
      }
    }
  }
  return out;
}

function arxMix32(a, b, c, key) {
  let x = (a ^ key) >>> 0;
  let y = (b + 0x9e3779b9) >>> 0;
  let z = (c ^ 0x85ebca6b) >>> 0;
  for (let r = 0; r < 3; r++) {
    x = (x + y) >>> 0;
    x = ((x << 7) | (x >>> 25)) >>> 0;
    y = (y ^ z ^ Math.imul(r, 0x27d4eb2d)) >>> 0;
    y = ((y << 13) | (y >>> 19)) >>> 0;
    z = (z + x) >>> 0;
    z = ((z << 17) | (z >>> 15)) >>> 0;
  }
  return (x ^ y ^ z) >>> 0;
}

function expandQuasicrystalLifted(n, m, q, crystalSeed) {
  const numPairs = q === 2 ? (n * (n - 1)) / 2 : (n * (n + 1)) / 2;

  const hFlat = qcSampleFq("QC-H-quasicrystal_lifted", crystalSeed, m * n, q);
  const H = new Array(m);
  for (let k = 0; k < m; k++) {
    H[k] = hFlat.subarray(k * n, (k + 1) * n);
  }

  const { xPar, xPerp } = fibonacciCutAndProject(n);
  const kBytes = shake256(concatBytes(utf8ToBytes("QC-LIFT-K"), crystalSeed), 16);
  const seedWords = new Uint32Array(4);
  for (let t = 0; t < 4; t++) {
    const off = t * 4;
    seedWords[t] =
      (kBytes[off] |
        (kBytes[off + 1] << 8) |
        (kBytes[off + 2] << 16) |
        (kBytes[off + 3] << 24)) >>>
      0;
  }

  const qPar = new Uint32Array(n);
  const qPerp = new Uint32Array(n);
  for (let i = 0; i < n; i++) {
    qPar[i] = pyRound(xPar[i] * 65536.0) >>> 0;
    qPerp[i] = pyRound((xPerp[i] + 0.5) * 4294967295.0) >>> 0;
  }

  const J = new Array(m);
  for (let k = 0; k < m; k++) {
    const kTag = arxMix32(k, seedWords[0], seedWords[1], seedWords[2]);
    const kKey = (kTag ^ seedWords[3]) >>> 0;
    const rowJ = new Uint8Array(numPairs);
    let idx = 0;
    for (let i = 0; i < n; i++) {
      const jStart = q === 2 ? i + 1 : i;
      const qiPar = qPar[i];
      const qiPerp = qPerp[i];
      const iShift = (i << 16) >>> 0;
      for (let j = jStart; j < n; j++) {
        const dist = (qPar[j] - qiPar) >>> 0;
        const qjPerp = qPerp[j];
        const perpPair = (qiPerp ^ ((qjPerp << 11) | (qjPerp >>> 21))) >>> 0;
        let mixed = arxMix32(dist, perpPair, (iShift | j) >>> 0, kKey);
        if (q === 2) {
          rowJ[idx++] = mixed & 1;
        } else {
          let v = mixed & 0xff;
          let ctr = 1;
          while (v >= q) {
            mixed = arxMix32(mixed, ctr, kTag, seedWords[1]);
            v = mixed & 0xff;
            ctr++;
          }
          rowJ[idx++] = v;
        }
      }
    }
    J[k] = rowJ;
  }
  return { H, J };
}

/**
 * Expand (H, J) deterministically from crystal_seed for any Polaron challenge track.
 */
export function expand_challenge_crystal(track, n, m, q, crystalSeed) {
  const seedBytes = toBytes(crystalSeed);

  if (track === "Quasicrystal-lifted") {
    return expandQuasicrystalLifted(n, m, q, seedBytes);
  }

  if (q === 251) {
    const numPairs = (n * (n + 1)) / 2;
    const hFlat = sample_fq_shake("POLARON128F-V1-H", seedBytes, m * n, 251);
    const jFlat = sample_fq_shake("POLARON128F-V1-J", seedBytes, m * numPairs, 251);
    const H = new Array(m);
    const J = new Array(m);
    for (let k = 0; k < m; k++) {
      H[k] = hFlat.subarray(k * n, (k + 1) * n);
      J[k] = jFlat.subarray(k * numPairs, (k + 1) * numPairs);
    }
    return { H, J };
  }

  if (q === 2) {
    const numPairs = (n * (n - 1)) / 2;
    const hFlat = sample_fq_shake("POLARON-CHAL-F2-H", seedBytes, m * n, 2);
    const jFlat = sample_fq_shake("POLARON-CHAL-F2-J", seedBytes, m * numPairs, 2);
    const H = new Array(m);
    const J = new Array(m);
    for (let k = 0; k < m; k++) {
      H[k] = hFlat.subarray(k * n, (k + 1) * n);
      J[k] = jFlat.subarray(k * numPairs, (k + 1) * numPairs);
    }
    return { H, J };
  }

  throw new Error(`Unsupported field size q=${q}`);
}

// =============================================================================
// Crystal Evaluation, Canonical Vector Packing, and Witness Verification
// =============================================================================

/**
 * Evaluate directional conductivity v = G(s) over F_q.
 */
export function eval_crystal(H, J, s, q) {
  const n = s.length;
  const m = H.length;

  if (q === 2) {
    const numPairs = (n * (n - 1)) / 2;
    const pairs = new Uint8Array(numPairs);
    let p = 0;
    for (let i = 0; i < n; i++) {
      const si = s[i];
      for (let j = i + 1; j < n; j++) {
        pairs[p++] = si & s[j];
      }
    }
    const out = new Uint8Array(m);
    for (let k = 0; k < m; k++) {
      const hk = H[k];
      const jk = J[k];
      let acc = 0;
      for (let i = 0; i < n; i++) {
        acc ^= hk[i] & s[i];
      }
      for (let idx = 0; idx < numPairs; idx++) {
        acc ^= jk[idx] & pairs[idx];
      }
      out[k] = acc & 1;
    }
    return out;
  }

  const numPairs = (n * (n + 1)) / 2;
  const pairs = new Uint8Array(numPairs);
  let p = 0;
  for (let i = 0; i < n; i++) {
    const si = s[i];
    for (let j = i; j < n; j++) {
      pairs[p++] = (si * s[j]) % q;
    }
  }
  const out = new Uint8Array(m);
  for (let k = 0; k < m; k++) {
    const hk = H[k];
    const jk = J[k];
    let acc = 0;
    for (let i = 0; i < n; i++) {
      acc += hk[i] * s[i];
    }
    for (let idx = 0; idx < numPairs; idx++) {
      acc += jk[idx] * pairs[idx];
    }
    out[k] = acc % q;
  }
  return out;
}

export function pack_vec(vec, q) {
  if (q === 2) {
    const out = new Uint8Array((vec.length + 7) >> 3);
    for (let i = 0; i < vec.length; i++) {
      if (vec[i] & 1) {
        out[i >> 3] |= 1 << (i & 7);
      }
    }
    return out;
  }
  return Uint8Array.from(vec);
}

export function unpack_vec(raw, length, q) {
  const bytes = toBytes(raw);
  if (q === 2) {
    const expected = (length + 7) >> 3;
    if (bytes.length !== expected) {
      throw new Error(`Expected ${expected} packed byte${expected === 1 ? "" : "s"}, got ${bytes.length}.`);
    }
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      out[i] = (bytes[i >> 3] >> (i & 7)) & 1;
    }
    return out;
  }

  if (bytes.length !== length) {
    throw new Error(`Expected ${length} F_${q} byte${length === 1 ? "" : "s"}, got ${bytes.length}.`);
  }
  for (let i = 0; i < length; i++) {
    if (bytes[i] >= q) {
      throw new Error(`Non-canonical F_${q} element 0x${bytes[i].toString(16).padStart(2, "0")} (${bytes[i]} >= ${q}) at index ${i}.`);
    }
  }
  return new Uint8Array(bytes);
}

export function expectedWitnessByteLength(challenge) {
  return challenge.q === 2 ? (challenge.n + 7) >> 3 : challenge.n;
}

/**
 * Verify a candidate hex witness against a Polaron challenge entry.
 * Never throws; returns structured diagnostics for UI and CLI parity tests.
 */
export function verifyChallengeWitness(challenge, witnessHex) {
  const t0 = performance.now();
  const expectedTargetHex = String(challenge.target_v_hex || "").toLowerCase();

  let rawS;
  try {
    rawS = hexToBytes(witnessHex);
  } catch (err) {
    return {
      valid: false,
      isPlanted: false,
      computedTargetHex: null,
      expectedTargetHex,
      witnessSha3Hex: null,
      elapsedMs: performance.now() - t0,
      error: err.message,
    };
  }

  let s;
  try {
    s = unpack_vec(rawS, challenge.n, challenge.q);
  } catch (err) {
    return {
      valid: false,
      isPlanted: false,
      computedTargetHex: null,
      expectedTargetHex,
      witnessSha3Hex: bytesToHex(sha3_256(rawS)),
      elapsedMs: performance.now() - t0,
      error: err.message,
    };
  }

  try {
    const cseed = hexToBytes(challenge.crystal_seed_hex);
    const { H, J } = expand_challenge_crystal(challenge.track, challenge.n, challenge.m, challenge.q, cseed);
    const gotV = pack_vec(eval_crystal(H, J, s, challenge.q), challenge.q);
    const computedTargetHex = bytesToHex(gotV);
    const witnessSha3Hex = bytesToHex(sha3_256(rawS));
    const valid = computedTargetHex === expectedTargetHex;
    const plantedHash = String(challenge.planted_witness_sha3_256 || "").toLowerCase();
    const isPlanted = valid && plantedHash.length > 0 && witnessSha3Hex === plantedHash;

    return {
      valid,
      isPlanted,
      computedTargetHex,
      expectedTargetHex,
      witnessSha3Hex,
      elapsedMs: performance.now() - t0,
      error: null,
    };
  } catch (err) {
    return {
      valid: false,
      isPlanted: false,
      computedTargetHex: null,
      expectedTargetHex,
      witnessSha3Hex: bytesToHex(sha3_256(rawS)),
      elapsedMs: performance.now() - t0,
      error: err.message,
    };
  }
}

// =============================================================================
// In-Browser Tier-0 Warm-Up Cryptanalysis Solvers (Blind Recovery)
// =============================================================================

export function canSolveWarmup(challenge) {
  if (!challenge) return false;
  if (challenge.q === 2 && challenge.n <= 16 && challenge.m <= 31) return true;
  if (challenge.q === 251 && challenge.n === 3 && challenge.m === 3) return true;
  return false;
}

/**
 * Bit-packed Gray-code exhaustive search over F_2^n (exact JS port of
 * challenges/baseline_solvers.py:solve_f2_bruteforce).
 * Flipping bit b updates the m-bit evaluation state incrementally in O(n) XORs.
 */
function solveF2GrayCode(H, J, targetV) {
  const m = H.length;
  const n = H[0].length;
  let targetMask = 0;
  for (let k = 0; k < m; k++) {
    if (targetV[k]) targetMask |= 1 << k;
  }

  const hCol = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    let col = 0;
    for (let k = 0; k < m; k++) {
      if (H[k][i]) col |= 1 << k;
    }
    hCol[i] = col;
  }

  // Symmetric lookup table jMat[i * n + j] for fast O(n) inner loop without branch split
  const jMat = new Int32Array(n * n);
  let idx = 0;
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      let col = 0;
      for (let k = 0; k < m; k++) {
        if (J[k][idx]) col |= 1 << k;
      }
      jMat[i * n + j] = col;
      jMat[j * n + i] = col;
      idx++;
    }
  }

  const totalStates = 1 << n;
  let val = 0;
  if (val === targetMask) {
    return { witnessVec: new Uint8Array(n), stepsChecked: 1, searchSpace: totalStates };
  }

  let prevGray = 0;
  for (let step = 1; step < totalStates; step++) {
    const gray = step ^ (step >> 1);
    const diff = gray ^ prevGray;
    const b = 31 - Math.clz32(diff);
    val ^= hCol[b];
    const rowOff = b * n;
    let active = prevGray;
    while (active !== 0) {
      const lsb = active & -active;
      const bitIdx = 31 - Math.clz32(lsb);
      val ^= jMat[rowOff + bitIdx];
      active ^= lsb;
    }
    prevGray = gray;
    if (val === targetMask) {
      const vec = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        vec[i] = (gray >> i) & 1;
      }
      return { witnessVec: vec, stepsChecked: step + 1, searchSpace: totalStates };
    }
  }

  return { witnessVec: null, stepsChecked: totalStates, searchSpace: totalStates };
}

// Precomputed modular inverses in F_251 for fast Hybrid Degree-3 Macaulay XL
const INV_F251 = (() => {
  const tbl = new Uint8Array(251);
  for (let a = 1; a < 251; a++) {
    let base = a;
    let exp = 249;
    let res = 1;
    while (exp > 0) {
      if (exp & 1) res = (res * base) % 251;
      base = (base * base) % 251;
      exp >>= 1;
    }
    tbl[a] = res;
  }
  return tbl;
})();

function fpRrefSolve9x10(mat, q) {
  const nrows = 9;
  const ncols = 9;
  let r = 0;
  for (let c = 0; c < ncols; c++) {
    let piv = -1;
    for (let i = r; i < nrows; i++) {
      if (mat[i * 10 + c] !== 0) {
        piv = i;
        break;
      }
    }
    if (piv === -1) return null;

    if (piv !== r) {
      const rOff = r * 10;
      const pOff = piv * 10;
      for (let j = c; j <= ncols; j++) {
        const tmp = mat[rOff + j];
        mat[rOff + j] = mat[pOff + j];
        mat[pOff + j] = tmp;
      }
    }

    const rOff = r * 10;
    const inv = INV_F251[mat[rOff + c]];
    for (let j = c; j <= ncols; j++) {
      mat[rOff + j] = (mat[rOff + j] * inv) % q;
    }

    for (let i = 0; i < nrows; i++) {
      if (i !== r) {
        const iOff = i * 10;
        const f = mat[iOff + c];
        if (f !== 0) {
          for (let j = c; j <= ncols; j++) {
            let v = (mat[iOff + j] - f * mat[rOff + j]) % q;
            if (v < 0) v += q;
            mat[iOff + j] = v;
          }
        }
      }
    }
    r++;
  }

  // Unique solution at column 9 (x_0 is col 7, x_1 is col 8)
  return [mat[7 * 10 + 9], mat[8 * 10 + 9]];
}

/**
 * Hybrid Degree-3 Macaulay XL solver over F_251 for n = m = 3 (exact JS port of
 * challenges/baseline_solvers.py:solve_f251_hybrid_xl_n3).
 * Guesses x_2 in F_251 (251 guesses) and linearizes via 9x10 degree-3 Macaulay RREF.
 */
function solveF251HybridXLN3(H, J, targetV) {
  const q = 251;
  // Monomial column ordering:
  // 0: x0^3, 1: x0^2*x1, 2: x0*x1^2, 3: x1^3,
  // 4: x0^2, 5: x0*x1,   6: x1^2,
  // 7: x0,   8: x1
  // Pairs for n=3: 0:(0,0), 1:(0,1), 2:(0,2), 3:(1,1), 4:(1,2), 5:(2,2)
  const mat = new Int32Array(90);

  for (let x2 = 0; x2 < q; x2++) {
    mat.fill(0);
    const x2Sq = (x2 * x2) % q;

    for (let k = 0; k < 3; k++) {
      const hk = H[k];
      const jk = J[k];
      // Substituted quadratic equation in (x0, x1):
      // c00*x0^2 + c01*x0*x1 + c11*x1^2 + c0*x0 + c1*x1 = rhs
      const c00 = jk[0];
      const c01 = jk[1];
      const c11 = jk[3];
      const c0 = (hk[0] + jk[2] * x2) % q;
      const c1 = (hk[1] + jk[4] * x2) % q;
      let rhs = (targetV[k] - hk[2] * x2 - jk[5] * x2Sq) % q;
      if (rhs < 0) rhs += q;
      const negRhs = rhs === 0 ? 0 : q - rhs;

      // Row 3*k + 0: multiply by 1
      let off = (3 * k) * 10;
      mat[off + 4] = c00;
      mat[off + 5] = c01;
      mat[off + 6] = c11;
      mat[off + 7] = c0;
      mat[off + 8] = c1;
      mat[off + 9] = rhs;

      // Row 3*k + 1: multiply by x0
      off = (3 * k + 1) * 10;
      mat[off + 0] = c00;
      mat[off + 1] = c01;
      mat[off + 2] = c11;
      mat[off + 4] = c0;
      mat[off + 5] = c1;
      mat[off + 7] = negRhs;

      // Row 3*k + 2: multiply by x1
      off = (3 * k + 2) * 10;
      mat[off + 1] = c00;
      mat[off + 2] = c01;
      mat[off + 3] = c11;
      mat[off + 5] = c0;
      mat[off + 6] = c1;
      mat[off + 8] = negRhs;
    }

    const sol = fpRrefSolve9x10(mat, q);
    if (sol !== null) {
      const cand = new Uint8Array([sol[0], sol[1], x2]);
      const check = eval_crystal(H, J, cand, q);
      if (check[0] === targetV[0] && check[1] === targetV[1] && check[2] === targetV[2]) {
        return { witnessVec: cand, stepsChecked: x2 + 1, searchSpace: q };
      }
    }
  }

  return { witnessVec: null, stepsChecked: q, searchSpace: q };
}

/**
 * Blindly crack a supported Tier-0 warm-up challenge directly in the browser/Node
 * without ever touching any planted witness seed.
 */
export function solveWarmupChallenge(challenge) {
  const t0 = performance.now();
  if (!canSolveWarmup(challenge)) {
    return {
      solved: false,
      witnessHex: null,
      method: null,
      stepsChecked: 0,
      searchSpace: 0,
      elapsedMs: performance.now() - t0,
      error: `In-browser warm-up solver only supports Tier-0 F_2 (n <= 16) and F_251 (n = 3) instances; ${challenge.id} requires offline cryptanalysis.`,
    };
  }

  const cseed = hexToBytes(challenge.crystal_seed_hex);
  const targetV = unpack_vec(hexToBytes(challenge.target_v_hex), challenge.m, challenge.q);
  const { H, J } = expand_challenge_crystal(challenge.track, challenge.n, challenge.m, challenge.q, cseed);

  let method;
  let result;
  if (challenge.q === 2) {
    method = "Gray-code F₂ exhaustive search";
    result = solveF2GrayCode(H, J, targetV);
  } else {
    method = "Hybrid Degree-3 Macaulay XL (F₂₅₁)";
    result = solveF251HybridXLN3(H, J, targetV);
  }

  const elapsedMs = performance.now() - t0;
  if (!result.witnessVec) {
    return {
      solved: false,
      witnessHex: null,
      method,
      stepsChecked: result.stepsChecked,
      searchSpace: result.searchSpace,
      elapsedMs,
      error: "Search exhausted without finding a valid witness.",
    };
  }

  const witnessHex = bytesToHex(pack_vec(result.witnessVec, challenge.q));
  return {
    solved: true,
    witnessHex,
    method,
    stepsChecked: result.stepsChecked,
    searchSpace: result.searchSpace,
    elapsedMs,
    error: null,
  };
}
