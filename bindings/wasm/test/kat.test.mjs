import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadPolaron } from "../src/index.mjs";

const ED25519_L = Uint8Array.from([
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
]);

function addEd25519LToS(sig) {
  const out = sig.slice();
  let carry = 0;
  for (let i = 0; i < 32; i++) {
    const sum = out[32 + i] + ED25519_L[i] + carry;
    out[32 + i] = sum & 0xff;
    carry = sum >> 8;
  }
  return out;
}

function makeOffsetView(bytes, prefix = 17, suffix = 19) {
  const backing = new Uint8Array(prefix + bytes.length + suffix);
  backing.fill(0xa5);
  backing.set(bytes, prefix);
  const view = backing.subarray(prefix, prefix + bytes.length);
  assert.equal(view.byteOffset, prefix);
  assert.equal(view.length, bytes.length);
  return view;
}

function hexToBytes(hex) {
  assert.equal(hex.length % 2, 0, "odd hex length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function loadKat(filename) {
  const url = new URL(`../../../test_vectors/${filename}`, import.meta.url);
  return JSON.parse(readFileSync(url, "utf8"));
}

function verifyKatSet(scheme, vectors, checkHybridSplit = false) {
  assert.equal(vectors.length, 3);
  for (const v of vectors) {
    const seed = hexToBytes(v.sk_seed_hex);
    const optRand = hexToBytes(v.opt_rand_hex);
    const expectedPk = hexToBytes(v.pk_hex);
    const msg = hexToBytes(v.msg_hex);
    const expectedSig = hexToBytes(v.sig_hex);

    const { publicKey, secretKey } = scheme.keygen(seed);
    assert.deepEqual(secretKey, seed);
    assert.deepEqual(publicKey, expectedPk);

    const sig = scheme.sign(secretKey, msg, { optRand });
    assert.deepEqual(sig, expectedSig);
    assert.equal(scheme.verify(publicKey, msg, sig), true);

    // Tampered signature must fail
    const badSig = sig.slice();
    badSig[Math.floor(badSig.length / 2)] ^= 0x01;
    assert.equal(scheme.verify(publicKey, msg, badSig), false);

    // Tampered message must fail
    const badMsg = new Uint8Array(msg.length + 1);
    badMsg.set(msg);
    badMsg[msg.length] = 0x55;
    assert.equal(scheme.verify(publicKey, badMsg, sig), false);

    // Truncated buffers must fail cleanly
    assert.equal(scheme.verify(publicKey.slice(0, -1), msg, sig), false);
    assert.equal(scheme.verify(publicKey, msg, sig.slice(0, -1)), false);

    if (checkHybridSplit) {
      const edBad = sig.slice();
      edBad[7] ^= 0x01;
      assert.equal(scheme.verify(publicKey, msg, edBad), false);

      const pqBad = sig.slice();
      pqBad[64 + 19] ^= 0x01;
      assert.equal(scheme.verify(publicKey, msg, pqBad), false);

      const pkBad = publicKey.slice();
      pkBad[0] ^= 0x01;
      assert.equal(scheme.verify(pkBad, msg, sig), false);

      const pkPqBad = publicKey.slice();
      pkPqBad[40] ^= 0x01;
      assert.equal(scheme.verify(pkPqBad, msg, sig), false);
    }
  }
}

test("WASM Polaron-128f KATs bit-for-bit", async () => {
  const polaron = await loadPolaron();
  const data = loadKat("polaron128f_kat.json");
  verifyKatSet(polaron.polaron128f, data.vectors);
});

test("WASM Polaron-128s KATs bit-for-bit", async () => {
  const polaron = await loadPolaron();
  const data = loadKat("polaron128s_kat.json");
  verifyKatSet(polaron.polaron128s, data.vectors);
});

test("WASM Hybrid Ed25519+Polaron-128f/128s KATs & stripping resistance", async () => {
  const polaron = await loadPolaron();
  const data = loadKat("polaron_hybrid_kat.json");
  verifyKatSet(polaron.hybrid128f, data.ed25519_polaron128f, true);
  verifyKatSet(polaron.hybrid128s, data.ed25519_polaron128s, true);
});

test("WASM default CSPRNG hedging, empty/large messages, and error checks", async () => {
  const polaron = await loadPolaron();
  const { publicKey, secretKey } = polaron.keygen();
  assert.equal(publicKey.length, 96);
  assert.equal(secretKey.length, 32);

  const msg = new TextEncoder().encode("WebAssembly freestanding Polaron!");
  const s1 = polaron.sign(secretKey, msg);
  const s2 = polaron.sign(secretKey, msg);
  assert.notDeepEqual(s1, s2, "hedged Web Crypto signatures must differ");
  assert.equal(polaron.verify(publicKey, msg, s1), true);
  assert.equal(polaron.verify(publicKey, msg, s2), true);

  // Empty & large (256 KB) message exercising WASM linear memory growth + reset
  const empty = new Uint8Array(0);
  const sigEmpty = polaron.sign(secretKey, empty, { deterministic: true });
  assert.equal(polaron.verify(publicKey, empty, sigEmpty), true);

  const large = new Uint8Array(262144);
  for (let i = 0; i < large.length; i++) large[i] = i & 0xff;
  const sigLarge = polaron.sign(secretKey, large, { deterministic: true });
  assert.equal(polaron.verify(publicKey, large, sigLarge), true);

  assert.throws(() => polaron.keygen(new Uint8Array(10)), RangeError);
  assert.throws(() => polaron.sign(new Uint8Array(10), msg), RangeError);
});

test("WASM invalid lengths, option conflicts, and bad JS input types across all 4 schemes", async () => {
  const polaron = await loadPolaron();
  const schemes = [
    polaron.polaron128f,
    polaron.polaron128s,
    polaron.hybrid128f,
    polaron.hybrid128s,
  ];
  const seed = new Uint8Array(32).fill(0x3c);
  const msg = new TextEncoder().encode("wasm input boundary validation");
  const badTypes = ["string", 12345, null, {}, [1, 2, 3], true];

  for (const scheme of schemes) {
    const { publicKey, secretKey } = scheme.keygen(seed);
    const sig = scheme.sign(secretKey, msg, { deterministic: true });
    assert.equal(scheme.verify(publicKey, msg, sig), true);

    // keygen: empty, len-1, len+1 -> RangeError; bad types -> TypeError
    for (const badLen of [0, scheme.SK_BYTES - 1, scheme.SK_BYTES + 1]) {
      assert.throws(() => scheme.keygen(new Uint8Array(badLen)), RangeError);
    }
    for (const bad of badTypes) {
      assert.throws(() => scheme.keygen(bad), TypeError);
    }

    // sign: sk empty, len-1, len+1 -> RangeError; bad types -> TypeError
    for (const badLen of [0, scheme.SK_BYTES - 1, scheme.SK_BYTES + 1]) {
      assert.throws(() => scheme.sign(new Uint8Array(badLen), msg), RangeError);
    }
    for (const bad of [...badTypes, undefined]) {
      assert.throws(() => scheme.sign(bad, msg), TypeError);
      assert.throws(() => scheme.sign(secretKey, bad), TypeError);
    }

    // sign: optRand empty, len-1, len+1 -> RangeError; bad types -> TypeError
    for (const badLen of [0, 31, 33]) {
      assert.throws(
        () => scheme.sign(secretKey, msg, { optRand: new Uint8Array(badLen) }),
        RangeError,
      );
    }
    for (const bad of badTypes) {
      assert.throws(() => scheme.sign(secretKey, msg, { optRand: bad }), TypeError);
    }

    // sign: conflicting { optRand, deterministic: true } -> Error
    assert.throws(
      () => scheme.sign(secretKey, msg, { optRand: new Uint8Array(32), deterministic: true }),
      Error,
    );

    // verify: empty, truncated (len-1), and over-length (len+1) -> false
    const overPk = new Uint8Array(scheme.PK_BYTES + 1);
    overPk.set(publicKey);
    const overSig = new Uint8Array(scheme.SIG_BYTES + 1);
    overSig.set(sig);
    for (const badPk of [new Uint8Array(0), publicKey.slice(0, -1), overPk]) {
      assert.equal(scheme.verify(badPk, msg, sig), false);
    }
    for (const badSig of [new Uint8Array(0), sig.slice(0, -1), overSig]) {
      assert.equal(scheme.verify(publicKey, msg, badSig), false);
    }

    // verify: bad JS types -> TypeError
    for (const bad of [...badTypes, undefined]) {
      assert.throws(() => scheme.verify(bad, msg, sig), TypeError);
      assert.throws(() => scheme.verify(publicKey, bad, sig), TypeError);
      assert.throws(() => scheme.verify(publicKey, msg, bad), TypeError);
    }
  }
});

test("WASM non-zero byteOffset Uint8Array subarray and DataView inputs across all 4 schemes", async () => {
  const polaron = await loadPolaron();
  const schemes = [
    polaron.polaron128f,
    polaron.polaron128s,
    polaron.hybrid128f,
    polaron.hybrid128s,
  ];
  const rawSeed = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff);
  const rawRand = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 5) & 0xff);
  const rawMsg = new TextEncoder().encode("subarray byteOffset alignment verification");

  for (const scheme of schemes) {
    const refKp = scheme.keygen(rawSeed);
    const refSig = scheme.sign(refKp.secretKey, rawMsg, { optRand: rawRand });

    const seedView = makeOffsetView(rawSeed, 13, 11);
    const randView = makeOffsetView(rawRand, 29, 7);
    const msgView = makeOffsetView(rawMsg, 23, 17);

    const kp = scheme.keygen(seedView);
    assert.deepEqual(kp.publicKey, refKp.publicKey);
    assert.deepEqual(kp.secretKey, refKp.secretKey);

    const skView = makeOffsetView(kp.secretKey, 19, 13);
    const sig = scheme.sign(skView, msgView, { optRand: randView });
    assert.deepEqual(sig, refSig);

    const pkView = makeOffsetView(kp.publicKey, 31, 9);
    const sigView = makeOffsetView(sig, 41, 15);
    assert.equal(scheme.verify(pkView, msgView, sigView), true);

    // Non-Uint8Array ArrayBufferView with non-zero byteOffset (DataView)
    const pkDv = new DataView(pkView.buffer, pkView.byteOffset, pkView.byteLength);
    const msgDv = new DataView(msgView.buffer, msgView.byteOffset, msgView.byteLength);
    const sigDv = new DataView(sigView.buffer, sigView.byteOffset, sigView.byteLength);
    assert.equal(scheme.verify(pkDv, msgDv, sigDv), true);

    // Empty message subarray with non-zero byteOffset
    const emptyOffset = makeOffsetView(new Uint8Array(0), 25, 25);
    const sigEmpty = scheme.sign(skView, emptyOffset, { deterministic: true });
    assert.equal(scheme.verify(pkView, emptyOffset, sigEmpty), true);
  }
});

test("WASM hybrid PK tamper, stripping, non-canonical F_251, and non-canonical Ed25519 S+L", async () => {
  const polaron = await loadPolaron();
  const seed = new Uint8Array(32).fill(0x6e);
  const msg = new TextEncoder().encode("malleability & stripping resistance in WASM");

  // Standalone Polaron-128f: non-canonical F_251 (253, 251, 255) in sig & PK
  {
    const { publicKey, secretKey } = polaron.polaron128f.keygen(seed);
    const sig = polaron.polaron128f.sign(secretKey, msg, { deterministic: true });
    assert.equal(polaron.polaron128f.verify(publicKey, msg, sig), true);

    for (const [off, val] of [
      [96, 253],
      [1608, 251],
      [1626, 255],
    ]) {
      const bad = sig.slice();
      bad[off] = val;
      assert.equal(polaron.polaron128f.verify(publicKey, msg, bad), false);
    }

    const badPk = publicKey.slice();
    badPk[32] = 253;
    assert.equal(polaron.polaron128f.verify(badPk, msg, sig), false);
  }

  // Hybrid128f & Hybrid128s
  for (const [hybrid, standalone, is128f] of [
    [polaron.hybrid128f, polaron.polaron128f, true],
    [polaron.hybrid128s, polaron.polaron128s, false],
  ]) {
    const { publicKey, secretKey } = hybrid.keygen(seed);
    const sig = hybrid.sign(secretKey, msg, { deterministic: true });
    assert.equal(hybrid.verify(publicKey, msg, sig), true);

    // PQ public-key half tamper (pk[40] ^= 1) & Ed25519 PK half tamper (pk[0] ^= 1)
    const pkPqBad = publicKey.slice();
    pkPqBad[40] ^= 0x01;
    assert.equal(hybrid.verify(pkPqBad, msg, sig), false);
    const pkEdBad = publicKey.slice();
    pkEdBad[0] ^= 0x01;
    assert.equal(hybrid.verify(pkEdBad, msg, sig), false);

    // Length-stripped signatures rejected
    assert.equal(hybrid.verify(publicKey, msg, sig.slice(0, 64)), false);
    assert.equal(hybrid.verify(publicKey, msg, sig.slice(64)), false);

    // Cryptographic stripping: PQ half of hybrid sig must NOT verify under standalone
    assert.equal(standalone.verify(publicKey.slice(32), msg, sig.slice(64)), false);

    // Standalone signature padded into hybrid slot must NOT verify
    const stKp = standalone.keygen(seed);
    const stSig = standalone.sign(stKp.secretKey, msg, { deterministic: true });
    const forged = new Uint8Array(hybrid.SIG_BYTES);
    forged.set(stSig, 64);
    assert.equal(hybrid.verify(publicKey, msg, forged), false);

    // Non-canonical Ed25519 scalar S + L must reject
    assert.equal(hybrid.verify(publicKey, msg, addEd25519LToS(sig)), false);

    // Non-canonical F_251 byte in Hybrid128f PQ half
    if (is128f) {
      for (const [off, val] of [
        [64 + 96, 253],
        [64 + 1608, 251],
        [64 + 1626, 255],
      ]) {
        const bad = sig.slice();
        bad[off] = val;
        assert.equal(hybrid.verify(publicKey, msg, bad), false);
      }
      const badHpk = publicKey.slice();
      badHpk[64] = 253;
      assert.equal(hybrid.verify(badHpk, msg, sig), false);
    }
  }
});

test("WASM repeated-call arena watermark stability (50 sign+verify cycles, zero growth/leak)", async () => {
  const wasmUrl = new URL("../dist/polaron.wasm", import.meta.url);
  const wasmBytes = readFileSync(wasmUrl);

  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const e = instance.exports;

  const rawSchemes = [
    {
      name: "Polaron-128f",
      pkBytes: 88,
      sigBytes: 4363,
      keygen: e.polaron128f_keygen_seed,
      sign: e.polaron128f_sign_hedged,
      verify: e.polaron128f_verify,
    },
    {
      name: "Polaron-128s",
      pkBytes: 64,
      sigBytes: 3955,
      keygen: e.polaron128s_keygen_seed,
      sign: e.polaron128s_sign_hedged,
      verify: e.polaron128s_verify,
    },
    {
      name: "Ed25519+Polaron-128f",
      pkBytes: 120,
      sigBytes: 4427,
      keygen: e.polaron_hybrid_128f_keygen_seed,
      sign: e.polaron_hybrid_128f_sign_hedged,
      verify: e.polaron_hybrid_128f_verify,
    },
    {
      name: "Ed25519+Polaron-128s",
      pkBytes: 96,
      sigBytes: 4019,
      keygen: e.polaron_hybrid_128s_keygen_seed,
      sign: e.polaron_hybrid_128s_sign_hedged,
      verify: e.polaron_hybrid_128s_verify,
    },
  ];

  // Warm up keygen + 1 sign/verify for the largest scheme so initial linear-memory pages settle
  const polaron = await loadPolaron(wasmBytes);
  const wrapperSchemes = [
    polaron.polaron128f,
    polaron.polaron128s,
    polaron.hybrid128f,
    polaron.hybrid128s,
  ];
  const keypairs = wrapperSchemes.map((s, idx) =>
    s.keygen(Uint8Array.from({ length: 32 }, (_, j) => (idx * 41 + j) & 0xff)),
  );
  const optRand = Uint8Array.from({ length: 32 }, (_, i) => (i * 23 + 9) & 0xff);

  {
    const warmMark = e.polaron_wasm_heap_mark();
    const skPtr = e.polaron_wasm_alloc(32);
    const randPtr = e.polaron_wasm_alloc(32);
    const msgPtr = e.polaron_wasm_alloc(128);
    const sigPtr = e.polaron_wasm_alloc(4427);
    const pkPtr = e.polaron_wasm_alloc(120);
    const view = new Uint8Array(e.memory.buffer);
    view.set(keypairs[2].secretKey, skPtr);
    view.set(optRand, randPtr);
    view.set(keypairs[2].publicKey, pkPtr);
    assert.equal(e.polaron_hybrid_128f_sign_hedged(sigPtr, msgPtr, 128, skPtr, randPtr), 0);
    assert.equal(e.polaron_hybrid_128f_verify(sigPtr, msgPtr, 128, pkPtr), 0);
    e.polaron_wasm_heap_reset(warmMark);
  }

  const baselineMark = e.polaron_wasm_heap_mark();
  const baselineMemBytes = e.memory.buffer.byteLength;

  // 50 sign+verify cycles rotating across all 4 profiles: assert zero watermark drift,
  // zero WASM linear memory growth, and complete scratch zeroization every iteration
  for (let i = 0; i < 50; i++) {
    const idx = i % rawSchemes.length;
    const rs = rawSchemes[idx];
    const kp = keypairs[idx];
    const msg = new Uint8Array(128);
    msg.fill(i & 0xff);
    optRand[0] = i & 0xff;

    const mark = e.polaron_wasm_heap_mark();
    assert.equal(mark, baselineMark, `heap watermark drifted before cycle ${i}`);

    const skPtr = e.polaron_wasm_alloc(32);
    const randPtr = e.polaron_wasm_alloc(32);
    const msgPtr = e.polaron_wasm_alloc(msg.length);
    const sigPtr = e.polaron_wasm_alloc(rs.sigBytes);
    const pkPtr = e.polaron_wasm_alloc(rs.pkBytes);
    const view = new Uint8Array(e.memory.buffer);
    view.set(kp.secretKey, skPtr);
    view.set(optRand, randPtr);
    view.set(msg, msgPtr);
    view.set(kp.publicKey, pkPtr);

    assert.equal(rs.sign(sigPtr, msgPtr, msg.length, skPtr, randPtr), 0);
    assert.equal(rs.verify(sigPtr, msgPtr, msg.length, pkPtr), 0);
    e.polaron_wasm_heap_reset(mark);

    assert.equal(e.polaron_wasm_heap_mark(), baselineMark, `heap watermark leaked after cycle ${i}`);
    assert.equal(
      e.memory.buffer.byteLength,
      baselineMemBytes,
      `WASM linear memory grew unexpectedly on cycle ${i}`,
    );

    const scrubbed = new Uint8Array(e.memory.buffer, baselineMark, 256);
    assert.equal(scrubbed.every((b) => b === 0), true, `scratch arena not zeroized on cycle ${i}`);
  }

  // Also exercise high-level wrapper across all 4 profiles including rejected-input paths
  for (let i = 0; i < wrapperSchemes.length; i++) {
    const sch = wrapperSchemes[i];
    const kp = keypairs[i];
    const msg = new Uint8Array(64).fill(i + 1);
    const sig = sch.sign(kp.secretKey, msg);
    assert.equal(sch.verify(kp.publicKey, msg, sig), true);
    assert.equal(sch.verify(kp.publicKey, msg, sig.slice(0, -1)), false);
  }
});
