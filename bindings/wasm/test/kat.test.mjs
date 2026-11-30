import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadPolaron } from "../src/index.mjs";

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
