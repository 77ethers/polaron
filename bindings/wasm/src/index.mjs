/**
 * @polaron-pqc/wasm — Zero-dependency freestanding WebAssembly bindings for Polaron.
 *
 * Works identically in Node.js (v20+) and browsers via standard WebAssembly.instantiate
 * and Web Crypto CSPRNG (globalThis.crypto.getRandomValues). Every operation allocates
 * from a scratch arena in WASM linear memory and zeroizes all temporary secret buffers
 * immediately upon return.
 */

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(out);
    return out;
  }
  throw new Error("Web Crypto API (globalThis.crypto.getRandomValues) is unavailable; pass explicit seed/optRand");
}

function asBytes(input, label) {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError(`${label} must be a Uint8Array or ArrayBufferView`);
}

function checkLen(bytes, expected, label) {
  if (bytes.length !== expected) {
    throw new RangeError(`${label} must be exactly ${expected} bytes (got ${bytes.length})`);
  }
}

function makeScheme(exports, spec) {
  const { name, skBytes, pkBytes, sigBytes, keygenFn, signFn, verifyFn } = spec;

  function memU8() {
    return new Uint8Array(exports.memory.buffer);
  }

  function alloc(len) {
    const ptr = exports.polaron_wasm_alloc(len);
    if (len > 0 && ptr === 0) {
      throw new Error("WASM linear memory allocation failed");
    }
    return ptr;
  }

  return Object.freeze({
    name,
    SK_BYTES: skBytes,
    PK_BYTES: pkBytes,
    SIG_BYTES: sigBytes,

    keygen(seed = undefined) {
      const seedBytes = seed === undefined ? defaultRandomBytes(skBytes) : asBytes(seed, "seed");
      checkLen(seedBytes, skBytes, "seed");

      const mark = exports.polaron_wasm_heap_mark();
      try {
        const seedPtr = alloc(skBytes);
        const pkPtr = alloc(pkBytes);
        const skPtr = alloc(skBytes);
        memU8().set(seedBytes, seedPtr);

        const rc = keygenFn(pkPtr, skPtr, seedPtr);
        if (rc !== 0) {
          throw new Error(`${name} keygen failed (rc=${rc})`);
        }
        const view = memU8();
        return {
          publicKey: view.slice(pkPtr, pkPtr + pkBytes),
          secretKey: view.slice(skPtr, skPtr + skBytes),
        };
      } finally {
        exports.polaron_wasm_heap_reset(mark);
      }
    },

    sign(secretKey, message, options = {}) {
      const skBytesArr = asBytes(secretKey, "secretKey");
      checkLen(skBytesArr, skBytes, "secretKey");
      const msgBytes = asBytes(message, "message");

      if (options.optRand !== undefined && options.deterministic) {
        throw new Error("Cannot specify both optRand and deterministic: true");
      }
      let optRandBytes;
      if (options.deterministic) {
        optRandBytes = new Uint8Array(32);
      } else if (options.optRand !== undefined) {
        optRandBytes = asBytes(options.optRand, "optRand");
        checkLen(optRandBytes, 32, "optRand");
      } else {
        optRandBytes = defaultRandomBytes(32);
      }

      const mark = exports.polaron_wasm_heap_mark();
      try {
        const skPtr = alloc(skBytes);
        const randPtr = alloc(32);
        const msgPtr = msgBytes.length > 0 ? alloc(msgBytes.length) : 0;
        const sigPtr = alloc(sigBytes);

        const view = memU8();
        view.set(skBytesArr, skPtr);
        view.set(optRandBytes, randPtr);
        if (msgBytes.length > 0) {
          view.set(msgBytes, msgPtr);
        }

        const rc = signFn(sigPtr, msgPtr, msgBytes.length, skPtr, randPtr);
        if (rc !== 0) {
          throw new Error(`${name} sign failed (rc=${rc})`);
        }
        return memU8().slice(sigPtr, sigPtr + sigBytes);
      } finally {
        exports.polaron_wasm_heap_reset(mark);
      }
    },

    verify(publicKey, message, signature) {
      const pkBytesArr = asBytes(publicKey, "publicKey");
      const msgBytes = asBytes(message, "message");
      const sigBytesArr = asBytes(signature, "signature");
      if (pkBytesArr.length !== pkBytes || sigBytesArr.length !== sigBytes) {
        return false;
      }

      const mark = exports.polaron_wasm_heap_mark();
      try {
        const pkPtr = alloc(pkBytes);
        const sigPtr = alloc(sigBytes);
        const msgPtr = msgBytes.length > 0 ? alloc(msgBytes.length) : 0;

        const view = memU8();
        view.set(pkBytesArr, pkPtr);
        view.set(sigBytesArr, sigPtr);
        if (msgBytes.length > 0) {
          view.set(msgBytes, msgPtr);
        }

        return verifyFn(sigPtr, msgPtr, msgBytes.length, pkPtr) === 0;
      } finally {
        exports.polaron_wasm_heap_reset(mark);
      }
    },
  });
}

async function defaultWasmBytes() {
  const wasmUrl = new URL("../dist/polaron.wasm", import.meta.url);
  if (typeof process !== "undefined" && process.versions && process.versions.node) {
    const { readFile } = await import("node:fs/promises");
    return readFile(wasmUrl);
  }
  const resp = await fetch(wasmUrl);
  if (!resp.ok) {
    throw new Error(`Failed to fetch polaron.wasm: HTTP ${resp.status}`);
  }
  return resp.arrayBuffer();
}

/**
 * Instantiate the freestanding Polaron WebAssembly module.
 *
 * @param {ArrayBuffer | Uint8Array | WebAssembly.Module} [wasmSource] Optional preloaded WASM bytes or module.
 */
export async function loadPolaron(wasmSource = undefined) {
  let instance;
  if (wasmSource instanceof WebAssembly.Module) {
    instance = await WebAssembly.instantiate(wasmSource, {});
  } else {
    const bytes = wasmSource === undefined ? await defaultWasmBytes() : wasmSource;
    const res = await WebAssembly.instantiate(bytes, {});
    instance = res.instance;
  }

  const e = instance.exports;
  const polaron128f = makeScheme(e, {
    name: "Polaron-128f",
    skBytes: 32,
    pkBytes: 88,
    sigBytes: 4363,
    keygenFn: e.polaron128f_keygen_seed,
    signFn: e.polaron128f_sign_hedged,
    verifyFn: e.polaron128f_verify,
  });

  const polaron128s = makeScheme(e, {
    name: "Polaron-128s",
    skBytes: 32,
    pkBytes: 64,
    sigBytes: 3955,
    keygenFn: e.polaron128s_keygen_seed,
    signFn: e.polaron128s_sign_hedged,
    verifyFn: e.polaron128s_verify,
  });

  const hybrid128f = makeScheme(e, {
    name: "Ed25519+Polaron-128f",
    skBytes: 32,
    pkBytes: 120,
    sigBytes: 4427,
    keygenFn: e.polaron_hybrid_128f_keygen_seed,
    signFn: e.polaron_hybrid_128f_sign_hedged,
    verifyFn: e.polaron_hybrid_128f_verify,
  });

  const hybrid128s = makeScheme(e, {
    name: "Ed25519+Polaron-128s",
    skBytes: 32,
    pkBytes: 96,
    sigBytes: 4019,
    keygenFn: e.polaron_hybrid_128s_keygen_seed,
    signFn: e.polaron_hybrid_128s_sign_hedged,
    verifyFn: e.polaron_hybrid_128s_verify,
  });

  return Object.freeze({
    polaron128f,
    polaron128s,
    hybrid128f,
    hybrid128s,
    // Default recommended profile: Ed25519 + Polaron-128s Hybrid Composite
    keygen: hybrid128s.keygen,
    sign: hybrid128s.sign,
    verify: hybrid128s.verify,
  });
}
