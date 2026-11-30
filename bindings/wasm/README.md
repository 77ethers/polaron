# `@polaron-pqc/wasm` — Freestanding WebAssembly Bindings

Zero-Emscripten, zero-WASI, zero-libc standalone WebAssembly module compiled directly from the constant-time C99 `libpolaron` core with automatic scratch-arena zeroization.

## Build & Test

```bash
make -C bindings/wasm test
```

## Usage (Node.js & Browsers)

```js
import { loadPolaron } from "@polaron-pqc/wasm";

const polaron = await loadPolaron();
const { publicKey, secretKey } = polaron.keygen();
const msg = new TextEncoder().encode("post-quantum wasm");
const sig = polaron.sign(secretKey, msg);
console.log("valid:", polaron.verify(publicKey, msg, sig));
```
