export interface KeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface SignOptions {
  /** Explicit 32-byte hedging randomness (useful for deterministic KAT verification). */
  optRand?: Uint8Array;
  /** If true, uses all-zero optRand for deterministic signing. */
  deterministic?: boolean;
}

export interface PolaronScheme {
  readonly name: string;
  readonly SK_BYTES: number;
  readonly PK_BYTES: number;
  readonly SIG_BYTES: number;

  /** Generate a keypair. Uses Web Crypto CSPRNG if `seed` is omitted. */
  keygen(seed?: Uint8Array): KeyPair;

  /** Sign `message` with `secretKey`. Defaults to hedged signing via Web Crypto CSPRNG. */
  sign(secretKey: Uint8Array, message: Uint8Array, options?: SignOptions): Uint8Array;

  /** Verify `signature` over `message` against `publicKey`. Returns true iff valid. */
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
}

export interface PolaronWasm {
  readonly polaron128f: PolaronScheme;
  readonly polaron128s: PolaronScheme;
  readonly hybrid128f: PolaronScheme;
  readonly hybrid128s: PolaronScheme;
  /** Default recommended profile (`hybrid128s`). */
  keygen(seed?: Uint8Array): KeyPair;
  sign(secretKey: Uint8Array, message: Uint8Array, options?: SignOptions): Uint8Array;
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
}

export function loadPolaron(
  wasmSource?: ArrayBuffer | Uint8Array | WebAssembly.Module
): Promise<PolaronWasm>;
