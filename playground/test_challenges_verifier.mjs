#!/usr/bin/env node
/**
 * Automated Node.js Parity Test for playground/challenges_verifier.js
 *
 * Verifies:
 *  1. Pure-JS FIPS-202 SHA3-256 & SHAKE256 against Node's OpenSSL crypto across
 *     rate-boundary lengths (0, 1, 135, 136, 137, 272, 512 bytes) and multi-block squeezes.
 *  2. Bit-exact parity across ALL 19/19 challenges in challenges/challenges.json
 *     (7 Track A F251-unstructured, 7 Track B F2-pauli-unstructured, 5 Track C Quasicrystal-lifted),
 *     checking crystal_seed_hex, target_v_hex, planted_witness_sha3_256, and 1-bit tamper rejection.
 *  3. Clean error handling on non-canonical F_251 bytes (>= 251), wrong-length hex, and invalid hex.
 *  4. Blind recovery via solveWarmupChallenge on Tier-0 instances (POLARON-F2-N8, POLARON-F2-N14, POLARON-F251-N3).
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  bytesToHex,
  canSolveWarmup,
  expectedWitnessByteLength,
  pack_vec,
  sample_fq_shake,
  sha3_256,
  shake256,
  solveWarmupChallenge,
  utf8ToBytes,
  verifyChallengeWitness,
} from "./challenges_verifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CHALLENGES_PATH = path.resolve(__dirname, "../challenges/challenges.json");

function concatU8(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// =============================================================================
// 1. FIPS-202 SHA3-256 & SHAKE256 Cross-Check vs Node OpenSSL
// =============================================================================

console.log("=== [1/4] FIPS-202 SHA3-256 & SHAKE256 Parity vs node:crypto ===");

const testLengths = [0, 1, 2, 31, 32, 64, 134, 135, 136, 137, 271, 272, 273, 512];
for (const len of testLengths) {
  const msg = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    msg[i] = (i * 73 + 19) & 0xff;
  }

  const gotSha3 = bytesToHex(sha3_256(msg));
  const refSha3 = crypto.createHash("sha3-256").update(msg).digest("hex");
  assert.equal(gotSha3, refSha3, `SHA3-256 mismatch at input length ${len}`);

  for (const outLen of [1, 16, 32, 135, 136, 137, 300]) {
    const gotShake = bytesToHex(shake256(msg, outLen));
    const refShake = crypto.createHash("shake256", { outputLength: outLen }).update(msg).digest("hex");
    assert.equal(gotShake, refShake, `SHAKE256 mismatch at inLen=${len}, outLen=${outLen}`);
  }
}
console.log(`  [PASS] SHA3-256 & SHAKE256 matched node:crypto across ${testLengths.length} boundary lengths.`);

// =============================================================================
// 2. All 19/19 Challenges Bit-Exact Parity + 1-Bit Tamper Rejection
// =============================================================================

console.log("\n=== [2/4] Bit-Exact Parity Across All 19 Challenges ===");

const dataset = JSON.parse(fs.readFileSync(CHALLENGES_PATH, "utf8"));
const challenges = dataset.challenges;
assert.equal(challenges.length, 19, `Expected 19 challenges, found ${challenges.length}`);

const trackCounts = new Map();
let totalVerifyMs = 0;

for (const ch of challenges) {
  trackCounts.set(ch.track, (trackCounts.get(ch.track) || 0) + 1);

  // Check deterministic crystal_seed derivation
  const cseed = sha3_256(concatU8(utf8ToBytes("POLARON-CHALLENGE-V1-CSEED:"), utf8ToBytes(ch.id)));
  assert.equal(bytesToHex(cseed), ch.crystal_seed_hex, `${ch.id}: crystal_seed_hex mismatch`);

  // Reconstruct planted witness using generate_challenges.py formula
  const wseed = sha3_256(concatU8(utf8ToBytes("POLARON-CHALLENGE-V1-WITNESS:"), utf8ToBytes(ch.id)));
  const s = sample_fq_shake("POLARON-CHALLENGE-V1-S", wseed, ch.n, ch.q);
  const rawS = pack_vec(s, ch.q);
  assert.equal(rawS.length, expectedWitnessByteLength(ch), `${ch.id}: expected byte length mismatch`);
  const witnessHex = bytesToHex(rawS);

  // Verify planted witness
  const res = verifyChallengeWitness(ch, witnessHex);
  totalVerifyMs += res.elapsedMs;

  assert.equal(res.error, null, `${ch.id}: unexpected error ${res.error}`);
  assert.equal(res.valid, true, `${ch.id}: planted witness failed verification`);
  assert.equal(res.isPlanted, true, `${ch.id}: planted witness was not flagged isPlanted`);
  assert.equal(res.computedTargetHex, ch.target_v_hex, `${ch.id}: computedTargetHex != target_v_hex`);
  assert.equal(res.expectedTargetHex, ch.target_v_hex, `${ch.id}: expectedTargetHex != target_v_hex`);
  assert.equal(
    res.witnessSha3Hex,
    ch.planted_witness_sha3_256,
    `${ch.id}: witnessSha3Hex != planted_witness_sha3_256`
  );

  // Verify 1-bit canonical tamper is rejected
  const tampered = new Uint8Array(rawS);
  if (ch.q === 2) {
    tampered[0] ^= 0x01;
  } else {
    tampered[0] = (tampered[0] ^ 0x01) < ch.q ? tampered[0] ^ 0x01 : tampered[0] ^ 0x02;
  }
  const badRes = verifyChallengeWitness(ch, bytesToHex(tampered));
  assert.equal(badRes.error, null, `${ch.id}: canonical 1-bit tamper raised error ${badRes.error}`);
  assert.equal(badRes.valid, false, `${ch.id}: 1-bit tamper unexpectedly verified as valid!`);
  assert.equal(badRes.isPlanted, false, `${ch.id}: tampered witness flagged isPlanted`);

  console.log(
    `  [PASS] ${ch.id.padEnd(20)} | ${ch.track.padEnd(22)} | q=${String(ch.q).padStart(3)} n=${String(ch.n).padStart(2)} | ${res.elapsedMs.toFixed(2).padStart(6)} ms | tamper=REJECTED`
  );
}

assert.equal(trackCounts.get("F251-unstructured"), 7, "Expected 7 Track A challenges");
assert.equal(trackCounts.get("F2-pauli-unstructured"), 7, "Expected 7 Track B challenges");
assert.equal(trackCounts.get("Quasicrystal-lifted"), 5, "Expected 5 Track C challenges");
console.log(
  `  All 19/19 challenges verified bit-for-bit (7 Track A + 7 Track B + 5 Track C) in ${totalVerifyMs.toFixed(2)} ms total.`
);

// =============================================================================
// 3. Input Validation & Canonical Encoding Rejection Tests
// =============================================================================

console.log("\n=== [3/4] Input Validation & Canonical Rejection Tests ===");

const chF251 = challenges.find((c) => c.id === "POLARON-F251-N3");
const chF2 = challenges.find((c) => c.id === "POLARON-F2-N14");

// Non-canonical F_251 byte 251 (0xfb) and 255 (0xff)
for (const badHex of ["fb0000", "00ff00", "0102fc"]) {
  const r = verifyChallengeWitness(chF251, badHex);
  assert.equal(r.valid, false, `Non-canonical F_251 ${badHex} must fail`);
  assert.ok(r.error && r.error.includes("Non-canonical"), `Expected non-canonical error, got: ${r.error}`);
}

// Wrong lengths (both F_251 and F_2)
for (const [ch, badHex] of [
  [chF251, "0102"],
  [chF251, "01020304"],
  [chF2, "01"],
  [chF2, "010203"],
]) {
  const r = verifyChallengeWitness(ch, badHex);
  assert.equal(r.valid, false, `${ch.id}: wrong length ${badHex} must fail`);
  assert.ok(r.error && r.error.includes("Expected"), `Expected length error, got: ${r.error}`);
}

// Malformed / empty hex
for (const badHex of ["", "   ", "abc", "zzzz"]) {
  const r = verifyChallengeWitness(chF2, badHex);
  assert.equal(r.valid, false, `Malformed hex ${JSON.stringify(badHex)} must fail`);
  assert.ok(r.error && r.error.length > 0, `Expected non-empty error for ${JSON.stringify(badHex)}`);
}

console.log("  [PASS] Non-canonical F_251 bytes (>=251), wrong lengths, and malformed hex cleanly rejected.");

// =============================================================================
// 4. In-Browser Tier-0 Warm-Up Solver Blind Recovery Tests
// =============================================================================

console.log("\n=== [4/4] Tier-0 Blind Warm-Up Solver Tests ===");

for (const cid of ["POLARON-F2-N8", "POLARON-F2-N14", "POLARON-F251-N3"]) {
  const ch = challenges.find((c) => c.id === cid);
  assert.equal(canSolveWarmup(ch), true, `${cid} should be marked solvable in-browser`);
  const solved = solveWarmupChallenge(ch);
  assert.equal(solved.solved, true, `${cid}: solveWarmupChallenge failed: ${solved.error}`);
  assert.equal(solved.error, null);
  const ver = verifyChallengeWitness(ch, solved.witnessHex);
  assert.equal(ver.valid, true, `${cid}: recovered witness ${solved.witnessHex} failed verification`);
  console.log(
    `  [PASS] Cracked ${cid.padEnd(16)} via ${solved.method} in ${solved.elapsedMs.toFixed(2)} ms (${solved.stepsChecked}/${solved.searchSpace}) | witness=${solved.witnessHex} (${ver.isPlanted ? "planted" : "alternate"})`
  );
}

const frontierCh = challenges.find((c) => c.id === "POLARON-F2-N80");
assert.equal(canSolveWarmup(frontierCh), false, "Frontier challenge must not report warmup-solvable");
const noSolve = solveWarmupChallenge(frontierCh);
assert.equal(noSolve.solved, false);
assert.ok(noSolve.error && noSolve.error.length > 0);

console.log("\n[ALL PASS] Polaron playground challenge verifier parity suite succeeded (19/19 + Tier-0 solvers)!");
