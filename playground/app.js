/**
 * Polaron Interactive WebAssembly Workbench
 * Loads freestanding 133 KB polaron.wasm directly in the browser (zero backend).
 */

import { loadPolaron } from "./wasm/index.mjs";
import {
  canSolveWarmup,
  expectedWitnessByteLength,
  solveWarmupChallenge,
  verifyChallengeWitness,
} from "./challenges_verifier.js";

const PROFILES = {
  hybrid128s: {
    label: "Ed25519 + Polaron-128s",
    sk: 32,
    pk: 96,
    sig: 4019,
    soundness: "Ed25519 + 134.4 bits",
    field: "F₂ / GF(2¹³⁶) + Ed25519",
    pkAnatomy: "Layout: 32 B canonical Ed25519 PK ‖ 64 B Polaron-128s PK (32 B seed_G + 32 B v).",
    sigAnatomy: "Layout: 64 B RFC 8032 Ed25519 sig ‖ 3,955 B Polaron-128s VOLEitH transcript (both sign DOM ‖ pk_ed ‖ pk_pq ‖ H(msg)).",
  },
  hybrid128f: {
    label: "Ed25519 + Polaron-128f",
    sk: 32,
    pk: 120,
    sig: 4427,
    soundness: "Ed25519 + 133.9 bits",
    field: "F₂₅₁¹⁷ + Ed25519 (FIPS-202)",
    pkAnatomy: "Layout: 32 B canonical Ed25519 PK ‖ 88 B Polaron-128f PK (32 B seed_G + 56 B v).",
    sigAnatomy: "Layout: 64 B RFC 8032 Ed25519 sig ‖ 4,363 B Polaron-128f VOLEitH transcript (both sign DOM ‖ pk_ed ‖ pk_pq ‖ H(msg)).",
  },
  polaron128s: {
    label: "Polaron-128s",
    sk: 32,
    pk: 64,
    sig: 3955,
    soundness: "134.4 bits (769 / 2¹⁴⁴)",
    field: "Pauli F₂ / GF(2¹³⁶) + AES-128 MMO",
    pkAnatomy: "Layout: 32 B crystal seed_G ‖ 32 B target vector v ∈ F₂²⁵⁶.",
    sigAnatomy: "Layout: 32 B salt ‖ 64 B commitments ‖ 17 GGM sibling paths ‖ masked VOLE response.",
  },
  polaron128f: {
    label: "Polaron-128f",
    sk: 32,
    pk: 88,
    sig: 4363,
    soundness: "133.9 bits (< 59 / 2¹³⁹)",
    field: "F₂₅₁[X]/(X¹⁷+X+14) (FIPS-202)",
    pkAnatomy: "Layout: 32 B crystal seed_G ‖ 56 B target vector v ∈ F₂₅₁⁵⁶.",
    sigAnatomy: "Layout: 32 B salt ‖ 64 B commitments ‖ 17 depth-8 GGM paths ‖ F₂₅₁ VOLE response.",
  },
};

// Normative SPEC.md KAT Vector #1 for each profile (from test_vectors/*.json).
const KAT_VECTORS = {
  polaron128f: {
    skSeedHex: "dbcdc244d07810c43f98b4e67bd9ee84a6bad38e75f11b664a0c47d1b54876db",
    msgHex: "506f6c61726f6e3a20506f73742d5175616e74756d2043727970746f67726170687920696e73706972656420627920416e69736f74726f706963204372797374616c73",
    pkHex: "c72d163c208f012963a57122220f4f39902f35075ae0a6741c0b53f5f7bcfcb4e287de459d9d413d21729f16a62d8c6b439a9184be5142562482a00cd668ba3943b46223cde0c8aff5a3c2efea1683c873b76f5c2823af8e",
    sigSha256: "a6b2d5dbc60d9ae71108793bffa5426c2485d4d0ea5276a14ff805ca5237da04",
  },
  polaron128s: {
    skSeedHex: "f5ef86e43b163d5009dbbd24dfaa976f78daf0a285140f221c024e10ed97f11d",
    msgHex: "506f6c61726f6e2d313238733a205061756c692d4578636c7573696f6e20465f32204372797374616c206f76657220474628325e31333629",
    pkHex: "ba599e4acb9f1929f18e1a640682f67fc94c851b2d6e4b6ebd9afc1810040bf9a8c3841646c812c8fdb6505ce53fe61e90ebb4613a4069b0bc0a5308492c8289",
    sigSha256: "6bf52639b108aeee39fe8e3e843a002bc6dca37ad6d8a7012f541aea396e1e37",
  },
  hybrid128f: {
    skSeedHex: "bd390c90a21e7b0047550d5a4660b3ec15b29d19c73248b5ef42ab563e2325f7",
    msgHex: "45643235353139202b20506f6c61726f6e2048796272696420436f6d706f736974653a20436c6173736963616c202b20506f73742d5175616e74756d205365637572697479",
    pkHex: "f7b08c3e58ffd700fb81c8610a3cd0a95794ff828c8d33d3e7a571afd0b4fee88c93257182c93d5241e0de6e1a126d39213ad2ba966256b17134107796134bfe9b686f2e37e16a059b0b086f4d16235b20034d0c0d645129b0a9cf3b1372b5526f333fb34c73f6acb39fbecbb6de13df084fc54071ddaeb4",
    sigSha256: "db83c3edab4b8e709561840ea7177f6a1e74195aee41791bfa1477443afa63a4",
  },
  hybrid128s: {
    skSeedHex: "c66e5bbe2af3c8cd952211d8312c4801e909a3b696985371e6dfc37ed06ca8b9",
    msgHex: "45643235353139202b20506f6c61726f6e2048796272696420436f6d706f736974653a20436c6173736963616c202b20506f73742d5175616e74756d205365637572697479",
    pkHex: "084ee0678d0cd9b7f741e421ae9cd8914bb251967ddcaec20bc19edb37791941a3b75ad45f22e5e3b7c560d37ac14695f8861e40dd5ee7428ced350857b8ae4a01046595f9796dbaf95f25869de3d891bcd0327b51a4a5de070e7c1e62402f11",
    sigSha256: "019a98e87c8517ec3c872e06a01ec5cb163daa05cf089f7bf0bff0acfebff327",
  },
};

const COMP_BASELINES = [
  { name: "ML-DSA-44 (Lattice)", pk: 1312, sig: 2420 },
  { name: "FN-DSA-512 (Lattice)", pk: 897, sig: 666 },
  { name: "SLH-DSA-128s (Hash)", pk: 32, sig: 7856 },
];

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  const clean = hex.trim().replace(/^0x/i, "").replace(/\s+/g, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256Hex(bytes) {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return "(Web Crypto subtle unavailable on insecure origin)";
}

function formatMs(ms) {
  return `${ms.toFixed(2)} ms`;
}

function renderComparisonBars(profileKey) {
  const active = PROFILES[profileKey];
  const pkItems = [
    { name: active.label, val: active.pk, highlight: true },
    ...COMP_BASELINES.map((b) => ({ name: b.name, val: b.pk, highlight: false })),
  ];
  const sigItems = [
    { name: active.label, val: active.sig, highlight: true },
    ...COMP_BASELINES.map((b) => ({ name: b.name, val: b.sig, highlight: false })),
  ];

  const render = (containerId, items) => {
    const max = Math.max(...items.map((x) => x.val));
    const el = document.getElementById(containerId);
    el.innerHTML = items
      .map((item) => {
        const pct = Math.max(2, Math.round((item.val / max) * 100));
        return `
          <div class="bar-row ${item.highlight ? "highlight" : ""}">
            <span class="bar-label" title="${item.name}">${item.name}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            <span class="bar-val">${item.val.toLocaleString()} B</span>
          </div>`;
      })
      .join("");
  };

  render("pk-bars", pkItems);
  render("sig-bars", sigItems);
}

const state = {
  polaron: null,
  profile: "hybrid128s",
  secretKey: null,
  publicKey: null,
  origPublicKey: null,
  signature: null,
  origSignature: null,
  origMessage: null,
  tamperNote: null,
};

function currentScheme() {
  return state.polaron[state.profile];
}

function updateProfileUI() {
  const info = PROFILES[state.profile];
  document.querySelectorAll(".profile-tab").forEach((btn) => {
    const active = btn.dataset.profile === state.profile;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.getElementById("spec-sk").textContent = `${info.sk} B`;
  document.getElementById("spec-pk").textContent = `${info.pk} B`;
  document.getElementById("spec-sig").textContent = `${info.sig.toLocaleString()} B`;
  document.getElementById("spec-sound").textContent = info.soundness;
  document.getElementById("spec-field").textContent = info.field;
  document.getElementById("pk-anatomy").textContent = info.pkAnatomy;
  document.getElementById("sig-anatomy").textContent = info.sigAnatomy;
  renderComparisonBars(state.profile);
}

function updateMsgByteCount() {
  const text = document.getElementById("msg-input").value;
  document.getElementById("msg-byte-count").textContent = `${encoder.encode(text).length} B`;
}

function setVerifyBanner(kind, title, detail) {
  const banner = document.getElementById("verify-banner");
  banner.className = `verify-banner verify-${kind}`;
  document.getElementById("verify-state").textContent = title;
  document.getElementById("verify-detail").textContent = detail;
}

function setTamperButtonsEnabled(enabled) {
  for (const id of ["btn-verify", "btn-flip-sig", "btn-flip-msg", "btn-swap-pk", "btn-restore", "btn-copy-sig"]) {
    document.getElementById(id).disabled = !enabled;
  }
}

function runKeygen(seedBytes = undefined) {
  const scheme = currentScheme();
  const t0 = performance.now();
  const { publicKey, secretKey } = scheme.keygen(seedBytes);
  const dt = performance.now() - t0;

  state.secretKey = secretKey;
  state.publicKey = publicKey;
  state.origPublicKey = new Uint8Array(publicKey);
  state.signature = null;
  state.origSignature = null;
  state.origMessage = null;
  state.tamperNote = null;

  document.getElementById("seed-input").value = bytesToHex(secretKey);
  document.getElementById("pk-byte-count").textContent = String(publicKey.length);
  document.getElementById("pk-output").textContent = bytesToHex(publicKey);
  document.getElementById("keygen-time").textContent = `KeyGen: ${formatMs(dt)}`;

  document.getElementById("sig-byte-count").textContent = "0";
  document.getElementById("sig-output").textContent = "—";
  document.getElementById("sig-sha256").textContent = "SHA-256: —";
  document.getElementById("sign-time").textContent = "—";
  document.getElementById("verify-time").textContent = "—";
  setTamperButtonsEnabled(false);
  setVerifyBanner("idle", "Keypair ready", `Click "Sign Message" to create a ${PROFILES[state.profile].sig.toLocaleString()}-byte ${PROFILES[state.profile].label} signature.`);
}

async function runSign() {
  if (!state.secretKey) {
    runKeygen();
  }
  const scheme = currentScheme();
  const msgText = document.getElementById("msg-input").value;
  const msgBytes = encoder.encode(msgText);
  const deterministic = document.getElementById("chk-deterministic").checked;

  const t0 = performance.now();
  const sig = scheme.sign(state.secretKey, msgBytes, { deterministic });
  const dt = performance.now() - t0;

  state.signature = sig;
  state.origSignature = new Uint8Array(sig);
  state.origMessage = msgText;
  state.publicKey = new Uint8Array(state.origPublicKey);
  state.tamperNote = null;

  document.getElementById("pk-output").textContent = bytesToHex(state.publicKey);
  document.getElementById("sig-byte-count").textContent = String(sig.length);
  document.getElementById("sig-output").textContent = bytesToHex(sig);
  document.getElementById("sign-time").textContent = `Sign: ${formatMs(dt)}`;
  document.getElementById("sig-sha256").textContent = `SHA-256: ${(await sha256Hex(sig)).slice(0, 24)}…`;

  setTamperButtonsEnabled(true);
  runVerify("Fresh signature produced cleanly in WebAssembly.");
}

function runVerify(contextNote = null) {
  if (!state.signature || !state.publicKey) return;
  const scheme = currentScheme();
  const msgBytes = encoder.encode(document.getElementById("msg-input").value);

  const t0 = performance.now();
  const ok = scheme.verify(state.publicKey, msgBytes, state.signature);
  const dt = performance.now() - t0;

  document.getElementById("verify-time").textContent = `Verify: ${formatMs(dt)}`;
  if (ok) {
    setVerifyBanner(
      "valid",
      `VALID — ${PROFILES[state.profile].label}`,
      contextNote || "Cryptographic verification succeeded (rc = 0). Every byte of PK, message, and signature is intact."
    );
  } else {
    setVerifyBanner(
      "invalid",
      `INVALID — Verification Rejected`,
      state.tamperNote || contextNote || "Verification failed (rc ≠ 0): signature, message, or public key does not match."
    );
  }
}

async function runAllKats() {
  const btn = document.getElementById("btn-run-kats");
  const tbody = document.getElementById("kat-tbody");
  btn.disabled = true;
  btn.textContent = "Running KATs…";
  tbody.innerHTML = "";

  for (const key of ["hybrid128s", "hybrid128f", "polaron128s", "polaron128f"]) {
    const vec = KAT_VECTORS[key];
    const scheme = state.polaron[key];
    const seed = hexToBytes(vec.skSeedHex);
    const msg = hexToBytes(vec.msgHex);

    const t0 = performance.now();
    const { publicKey, secretKey } = scheme.keygen(seed);
    const sig = scheme.sign(secretKey, msg, { deterministic: true });
    const verified = scheme.verify(publicKey, msg, sig);
    const dt = performance.now() - t0;

    const pkMatch = bytesToHex(publicKey) === vec.pkHex;
    const gotSha = await sha256Hex(sig);
    const sigMatch = gotSha === vec.sigSha256;
    const allOk = pkMatch && sigMatch && verified;

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${PROFILES[key].label}</strong></td>
      <td class="mono">${pkMatch ? "exact (" + publicKey.length + " B)" : "MISMATCH"}</td>
      <td class="mono" title="${gotSha}">${sigMatch ? gotSha.slice(0, 16) + "…" : "MISMATCH"}</td>
      <td class="mono">${verified ? "valid" : "FAILED"}</td>
      <td class="mono">${formatMs(dt)}</td>
      <td><span class="${allOk ? "pill-pass" : "pill-fail"}">${allOk ? "PASS" : "FAIL"}</span></td>
    `;
    tbody.appendChild(tr);
  }

  btn.disabled = false;
  btn.textContent = "Run All 4 KAT Vectors";
}

function wireEvents() {
  document.querySelectorAll(".profile-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.profile = btn.dataset.profile;
      updateProfileUI();
      if (state.polaron) runKeygen();
    });
  });

  document.getElementById("msg-input").addEventListener("input", () => {
    updateMsgByteCount();
    if (state.signature) {
      state.tamperNote = "Message edited after signing — signature no longer matches.";
      runVerify();
    }
  });

  document.getElementById("btn-keygen-random").addEventListener("click", () => runKeygen());

  document.getElementById("btn-keygen-seed").addEventListener("click", () => {
    try {
      const seed = hexToBytes(document.getElementById("seed-input").value);
      if (seed.length !== 32) {
        throw new Error(`Expected 32 bytes (64 hex chars), got ${seed.length} bytes.`);
      }
      runKeygen(seed);
    } catch (err) {
      setVerifyBanner("invalid", "Seed error", err.message);
    }
  });

  document.getElementById("btn-load-kat").addEventListener("click", async () => {
    const vec = KAT_VECTORS[state.profile];
    document.getElementById("chk-deterministic").checked = true;
    document.getElementById("msg-input").value = decoder.decode(hexToBytes(vec.msgHex));
    updateMsgByteCount();
    runKeygen(hexToBytes(vec.skSeedHex));
    await runSign();
  });

  document.getElementById("btn-sign").addEventListener("click", () => runSign());
  document.getElementById("btn-verify").addEventListener("click", () => runVerify());

  document.getElementById("btn-flip-sig").addEventListener("click", async () => {
    if (!state.signature) return;
    const copy = new Uint8Array(state.signature);
    // Flip a bit in the Polaron VOLEitH region (offset 100 in hybrid, offset 36 in standalone)
    const offset = state.profile.startsWith("hybrid") ? 100 : 36;
    const before = copy[offset];
    copy[offset] ^= 0x01;
    const after = copy[offset];
    state.signature = copy;
    document.getElementById("sig-output").textContent = bytesToHex(copy);
    document.getElementById("sig-sha256").textContent = `SHA-256: ${(await sha256Hex(copy)).slice(0, 24)}…`;
    state.tamperNote = `Flipped 1 bit at signature[${offset}]: 0x${before.toString(16).padStart(2, "0")} → 0x${after.toString(16).padStart(2, "0")}.`;
    runVerify();
  });

  document.getElementById("btn-flip-msg").addEventListener("click", () => {
    const input = document.getElementById("msg-input");
    input.value = input.value.endsWith("!") ? input.value.slice(0, -1) : `${input.value}!`;
    updateMsgByteCount();
    state.tamperNote = "Mutated 1 character in the message body — transcript hash no longer matches.";
    runVerify();
  });

  document.getElementById("btn-swap-pk").addEventListener("click", () => {
    const other = currentScheme().keygen();
    state.publicKey = other.publicKey;
    document.getElementById("pk-output").textContent = bytesToHex(other.publicKey);
    state.tamperNote = "Substituted a freshly generated public key — non-separable PK binding rejects the signature.";
    runVerify();
  });

  document.getElementById("btn-restore").addEventListener("click", async () => {
    if (!state.origSignature || !state.origPublicKey) return;
    state.signature = new Uint8Array(state.origSignature);
    state.publicKey = new Uint8Array(state.origPublicKey);
    state.tamperNote = null;
    document.getElementById("msg-input").value = state.origMessage;
    updateMsgByteCount();
    document.getElementById("pk-output").textContent = bytesToHex(state.publicKey);
    document.getElementById("sig-output").textContent = bytesToHex(state.signature);
    document.getElementById("sig-sha256").textContent = `SHA-256: ${(await sha256Hex(state.signature)).slice(0, 24)}…`;
    runVerify("Restored original public key, message, and untouched signature.");
  });

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.copy);
      await navigator.clipboard.writeText(target.textContent.trim());
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = prev; }, 1200);
    });
  });

  document.getElementById("btn-copy-sig").addEventListener("click", async () => {
    if (!state.signature) return;
    await navigator.clipboard.writeText(bytesToHex(state.signature));
    const btn = document.getElementById("btn-copy-sig");
    btn.textContent = "Copied Signature Hex";
    setTimeout(() => { btn.textContent = "Copy Full Signature"; }, 1200);
  });

  document.getElementById("btn-run-kats").addEventListener("click", () => runAllKats());

  // Top-level view tabs
  document.querySelectorAll(".view-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.getElementById("btn-jump-challenges").addEventListener("click", () => {
    switchView("challenges");
    window.scrollTo({ top: 0, behavior: "smooth" });
  });

  // Challenge track filter chips
  document.querySelectorAll(".filter-chip").forEach((btn) => {
    btn.addEventListener("click", () => setChallengeTrackFilter(btn.dataset.track));
  });

  // Challenge verifier controls
  document.getElementById("btn-ch-retry").addEventListener("click", () => ensureChallengesLoaded(true));
  document.getElementById("btn-ch-verify").addEventListener("click", () => runChallengeVerify());
  document.getElementById("btn-ch-solve").addEventListener("click", () => runChallengeWarmupSolve());
  document.getElementById("btn-ch-flip").addEventListener("click", () => flipChallengeWitnessBit());
  document.getElementById("btn-ch-invalid").addEventListener("click", () => loadInvalidChallengeWitness());

  const witnessInput = document.getElementById("ch-witness-input");
  witnessInput.addEventListener("input", () => updateChallengeInputMeta());
  witnessInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      runChallengeVerify();
    }
  });
}

// =============================================================================
// Top-Level View Switcher & Cryptanalysis Challenges Explorer
// =============================================================================

const challengeState = {
  loaded: false,
  loading: false,
  items: [],
  trackFilter: "all",
  selectedId: null,
  pendingSelectId: null,
};

function currentChallenge() {
  return challengeState.items.find((c) => c.id === challengeState.selectedId) || null;
}

function filteredChallenges() {
  if (challengeState.trackFilter === "all") return challengeState.items;
  return challengeState.items.filter((c) => c.track === challengeState.trackFilter);
}

function formatFieldName(q) {
  return q === 2 ? "F₂" : `F_${q}`.replace("_251", "₂₅₁");
}

function switchView(viewName) {
  const target = viewName === "challenges" ? "challenges" : "workbench";
  document.querySelectorAll(".view-tab").forEach((btn) => {
    const active = btn.dataset.view === target;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });

  document.getElementById("view-workbench").hidden = target !== "workbench";
  document.getElementById("view-challenges").hidden = target !== "challenges";

  const nextHash =
    target === "challenges"
      ? challengeState.selectedId
        ? `#challenges/${challengeState.selectedId}`
        : "#challenges"
      : "#workbench";
  if (window.location.hash !== nextHash) {
    history.replaceState(null, "", nextHash);
  }

  if (target === "challenges") {
    ensureChallengesLoaded();
  }
}

async function ensureChallengesLoaded(forceRetry = false) {
  if ((challengeState.loaded && !forceRetry) || challengeState.loading) return;
  challengeState.loading = true;

  const errBox = document.getElementById("ch-load-error");
  const errDetail = document.getElementById("ch-load-error-detail");
  const tbody = document.getElementById("ch-tbody");
  errBox.hidden = true;
  tbody.innerHTML = '<tr><td colspan="8" class="muted">Loading challenges.json…</td></tr>';

  // GitHub Pages serves ./challenges.json; local `make -C playground build` stages ./wasm/challenges.json
  const candidates = ["./challenges.json", "./wasm/challenges.json", "../challenges/challenges.json"];
  const failures = [];
  let payload = null;

  for (const url of candidates) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) {
        failures.push(`${url} (HTTP ${resp.status})`);
        continue;
      }
      const parsed = await resp.json();
      if (!parsed || !Array.isArray(parsed.challenges) || parsed.challenges.length === 0) {
        failures.push(`${url} (unexpected JSON schema)`);
        continue;
      }
      payload = parsed;
      break;
    } catch (err) {
      failures.push(`${url} (${err.message})`);
    }
  }

  challengeState.loading = false;

  if (!payload) {
    errBox.hidden = false;
    errDetail.textContent = `Could not fetch challenge suite from any known path: ${failures.join("; ")}.`;
    tbody.innerHTML = '<tr><td colspan="8" class="muted">Challenge dataset unavailable.</td></tr>';
    return;
  }

  challengeState.items = payload.challenges;
  challengeState.loaded = true;

  document.getElementById("challenges-tab-count").textContent = String(challengeState.items.length);
  document.getElementById("ch-stat-total").textContent = `${challengeState.items.length} instances`;

  const counts = {
    all: challengeState.items.length,
    "F251-unstructured": challengeState.items.filter((c) => c.track === "F251-unstructured").length,
    "F2-pauli-unstructured": challengeState.items.filter((c) => c.track === "F2-pauli-unstructured").length,
    "Quasicrystal-lifted": challengeState.items.filter((c) => c.track === "Quasicrystal-lifted").length,
  };
  const labels = {
    all: `All (${counts.all})`,
    "F251-unstructured": `F₂₅₁ Unstructured (${counts["F251-unstructured"]})`,
    "F2-pauli-unstructured": `F₂ Pauli (${counts["F2-pauli-unstructured"]})`,
    "Quasicrystal-lifted": `Quasicrystal Lifted (${counts["Quasicrystal-lifted"]})`,
  };
  document.querySelectorAll(".filter-chip").forEach((btn) => {
    const k = btn.dataset.track;
    if (labels[k]) btn.textContent = labels[k];
  });

  const requested = challengeState.pendingSelectId;
  challengeState.pendingSelectId = null;
  const initial =
    (requested && challengeState.items.find((c) => c.id === requested)) ||
    challengeState.items.find((c) => c.id === "POLARON-F2-N14") ||
    challengeState.items[0];

  renderChallengeTable();
  if (initial) {
    selectChallenge(initial.id);
  }
}

function setChallengeTrackFilter(track) {
  challengeState.trackFilter = track;
  document.querySelectorAll(".filter-chip").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.track === track);
  });

  const visible = filteredChallenges();
  renderChallengeTable();
  if (visible.length > 0 && !visible.some((c) => c.id === challengeState.selectedId)) {
    selectChallenge(visible[0].id);
  }
}

function renderChallengeTable() {
  const tbody = document.getElementById("ch-tbody");
  const rows = filteredChallenges();
  tbody.innerHTML = "";

  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="muted">No challenges match this track filter.</td></tr>';
    return;
  }

  for (const ch of rows) {
    const tr = document.createElement("tr");
    const isSelected = ch.id === challengeState.selectedId;
    const solvable = canSolveWarmup(ch);

    tr.className = `challenge-row${isSelected ? " selected" : ""}`;
    tr.dataset.challengeId = ch.id;
    tr.tabIndex = 0;
    tr.setAttribute("role", "button");
    tr.setAttribute("aria-pressed", String(isSelected));

    const cells = [
      { text: ch.id, cls: "challenge-id-cell mono" },
      { text: ch.track, cls: "mono" },
      { text: ch.tier, cls: "" },
      { text: formatFieldName(ch.q), cls: "mono" },
      { text: String(ch.n), cls: "num-col mono" },
      { text: `${Number(ch.estimated_classical_log2_gates).toFixed(1)} b`, cls: "num-col mono" },
      { text: `${Number(ch.estimated_quantum_log2_gates).toFixed(1)} b`, cls: "num-col mono" },
    ];

    for (const c of cells) {
      const td = document.createElement("td");
      if (c.cls) td.className = c.cls;
      td.textContent = c.text;
      tr.appendChild(td);
    }

    const solverTd = document.createElement("td");
    const badge = document.createElement("span");
    if (solvable) {
      badge.className = "badge badge-solver";
      badge.textContent = "In-Browser";
      badge.title =
        ch.q === 2
          ? "Crackable live via Gray-code F₂ search"
          : "Crackable live via Hybrid Degree-3 Macaulay XL (F₂₅₁)";
    } else {
      badge.className = "badge-offline";
      badge.textContent = "Offline";
    }
    solverTd.appendChild(badge);
    tr.appendChild(solverTd);

    tr.addEventListener("click", () => selectChallenge(ch.id));
    tr.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        selectChallenge(ch.id);
      }
    });

    tbody.appendChild(tr);
  }
}

function updateChallengeCliCommand(ch, rawInputHex) {
  const clean = (rawInputHex || "").trim().replace(/^0x/i, "").replace(/\s+/g, "");
  const arg = clean.length > 0 ? clean : "<WITNESS_HEX>";
  document.getElementById("ch-cli-cmd").textContent = `python3 challenges/verify_solution.py ${ch.id} ${arg}`;
}

function updateChallengeInputMeta() {
  const ch = currentChallenge();
  if (!ch) return;
  const expectedBytes = expectedWitnessByteLength(ch);
  const raw = document.getElementById("ch-witness-input").value;
  const clean = raw.trim().replace(/^0x/i, "").replace(/\s+/g, "");
  const hexLen = clean.length;
  const byteStr = hexLen % 2 === 0 ? `${hexLen / 2} / ${expectedBytes} B` : `${hexLen} hex chars (odd)`;
  document.getElementById("ch-witness-length-hint").textContent = byteStr;
  document.getElementById("btn-ch-flip").disabled = hexLen === 0 || hexLen % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean);
  updateChallengeCliCommand(ch, clean);
}

function setChallengeBanner(kind, title, detail) {
  const banner = document.getElementById("ch-verify-banner");
  banner.className = `verify-banner verify-${kind}`;
  document.getElementById("ch-verify-state").textContent = title;
  document.getElementById("ch-verify-detail").textContent = detail;
}

function selectChallenge(id) {
  const ch = challengeState.items.find((c) => c.id === id);
  if (!ch) return;
  challengeState.selectedId = id;

  // Update table highlight cleanly without rebuilding DOM rows
  document.querySelectorAll("#ch-tbody .challenge-row").forEach((tr) => {
    const sel = tr.dataset.challengeId === id;
    tr.classList.toggle("selected", sel);
    tr.setAttribute("aria-pressed", String(sel));
  });

  if (!document.getElementById("view-challenges").hidden) {
    history.replaceState(null, "", `#challenges/${id}`);
  }

  const byteLen = expectedWitnessByteLength(ch);
  const hexLen = byteLen * 2;
  const encodingDesc = ch.q === 2 ? "packed bits" : "canonical F₂₅₁ (< 251)";

  document.getElementById("ch-selected-id").textContent = ch.id;
  document.getElementById("ch-selected-track-badge").textContent = ch.track;
  document.getElementById("ch-selected-tier-badge").textContent = ch.tier;
  document.getElementById("ch-verify-time").textContent = "Verify: —";

  document.getElementById("ch-meta-field").textContent = `${formatFieldName(ch.q)} (q = ${ch.q})`;
  document.getElementById("ch-meta-dims").textContent = `n = m = ${ch.n}`;
  document.getElementById("ch-meta-bytes").textContent = `${byteLen} B (${hexLen} hex) · ${encodingDesc}`;
  document.getElementById("ch-meta-hardness").textContent = `${Number(ch.estimated_classical_log2_gates).toFixed(1)}b cl. / ${Number(ch.estimated_quantum_log2_gates).toFixed(1)}b qu.`;

  document.getElementById("ch-crystal-seed").textContent = ch.crystal_seed_hex;
  document.getElementById("ch-target-v").textContent = ch.target_v_hex;
  document.getElementById("ch-planted-sha3").textContent = ch.planted_witness_sha3_256;

  const input = document.getElementById("ch-witness-input");
  input.value = "";
  input.placeholder = `Enter ${hexLen} hex chars (${byteLen} B)`;
  document.getElementById("ch-witness-label").textContent = `Candidate Witness s (${byteLen} B / ${hexLen} hex chars)`;
  updateChallengeInputMeta();

  const solveBtn = document.getElementById("btn-ch-solve");
  const solverNote = document.getElementById("ch-solver-note");
  if (canSolveWarmup(ch)) {
    solveBtn.hidden = false;
    solveBtn.disabled = false;
    solveBtn.textContent = "Crack Warm-Up in Browser";
    solverNote.textContent =
      ch.q === 2
        ? `Tier-0 warm-up: runs live bit-packed Gray-code F₂ search over 2^${ch.n} = ${(1 << ch.n).toLocaleString()} states without touching any planted seed.`
        : "Tier-0 warm-up: runs live Hybrid Degree-3 Macaulay XL (251 guesses × 9×10 F₂₅₁ RREF) without touching any planted seed.";
  } else {
    solveBtn.hidden = true;
    solverNote.textContent =
      "Higher-tier challenge: paste any canonical hex witness recovered by your offline solver to expand (H, J) and verify G(s) == v live.";
  }

  document.getElementById("ch-verify-diff").hidden = true;
  setChallengeBanner(
    "idle",
    `Ready to verify ${ch.id}`,
    canSolveWarmup(ch)
      ? 'Enter a hex witness above or click "Crack Warm-Up in Browser" to blindly recover and verify a preimage.'
      : 'Paste a candidate hex witness above or click "Load Invalid Sample" to test live crystal expansion and rejection.'
  );
}

function runChallengeVerify(contextNote = null) {
  const ch = currentChallenge();
  if (!ch) return;

  const witnessHex = document.getElementById("ch-witness-input").value;
  const res = verifyChallengeWitness(ch, witnessHex);
  document.getElementById("ch-verify-time").textContent = `Verify: ${formatMs(res.elapsedMs)}`;

  const diffBox = document.getElementById("ch-verify-diff");
  const diffGot = document.getElementById("ch-diff-got");
  const diffExp = document.getElementById("ch-diff-exp");
  const diffSha = document.getElementById("ch-diff-sha3");
  const diffStatus = document.getElementById("ch-diff-status");

  diffExp.textContent = res.expectedTargetHex;
  diffSha.textContent = res.witnessSha3Hex || "—";

  if (res.error) {
    setChallengeBanner("invalid", "INVALID — Witness Encoding Error", res.error);
    diffBox.hidden = false;
    diffGot.textContent = "(not evaluated)";
    diffGot.className = "diff-val mono diff-err";
    diffStatus.textContent = `Rejected: ${res.error}`;
    diffStatus.className = "diff-val mono diff-err";
    return;
  }

  diffBox.hidden = false;
  diffGot.textContent = res.computedTargetHex;

  if (res.valid) {
    const tag = res.isPlanted ? "planted witness" : "alternate preimage!";
    setChallengeBanner(
      "valid",
      `VALID — G(s) == target_v (${tag})`,
      contextNote ||
        `Expanded ${ch.track} crystal (n = m = ${ch.n}, q = ${ch.q}) and verified G(s) == v bit-for-bit in ${formatMs(res.elapsedMs)}.`
    );
    diffGot.className = "diff-val mono diff-ok";
    diffStatus.textContent = res.isPlanted
      ? "Matches planted_witness_sha3_256 (planted witness)"
      : "Valid alternate preimage! (SHA3-256 differs from planted witness)";
    diffStatus.className = "diff-val mono diff-ok";
  } else {
    setChallengeBanner(
      "invalid",
      "INVALID — G(s) ≠ target_v",
      contextNote ||
        `Expanded ${ch.track} crystal and evaluated G(s) in ${formatMs(res.elapsedMs)}, but output vector does not match target_v_hex.`
    );
    diffGot.className = "diff-val mono diff-err";
    diffStatus.textContent = "Mismatch — G(s) does not equal target_v";
    diffStatus.className = "diff-val mono diff-err";
  }
}

function runChallengeWarmupSolve() {
  const ch = currentChallenge();
  if (!ch || !canSolveWarmup(ch)) return;

  const btn = document.getElementById("btn-ch-solve");
  btn.disabled = true;
  btn.textContent = "Solving in browser…";

  setTimeout(() => {
    const solved = solveWarmupChallenge(ch);
    btn.disabled = false;
    btn.textContent = "Crack Warm-Up in Browser";

    if (!solved.solved) {
      setChallengeBanner("invalid", "Warm-Up Solver Failed", solved.error || "No witness found.");
      return;
    }

    const input = document.getElementById("ch-witness-input");
    input.value = solved.witnessHex;
    updateChallengeInputMeta();
    runChallengeVerify(
      `Cracked blindly via ${solved.method} in ${formatMs(solved.elapsedMs)} (${solved.stepsChecked.toLocaleString()} / ${solved.searchSpace.toLocaleString()} states checked).`
    );
  }, 10);
}

function flipChallengeWitnessBit() {
  const ch = currentChallenge();
  if (!ch) return;

  const input = document.getElementById("ch-witness-input");
  let bytes;
  try {
    bytes = hexToBytes(input.value);
  } catch (err) {
    setChallengeBanner("invalid", "Cannot flip bit", err.message);
    return;
  }
  if (bytes.length === 0) return;

  const before = bytes[0];
  if (ch.q === 2) {
    bytes[0] ^= 0x01;
  } else {
    bytes[0] = (bytes[0] ^ 0x01) < ch.q ? bytes[0] ^ 0x01 : bytes[0] ^ 0x02;
  }
  const after = bytes[0];
  input.value = bytesToHex(bytes);
  updateChallengeInputMeta();
  runChallengeVerify(
    `Flipped 1 canonical bit at witness[0]: 0x${before.toString(16).padStart(2, "0")} → 0x${after.toString(16).padStart(2, "0")}.`
  );
}

function loadInvalidChallengeWitness() {
  const ch = currentChallenge();
  if (!ch) return;

  const byteLen = expectedWitnessByteLength(ch);
  const sample = new Uint8Array(byteLen);
  let sampleHex = bytesToHex(sample);

  // Guarantee the loaded sample actually fails G(s) == v
  if (verifyChallengeWitness(ch, sampleHex).valid) {
    sample[0] = 0x01;
    sampleHex = bytesToHex(sample);
  }

  document.getElementById("ch-witness-input").value = sampleHex;
  updateChallengeInputMeta();
  runChallengeVerify("Loaded canonical sample witness to demonstrate live crystal expansion and rejection.");
}

async function init() {
  updateProfileUI();
  updateMsgByteCount();
  wireEvents();

  // Support deep linking via #challenges or #challenges/<CHALLENGE-ID>
  const hash = window.location.hash || "";
  if (hash.startsWith("#challenges")) {
    const parts = hash.split("/");
    if (parts.length > 1 && parts[1]) {
      challengeState.pendingSelectId = decodeURIComponent(parts[1]);
    }
    switchView("challenges");
  }

  const bar = document.getElementById("wasm-status-bar");
  const txt = document.getElementById("wasm-status-text");
  try {
    const t0 = performance.now();
    const resp = await fetch("./wasm/polaron.wasm");
    if (!resp.ok) throw new Error(`HTTP ${resp.status} loading ./wasm/polaron.wasm`);
    const bytes = await resp.arrayBuffer();
    state.polaron = await loadPolaron(bytes);
    const dt = performance.now() - t0;
    bar.classList.add("ready");
    txt.textContent = `polaron.wasm ready (${(bytes.byteLength / 1024).toFixed(1)} KB zero-libc · instantiated in ${dt.toFixed(1)} ms)`;
    runKeygen();
    await runSign();
  } catch (err) {
    bar.classList.add("error");
    txt.textContent = `Failed to load WASM: ${err.message}`;
  }
}

init();
