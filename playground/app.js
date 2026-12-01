/**
 * Polaron Interactive WebAssembly Workbench
 * Loads freestanding 133 KB polaron.wasm directly in the browser (zero backend).
 */

import { loadPolaron } from "./wasm/index.mjs";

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
}

async function init() {
  updateProfileUI();
  updateMsgByteCount();
  wireEvents();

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
