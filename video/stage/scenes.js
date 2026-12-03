/* ==========================================================================
   POLARON — 60s Archival Cut-Paper Launch Film (Deterministic Frame Engine)
   Exposes: window.renderFrame(frameIdx) for frameIdx in [0..1799] @ 30fps
   URL flags: ?captions=0 | ?preview=1 | ?frame=N
   ========================================================================== */

(function () {
  'use strict';

  const TOTAL_FRAMES = 1800;
  const FPS = 30;

  // --------------------------------------------------------------------------
  // Pure Deterministic Math, Easing, Springs & Stepped Paper-Boil
  // --------------------------------------------------------------------------

  function clamp(v, lo, hi) {
    return v < lo ? lo : v > hi ? hi : v;
  }

  function clamp01(v) {
    return v < 0 ? 0 : v > 1 ? 1 : v;
  }

  function remap(f, f0, f1) {
    if (f1 <= f0) return f >= f1 ? 1 : 0;
    return clamp01((f - f0) / (f1 - f0));
  }

  function easeOutCubic(t) {
    const u = 1 - clamp01(t);
    return 1 - u * u * u;
  }

  function easeInCubic(t) {
    const u = clamp01(t);
    return u * u * u;
  }

  function easeInOutCubic(t) {
    const u = clamp01(t);
    return u < 0.5 ? 4 * u * u * u : 1 - Math.pow(-2 * u + 2, 3) / 2;
  }

  function easeOutQuint(t) {
    const u = 1 - clamp01(t);
    return 1 - u * u * u * u * u;
  }

  // Physically damped spring with crisp tactile cardstock overshoot (~5%)
  function springOut(t, omega, zeta) {
    const u = clamp01(t);
    if (u <= 0) return 0;
    if (u >= 1) return 1;
    const w = omega || 13.0;
    const z = zeta || 0.62;
    const wd = w * Math.sqrt(1 - z * z);
    const decay = Math.exp(-z * w * u);
    const raw = 1 - decay * (Math.cos(wd * u) + (z * w / wd) * Math.sin(wd * u));
    // Smoothly guarantee exact 1.0 at u = 1.0
    const endDecay = Math.exp(-z * w);
    const rawEnd = 1 - endDecay * (Math.cos(wd) + (z * w / wd) * Math.sin(wd));
    return raw / rawEnd;
  }

  // Tactile ink/wax stamp slam (drops from scale 1.46 -> 0.97 -> 1.00)
  function stampSlam(f, f0, dur) {
    const d = dur || 10;
    if (f < f0) return { opacity: 0, scale: 1.5, jolt: 0 };
    const t = remap(f, f0, f0 + d);
    const opacity = clamp01(t * 3.4);
    let scale;
    if (t < 0.55) {
      scale = 1.48 - 0.52 * easeInCubic(t / 0.55); // 1.48 -> 0.96
    } else {
      scale = 0.96 + 0.04 * easeOutCubic((t - 0.55) / 0.45); // 0.96 -> 1.00
    }
    const impactDist = Math.abs(t - 0.55);
    const jolt = impactDist < 0.25 ? Math.sin(t * 28) * (1 - impactDist / 0.25) * 2.2 : 0;
    return { opacity, scale, jolt };
  }

  // Pure deterministic 32-bit integer hash
  function hash32(n) {
    let x = (n | 0) ^ 0x9e3779b9;
    x = Math.imul(x ^ (x >>> 16), 0x85ebca6b);
    x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35);
    return (x ^ (x >>> 16)) >>> 0;
  }

  function hashFloat(seed) {
    return (hash32(seed) & 0xffffff) / 0xffffff;
  }

  // Stepped paper-boil (±0.9px every 3 frames) — ONLY for hand-stamped badges & wax-pencil marks
  function paperBoil(frame, salt) {
    const step = Math.floor(frame / 3);
    const h1 = hashFloat(step * 7919 + salt * 104729 + 11);
    const h2 = hashFloat(step * 6271 + salt * 104729 + 37);
    const h3 = hashFloat(step * 4999 + salt * 104729 + 73);
    return {
      x: (h1 * 2 - 1) * 0.9,
      y: (h2 * 2 - 1) * 0.9,
      r: (h3 * 2 - 1) * 0.26
    };
  }

  function setStrokeDraw(el, progress, totalLen) {
    if (!el) return;
    const p = clamp01(progress);
    const len = totalLen || 400;
    el.style.strokeDasharray = len.toFixed(1);
    el.style.strokeDashoffset = (len * (1 - p)).toFixed(1);
  }

  function formatInt(n) {
    return Math.round(n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  }

  // --------------------------------------------------------------------------
  // Scene Definitions & Editorial Captions (aligned with voiceover_script.json)
  // --------------------------------------------------------------------------

  const SCENES = [
    { id: 'S01', elId: 'scene-s01', start: 0,    end: 149,  stock: '#F3EDE1', plate: 'FIG. 01', grid: 0 },
    { id: 'S02', elId: 'scene-s02', start: 150,  end: 359,  stock: '#FAF7F0', plate: 'FIG. 02', grid: 0 },
    { id: 'S03', elId: 'scene-s03', start: 360,  end: 659,  stock: '#EBE9E2', plate: 'FIG. 03', grid: 0.72 },
    { id: 'S04', elId: 'scene-s04', start: 660,  end: 1019, stock: '#EAE0CE', plate: 'FIG. 04', grid: 0.34 },
    { id: 'S05', elId: 'scene-s05', start: 1020, end: 1289, stock: '#F5F1E8', plate: 'FIG. 05', grid: 0 },
    { id: 'S06', elId: 'scene-s06', start: 1290, end: 1559, stock: '#1B1A18', plate: 'FIG. 06', grid: 0 },
    { id: 'S07', elId: 'scene-s07', start: 1560, end: 1799, stock: '#F3EDE1', plate: 'FIG. 07', grid: 0 }
  ];

  const CAPTIONS = [
    // S01 (0..149)
    { f0: 0,    f1: 74,   color: '#C43E27', html: 'Quantum computers break <span class="cap-vermilion">RSA</span> and <span class="cap-vermilion">Ed25519</span>.' },
    { f0: 75,   f1: 149,  color: '#1E4E8C', html: 'Almost every post-quantum replacement bets on <span class="cap-accent">structured lattices</span>.' },

    // S02 (150..359)
    { f0: 150,  f1: 215,  color: '#B87D20', html: 'Meet <span class="cap-brass">Polaron</span>: trapdoor-free post-quantum signatures.' },
    { f0: 216,  f1: 285,  color: '#1E4E8C', html: '<span class="cap-brass">64 B</span> public keys, <span class="cap-accent">3.9 KB</span> signatures, and <span class="cap-verdigris">3.2 ms</span> C99 signing.' },
    { f0: 286,  f1: 359,  color: '#B87D20', html: 'Plus drop-in non-separable <span class="cap-brass">Ed25519 + Polaron-128s</span> hybrids.' },

    // S03 (360..659)
    { f0: 360,  f1: 425,  color: '#B87D20', html: 'It begins with a crystal conductivity equation over lattice states.' },
    { f0: 426,  f1: 499,  color: '#C43E27', html: 'Over real numbers <span class="math-bb">ℝ</span>, gradient descent <span class="cap-vermilion">cracks 27 of 32 instantly</span>.' },
    { f0: 500,  f1: 659,  color: '#1E4E8C', html: 'Moving to unstructured <span class="cap-accent"><span class="math-bb">𝔽</span><sub>2</sub></span> shatters the slope, leaving pure quadratic hardness.' },

    // S04 (660..1019)
    { f0: 660,  f1: 754,  color: '#1E4E8C', html: 'To sign without leaking the secret, Polaron runs <span class="cap-accent">VOLE-in-the-Head</span>.' },
    { f0: 755,  f1: 874,  color: '#B87D20', html: 'Seventeen AES commitment trees build an algebraic correlation over <span class="cap-accent">GF(2<sup>136</sup>)</span>.' },
    { f0: 875,  f1: 1019, color: '#17695A', html: 'One quadratic check delivers <span class="cap-verdigris">134.4-bit soundness</span> in a single shot.' },

    // S05 (1020..1289)
    { f0: 1020, f1: 1129, color: '#1E4E8C', html: 'Paper proofs are not enough. <span class="cap-accent">28 Lean 4 theorems</span> check core math in CI.' },
    { f0: 1130, f1: 1289, color: '#17695A', html: 'Barrett, irreducibility, and bit-exact C99 GF(2<sup>136</sup>): <span class="cap-verdigris">0 sorry, 0 native_decide</span>.' },

    // S06 (1290..1559)
    { f0: 1290, f1: 1364, color: '#C43E27', html: 'Valgrind caught LLVM emitting <span class="cap-vermilion">secret-dependent cmov</span> instructions.' },
    { f0: 1365, f1: 1445, color: '#17695A', html: 'Inline asm barriers achieved <span class="cap-verdigris">0 leaks</span>, backed by dudect, fuzzing &amp; ARM64 CI.' },
    { f0: 1446, f1: 1559, color: '#B87D20', html: 'Linear quasicrystals failed MinRank (<span class="cap-vermilion">3/16</span>). <span class="cap-brass">19 challenges</span> invite public attack.' },

    // S07 (1560..1799)
    { f0: 1560, f1: 1689, color: '#C43E27', html: 'Sign, tamper, or crack a warm-up challenge live in <span class="cap-brass">136 KB WebAssembly</span>.' },
    { f0: 1690, f1: 1799, color: '#17695A', html: 'Open source on GitHub: <span class="cap-accent">github.com/77ethers/polaron</span>.' }
  ];

  // --------------------------------------------------------------------------
  // DOM Cache & Procedural SVG Builders
  // --------------------------------------------------------------------------

  const $ = (id) => document.getElementById(id);
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const stage = $('stage');
  const paperStock = $('paper-stock');
  const blueprintGrid = $('blueprint-grid');
  const chromePlate = $('chrome-plate');
  const chromePips = Array.from(document.querySelectorAll('#chrome-pips .pip'));
  const captionCard = $('caption-card');
  const captionNotch = $('caption-notch');
  const captionText = $('caption-text');

  // Procedural S03 Crystal Grid (5 x 5)
  const crystalBase = [];
  const crystalBondEls = [];
  const crystalNodeEls = [];

  function buildS03Crystal() {
    const bondsG = $('s03-crystal-bonds');
    const nodesG = $('s03-crystal-nodes');
    if (!bondsG || !nodesG) return;

    const cols = 5, rows = 5;
    const x0 = 71, y0 = 61, pitch = 62;
    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        crystalBase.push({ r, c, x: x0 + c * pitch, y: y0 + r * pitch });
      }
    }

    // Horizontal & vertical bonds
    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const idx = r * cols + c;
        if (c < cols - 1) {
          const j = r * cols + (c + 1);
          const line = document.createElementNS(SVG_NS, 'line');
          line.setAttribute('stroke-linecap', 'round');
          bondsG.appendChild(line);
          crystalBondEls.push({ el: line, a: idx, b: j, horiz: true });
        }
        if (r < rows - 1) {
          const j = (r + 1) * cols + c;
          const line = document.createElementNS(SVG_NS, 'line');
          line.setAttribute('stroke-linecap', 'round');
          bondsG.appendChild(line);
          crystalBondEls.push({ el: line, a: idx, b: j, horiz: false });
        }
      }
    }

    // Nodes
    for (let i = 0; i < crystalBase.length; i++) {
      const circle = document.createElementNS(SVG_NS, 'circle');
      circle.setAttribute('r', i === 12 ? '9' : '6.5');
      circle.setAttribute('stroke', '#181715');
      circle.setAttribute('stroke-width', '1.8');
      circle.setAttribute('fill', i === 12 ? '#B87D20' : '#FAF7F0');
      nodesG.appendChild(circle);
      crystalNodeEls.push(circle);
    }
  }

  // Procedural S03 Unstructured Pauli F2 Mosaic (16 x 16 = 256 tiles)
  const mosaicTiles = [];

  function buildS03Mosaic() {
    const svg = $('s03-mosaic-svg');
    if (!svg) return;

    const N = 16;
    const cell = 21;
    const size = 18;
    const palette = ['#FAF7F0', '#E5DEC9', '#1E4E8C', '#181715', '#B87D20'];

    for (let r = 0; r < N; r++) {
      for (let c = 0; c < N; c++) {
        const h = hash32(r * 97 + c * 31 + 1337);
        const p = (h % 100) / 100;
        let fill;
        if (p < 0.30) fill = palette[0];
        else if (p < 0.48) fill = palette[1];
        else if (p < 0.78) fill = palette[2];
        else if (p < 0.93) fill = palette[3];
        else fill = palette[4];

        const rect = document.createElementNS(SVG_NS, 'rect');
        const x = c * cell + 1.5;
        const y = r * cell + 1.5;
        rect.setAttribute('x', x.toFixed(1));
        rect.setAttribute('y', y.toFixed(1));
        rect.setAttribute('width', size);
        rect.setAttribute('height', size);
        rect.setAttribute('rx', '2');
        rect.setAttribute('fill', fill);
        rect.setAttribute('stroke', 'rgba(24,23,21,0.16)');
        rect.setAttribute('stroke-width', '1');
        svg.appendChild(rect);

        const delay = (r + c) * 1.45 + ((h >>> 8) % 8) * 0.7;
        mosaicTiles.push({ el: rect, cx: x + size / 2, cy: y + size / 2, delay });
      }
    }
  }

  // Precompute deterministic deckled tear offsets (19 points along diagonal seam)
  const TEAR_SEGMENTS = 18;
  const tearJags = [];
  for (let i = 0; i <= TEAR_SEGMENTS; i++) {
    const h = hashFloat(i * 4099 + 881);
    tearJags.push((h * 2 - 1) * 26); // +-26px realistic torn paper deckle
  }

  // Pre-measured SVG path lengths (cached safely on boot)
  let s01CrackLen = 135;
  let s03TrailLen = 225;
  let s07Oval1Len = 1480;
  let s07Oval2Len = 1120;
  const ggmEdgeLens = [];

  function initGeometry() {
    buildS03Crystal();
    buildS03Mosaic();

    const crack = $('s01-strut-crack');
    if (crack && crack.getTotalLength) s01CrackLen = crack.getTotalLength();

    const trail = $('s03-marble-trail');
    if (trail && trail.getTotalLength) s03TrailLen = trail.getTotalLength();

    const o1 = $('s07-wax-oval-1');
    if (o1 && o1.getTotalLength) s07Oval1Len = o1.getTotalLength();

    const o2 = $('s07-wax-oval-2');
    if (o2 && o2.getTotalLength) s07Oval2Len = o2.getTotalLength();

    for (let i = 0; i < 14; i++) {
      const e = $('ggm-e' + i);
      if (e) {
        const x1 = parseFloat(e.getAttribute('x1'));
        const y1 = parseFloat(e.getAttribute('y1'));
        const x2 = parseFloat(e.getAttribute('x2'));
        const y2 = parseFloat(e.getAttribute('y2'));
        ggmEdgeLens[i] = Math.hypot(x2 - x1, y2 - y1);
      }
    }
  }

  // --------------------------------------------------------------------------
  // SCENE 01 RENDERER (frames 0..149) — HOOK (Frame 0 already mid-action!)
  // --------------------------------------------------------------------------

  function buildWavePath(phase, ampScale, yShift) {
    const pts = [];
    const steps = 64;
    for (let i = 0; i <= steps; i++) {
      const u = i / steps;
      const x = 18 + u * 398;
      // Diagonal slice straight across the jagged fracture gap above RSA
      const baseY = 232 + u * 28 + yShift;
      const env = Math.sin(u * Math.PI);
      const wave =
        Math.sin(u * Math.PI * 6.5 - phase) * 24 * ampScale * env +
        Math.sin(u * Math.PI * 13.0 - phase * 1.45) * 8 * ampScale * env;
      pts.push((i === 0 ? 'M ' : 'L ') + x.toFixed(1) + ' ' + (baseY + wave).toFixed(1));
    }
    return pts.join(' ');
  }

  function renderS01(f) {
    const cam = $('s01-cam');

    // Anticipation pull (f=136..140) -> accelerating dolly push-in (f=140..149)
    let camScale = 1.0;
    let camY = 0;
    if (f >= 136 && f < 140) {
      const t = easeInOutCubic(remap(f, 136, 140));
      camScale = 1.0 - 0.015 * t;
    } else if (f >= 140) {
      const t = easeInCubic(remap(f, 140, 149));
      camScale = 0.985 + 0.175 * t; // -> 1.16x
      camY = -12 * t;
    }
    cam.style.transform = `translate3d(0, ${camY.toFixed(2)}px, 0) scale(${camScale.toFixed(4)})`;

    // Cover tags live from Frame 0! Subtle stepped boil on brass focal stamp
    const tagZero = $('s01-tag-zero');
    const tagBytes = $('s01-tag-bytes');
    const openSettle = springOut(remap(f, -4, 12));
    tagZero.style.transform = `translate3d(0, ${((1 - openSettle) * -8).toFixed(2)}px, 0)`;

    const b1 = paperBoil(f, 101);
    tagBytes.style.transform = `translate3d(${b1.x.toFixed(2)}px, ${(b1.y + (1 - openSettle) * -10).toFixed(2)}px, 0) rotate(${(-1.8 + b1.r).toFixed(2)}deg)`;

    // Obelisk fracture — ALREADY cracking at frame 0 (frac starts at 0.36!)
    const frac = 0.36 + 0.64 * easeOutCubic(remap(f, 0, 122));
    const shardTop = $('s01-shard-top');
    const shardMid = $('s01-shard-mid');
    shardTop.setAttribute(
      'transform',
      `translate(${(-15 * frac).toFixed(2)}, ${(-22 * frac).toFixed(2)}) rotate(${(-12.5 * frac).toFixed(2)} 218 220)`
    );
    shardMid.setAttribute(
      'transform',
      `translate(${(17 * frac).toFixed(2)}, ${(-4 * frac).toFixed(2)}) rotate(${(5.2 * frac).toFixed(2)} 218 300)`
    );

    // Debris paper chips drifting out of seam
    const chips = [
      { id: 's01-chip-1', dx: -26, dy: -16, dr: -42 },
      { id: 's01-chip-2', dx: 28, dy: -22, dr: 36 },
      { id: 's01-chip-3', dx: -24, dy: 14, dr: -28 },
      { id: 's01-chip-4', dx: 26, dy: 18, dr: 48 }
    ];
    for (let i = 0; i < chips.length; i++) {
      const c = chips[i];
      const el = $(c.id);
      if (el) {
        el.setAttribute(
          'transform',
          `translate(${(c.dx * frac).toFixed(1)}, ${(c.dy * frac).toFixed(1)}) rotate(${(c.dr * frac).toFixed(1)} 218 295)`
        );
      }
    }

    // Concentric quantum ripples rotating subtly
    const ripples = $('s01-ripples');
    if (ripples) {
      ripples.setAttribute('transform', `rotate(${(f * 0.25).toFixed(2)} 218 290)`);
    }

    // Oscillating brass quantum interference wave ("SHOR")
    const phase = f * 0.21;
    $('s01-wave-a').setAttribute('d', buildWavePath(phase, 1.0, 0));
    $('s01-wave-b').setAttribute('d', buildWavePath(phase + 1.15, 0.72, 6));

    // SHOR tag bobs subtly with wave
    const shorY = Math.sin(phase) * 4.5;
    $('s01-shor-tag').setAttribute('transform', `translate(0, ${shorY.toFixed(2)})`);

    // Vermilion QUANTUM BROKEN stamp (already active at f=0, crisp boil)
    const b2 = paperBoil(f, 102);
    $('s01-broken-stamp').setAttribute(
      'transform',
      `translate(${b2.x.toFixed(2)}, ${b2.y.toFixed(2)}) rotate(${(-1.2 + b2.r).toFixed(2)} 218 562)`
    );

    // Right: Single cracking lattice strut + rocking ML-DSA / FN-DSA balance beam
    const crackProg = 0.40 + 0.60 * easeOutCubic(remap(f, 0, 125));
    setStrokeDraw($('s01-strut-crack'), crackProg, s01CrackLen);

    const beamAngle = -3.6 * Math.cos(f * 0.052) - 1.3 * Math.sin(f * 0.024);
    $('s01-balance-beam').setAttribute('transform', `rotate(${beamAngle.toFixed(2)} 724 196)`);

    // SLH-DSA heavy 49 KB boulder subtle compression weight
    const pressY = 2.5 * Math.sin(f * 0.045) + 2.5 * easeOutCubic(remap(f, 0, 60));
    $('s01-boulder').setAttribute('transform', `translate(0, ${pressY.toFixed(2)})`);
  }

  // --------------------------------------------------------------------------
  // SCENE 02 RENDERER (frames 150..359) — REVEAL
  // --------------------------------------------------------------------------

  function renderS02(f) {
    const cam = $('s02-cam');

    // Hard impact cut landing (1.10x -> 1.00x damped spring settle)
    const landT = remap(f, 150, 168);
    const landScale = 1.10 - 0.10 * springOut(landT, 15, 0.72);
    cam.style.transform = `scale(${landScale.toFixed(4)})`;

    // Engraved rule draws outward symmetrically
    const ruleT = easeOutCubic(remap(f, 152, 174));
    $('s02-rule-left').style.transform = `scaleX(${ruleT.toFixed(4)})`;
    $('s02-rule-right').style.transform = `scaleX(${ruleT.toFixed(4)})`;

    const embT = springOut(remap(f, 150, 168));
    $('s02-emblem').style.transform = `scale(${(0.72 + 0.28 * embT).toFixed(4)})`;

    const subT = easeOutCubic(remap(f, 158, 176));
    $('s02-subtitle').style.opacity = subT.toFixed(3);
    $('s02-subtitle').style.transform = `translate3d(0, ${((1 - subT) * 10).toFixed(2)}px, 0)`;

    // 3 tactile cardstock metric plates drop in with spring overshoot (f=178, 212, 246)
    const cardStarts = [178, 212, 246];
    for (let i = 0; i < 3; i++) {
      const card = $('s02-card-' + (i + 1));
      const f0 = cardStarts[i];
      const sp = springOut(remap(f, f0, f0 + 22), 13.5, 0.62);
      const op = clamp01(remap(f, f0, f0 + 7));
      const dy = (1 - sp) * -52;
      const sc = 0.93 + 0.07 * sp;
      card.style.opacity = op.toFixed(3);
      card.style.transform = `translate3d(0, ${dy.toFixed(2)}px, 0) scale(${sc.toFixed(4)})`;
    }

    // Deterministic numeric count-ups & comparison bars
    const c1 = easeOutCubic(remap(f, 178, 202));
    $('s02-val-1').textContent = `${Math.round(64 * c1)} B`;
    $('s02-bar-1a').style.width = `${(6.5 * c1).toFixed(1)}%`; // 64 B sliver (visible minimum)
    $('s02-bar-1b').style.width = `${(100 * c1).toFixed(1)}%`;

    const c2 = easeOutCubic(remap(f, 212, 238));
    $('s02-val-2').textContent = `${formatInt(3955 * c2)} B`;
    $('s02-bar-2a').style.width = `${(50.3 * c2).toFixed(1)}%`;
    $('s02-bar-2b').style.width = `${(100 * c2).toFixed(1)}%`;

    const c3 = easeOutCubic(remap(f, 246, 270));
    $('s02-val-3').textContent = `${(3.2 * c3).toFixed(1)} ms`;

    // Bottom archival Hybrid Ribbon slides in cleanly at f=286
    const hybSp = springOut(remap(f, 286, 312), 12.5, 0.68);
    const hybOp = clamp01(remap(f, 286, 296));
    const hybEl = $('s02-hybrid');
    hybEl.style.opacity = hybOp.toFixed(3);
    hybEl.style.transform = `translate3d(${((1 - hybSp) * -78).toFixed(2)}px, 0, 0)`;
  }

  // --------------------------------------------------------------------------
  // SCENE 03 RENDERER (frames 360..659) — CRYSTAL PHYSICS -> UNSTRUCTURED MQ
  // --------------------------------------------------------------------------

  function updateS03Crystal(distort) {
    const cx = 195, cy = 185;
    const pts = [];

    for (let i = 0; i < crystalBase.length; i++) {
      const b = crystalBase[i];
      const dx = cx - b.x;
      const dy = cy - b.y;
      const d = Math.hypot(dx, dy);
      let x = b.x;
      let y = b.y;
      if (d > 1) {
        // Inverse-distance radial polaron pull inward toward localized electron
        const pull = (17.5 * distort) / (1 + (d / 74) * (d / 74));
        x += (dx / d) * pull;
        y += (dy / d) * pull;
      }
      pts.push({ x, y });
      const node = crystalNodeEls[i];
      if (node) {
        node.setAttribute('cx', x.toFixed(2));
        node.setAttribute('cy', y.toFixed(2));
      }
    }

    for (let i = 0; i < crystalBondEls.length; i++) {
      const bd = crystalBondEls[i];
      const p1 = pts[bd.a];
      const p2 = pts[bd.b];
      const nearCenter = bd.a === 12 || bd.b === 12;
      bd.el.setAttribute('x1', p1.x.toFixed(2));
      bd.el.setAttribute('y1', p1.y.toFixed(2));
      bd.el.setAttribute('x2', p2.x.toFixed(2));
      bd.el.setAttribute('y2', p2.y.toFixed(2));

      if (nearCenter && distort > 0.05) {
        bd.el.setAttribute('stroke', '#B87D20');
        bd.el.setAttribute('stroke-width', (2.2 + 1.4 * distort).toFixed(2));
        bd.el.setAttribute('stroke-opacity', '0.92');
      } else if (bd.horiz) {
        bd.el.setAttribute('stroke', '#181715');
        bd.el.setAttribute('stroke-width', '2');
        bd.el.setAttribute('stroke-opacity', (0.48 - 0.24 * distort).toFixed(2));
      } else {
        bd.el.setAttribute('stroke', '#17695A');
        bd.el.setAttribute('stroke-width', '2.1');
        bd.el.setAttribute('stroke-opacity', (0.52 + 0.16 * distort).toFixed(2));
      }
    }
  }

  function renderS03(f) {
    const cam = $('s03-cam');
    // Subtle slow push during Phase A, smooth settle on tear
    let camScale = 1.0;
    if (f < 498) {
      camScale = 1.0 + 0.018 * easeInOutCubic(remap(f, 360, 498));
    } else {
      camScale = 1.018 - 0.018 * easeOutCubic(remap(f, 498, 530));
    }
    cam.style.transform = `scale(${camScale.toFixed(4)})`;

    // ---- PHASE A: Continuous Crystal & R Gradient Descent ----
    const phaseA = $('s03-phase-a');
    const tearBand = $('s03-tear-shadow-band');
    const tearSvg = $('s03-tear-edge-svg');

    if (f <= 526) {
      phaseA.style.display = 'block';

      // Electron drop onto site s_i at f=375..405
      const dropSp = springOut(remap(f, 375, 405), 14, 0.58);
      const dropOp = clamp01(remap(f, 372, 380));
      const electronEl = $('s03-electron');
      const eY = (1 - dropSp) * -46;
      const eSc = 1.42 - 0.42 * dropSp;
      electronEl.setAttribute('opacity', dropOp.toFixed(3));
      electronEl.setAttribute(
        'transform',
        `translate(195, ${(185 + eY).toFixed(2)}) scale(${eSc.toFixed(4)}) translate(-195, -185)`
      );

      // Lattice distortion pulls neighboring bonds inward
      const distort = springOut(remap(f, 382, 418), 11, 0.68);
      updateS03Crystal(distort);

      // Horizontal conductivity dims while vertical stays crisp
      $('s03-axis-h').setAttribute('opacity', (1.0 - 0.72 * clamp01(distort)).toFixed(3));
      $('s03-axis-v').setAttribute('opacity', '1');

      // Right: Vermilion marble rolls down smooth parabolic gradient (f=405..455)
      const rollT = easeInOutCubic(remap(f, 405, 455));
      // Quadratic Bézier matching #s03-marble-trail: P0(94,138), P1(146,276), P2(222,299)
      const inv = 1 - rollT;
      const mx = inv * inv * 94 + 2 * inv * rollT * 146 + rollT * rollT * 222;
      const my = inv * inv * 138 + 2 * inv * rollT * 276 + rollT * rollT * 299;
      $('s03-marble').setAttribute('transform', `translate(${(mx - 94).toFixed(2)}, ${(my - 138).toFixed(2)})`);
      setStrokeDraw($('s03-marble-trail'), rollT, s03TrailLen);

      // Vermilion Stamp Slam at f=458: BROKEN OVER R · 27/32 RECOVERED
      const st = stampSlam(f, 458, 10);
      const b3 = paperBoil(f, 301);
      const stampEl = $('s03-broken-stamp');
      stampEl.style.opacity = st.opacity.toFixed(3);
      stampEl.style.transform = `translate3d(${(b3.x + st.jolt).toFixed(2)}px, ${b3.y.toFixed(2)}px, 0) rotate(${(-5.5 + b3.r).toFixed(2)}deg) scale(${st.scale.toFixed(4)})`;

      // Physical Diagonal Paper Tear (f=498..524)
      if (f < 498) {
        phaseA.style.clipPath = 'none';
        tearSvg.style.opacity = '0';
      } else {
        const tp = easeInOutCubic(remap(f, 498, 524));
        // Diagonal sweep line: x + y = diagSum, sweeping from bottom-right (1860) to top-left (-140)
        const W = 968, H = 754;
        const diagSum = 1860 * (1 - tp) + (-140) * tp;

        // Build ragged tear seam points across diagonal
        const seamPts = [];
        for (let i = 0; i <= TEAR_SEGMENTS; i++) {
          const u = i / TEAR_SEGMENTS;
          // Parameterize along line x + y = diagSum spanning full bounding diagonal
          const span = 1200;
          const midX = diagSum * 0.52;
          const midY = diagSum * 0.48;
          const tSpan = (u - 0.5) * span;
          const jag = tearJags[i];
          const px = midX + tSpan + jag * 0.707;
          const py = midY - tSpan + jag * 0.707;
          seamPts.push({ x: px, y: py });
        }

        // Upper-left polygon kept for Phase A clip-path
        const polyParts = [`-40px -40px`, `${W + 40}px -40px`];
        for (let i = TEAR_SEGMENTS; i >= 0; i--) {
          polyParts.push(`${seamPts[i].x.toFixed(1)}px ${seamPts[i].y.toFixed(1)}px`);
        }
        polyParts.push(`-40px ${H + 40}px`);
        phaseA.style.clipPath = `polygon(${polyParts.join(', ')})`;

        // Torn fibrous paper strip edge with physical drop shadow
        const edgeThickness = 20;
        const fwd = seamPts.map((pt, idx) => `${idx === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`);
        const bwd = [];
        for (let i = TEAR_SEGMENTS; i >= 0; i--) {
          const pt = seamPts[i];
          const jag2 = tearJags[(i + 5) % TEAR_SEGMENTS] * 0.25;
          bwd.push(`L ${(pt.x - edgeThickness + jag2).toFixed(1)} ${(pt.y - edgeThickness + jag2).toFixed(1)}`);
        }
        tearBand.setAttribute('d', fwd.join(' ') + ' ' + bwd.join(' ') + ' Z');
        tearSvg.style.opacity = tp >= 0.99 ? '0' : '1';
      }
    } else {
      phaseA.style.display = 'none';
      tearSvg.style.opacity = '0';
    }

    // ---- PHASE B: Discrete Pauli F2 Mosaic (visible underneath tear & after f=498) ----
    if (f >= 496) {
      // Staggered diagonal wave of 256 Pauli bit tiles snapping into place
      for (let i = 0; i < mosaicTiles.length; i++) {
        const tile = mosaicTiles[i];
        const t = easeOutCubic(remap(f, 508 + tile.delay, 518 + tile.delay));
        const sc = 0.25 + 0.75 * t;
        tile.el.setAttribute('opacity', t.toFixed(3));
        tile.el.setAttribute(
          'transform',
          `translate(${tile.cx.toFixed(1)}, ${tile.cy.toFixed(1)}) scale(${sc.toFixed(3)}) translate(${(-tile.cx).toFixed(1)}, ${(-tile.cy).toFixed(1)})`
        );
      }

      // Equation plate
      const eqT = springOut(remap(f, 540, 566), 13, 0.70);
      const eqEl = $('s03-f2-eq');
      eqEl.style.opacity = clamp01(remap(f, 540, 550)).toFixed(3);
      eqEl.style.transform = `translate3d(0, ${((1 - eqT) * 26).toFixed(2)}px, 0)`;

      // 3 punch-out check chips
      const chkStarts = [568, 582, 596];
      for (let i = 0; i < 3; i++) {
        const el = $('s03-chk-' + (i + 1));
        const sp = springOut(remap(f, chkStarts[i], chkStarts[i] + 18), 14, 0.62);
        const op = clamp01(remap(f, chkStarts[i], chkStarts[i] + 6));
        el.style.opacity = op.toFixed(3);
        el.style.transform = `translate3d(0, ${((1 - sp) * 24).toFixed(2)}px, 0) scale(${(0.90 + 0.10 * sp).toFixed(4)})`;
      }
    }
  }

  // --------------------------------------------------------------------------
  // SCENE 04 RENDERER (frames 660..1019) — ARCHITECTURE: VOLEitH
  // --------------------------------------------------------------------------

  function renderS04(f) {
    const cam = $('s04-cam');

    // Subtle lateral crab-track guiding eye across Card 1 -> Card 2 -> Full Card 3
    let cx = 0, cy = 0, cs = 1.0;
    if (f < 740) {
      const t = easeOutCubic(remap(f, 660, 682));
      cx = 10 * t;
      cy = 6 * t;
      cs = 1.0 + 0.014 * t;
    } else if (f < 815) {
      const t = easeInOutCubic(remap(f, 740, 770));
      cx = 10 - 20 * t; // +10 -> -10
      cy = 6;
      cs = 1.014;
    } else {
      const t = easeInOutCubic(remap(f, 815, 850));
      cx = -10 * (1 - t);
      cy = 6 * (1 - t);
      cs = 1.014 - 0.014 * t;
    }
    cam.style.transform = `translate3d(${cx.toFixed(2)}px, ${cy.toFixed(2)}px, 0) scale(${cs.toFixed(4)})`;

    // Card 1: 17 GGM Trees (f=670+)
    const c1Sp = springOut(remap(f, 670, 690), 13.5, 0.66);
    const c1 = $('s04-card-1');
    c1.style.opacity = clamp01(remap(f, 670, 678)).toFixed(3);
    c1.style.transform = `translate3d(${((1 - c1Sp) * -32).toFixed(2)}px, 0, 0)`;

    // GGM binary tree draws downward top-to-bottom (f=676..726)
    const levelRanges = [
      [676, 692], [676, 692], // 2 root edges
      [690, 706], [690, 706], [690, 706], [690, 706], // 4 level-1 edges
      [704, 722], [704, 722], [704, 722], [704, 722], [704, 722], [704, 722], [704, 722], [704, 722]
    ];
    for (let i = 0; i < 14; i++) {
      const e = $('ggm-e' + i);
      const p = easeOutCubic(remap(f, levelRanges[i][0], levelRanges[i][1]));
      setStrokeDraw(e, p, ggmEdgeLens[i] || 100);
    }

    const leavesT = easeOutCubic(remap(f, 718, 732));
    $('ggm-leaves').setAttribute('opacity', leavesT.toFixed(3));
    const leafPulse = 1.0 + 0.05 * Math.sin((f - 720) * 0.14) * clamp01(remap(f, 722, 740));
    $('ggm-hidden-leaf').setAttribute(
      'transform',
      `translate(288, 189) scale(${leafPulse.toFixed(4)}) translate(-288, -189)`
    );

    // Card 2: Correlate over GF(2^136) (f=745+)
    const c2Sp = springOut(remap(f, 745, 766), 13.5, 0.66);
    const c2 = $('s04-card-2');
    c2.style.opacity = clamp01(remap(f, 745, 753)).toFixed(3);
    c2.style.transform = `translate3d(${((1 - c2Sp) * 32).toFixed(2)}px, 0, 0)`;

    const vbSp = springOut(remap(f, 756, 774));
    $('s04-vole-box').style.transform = `scale(${(0.88 + 0.12 * vbSp).toFixed(4)})`;

    const hvOp = easeOutCubic(remap(f, 772, 786));
    const hpOp = easeOutCubic(remap(f, 784, 798));
    $('s04-holder-v').style.opacity = hvOp.toFixed(3);
    $('s04-holder-v').style.transform = `translate3d(0, ${((1 - hvOp) * 14).toFixed(2)}px, 0)`;
    $('s04-holder-p').style.opacity = hpOp.toFixed(3);
    $('s04-holder-p').style.transform = `translate3d(0, ${((1 - hpOp) * 14).toFixed(2)}px, 0)`;

    // Card 3: Zero-Knowledge Quadratic Check (f=815+)
    const c3Sp = springOut(remap(f, 815, 838), 13, 0.68);
    const c3 = $('s04-card-3');
    c3.style.opacity = clamp01(remap(f, 815, 824)).toFixed(3);
    c3.style.transform = `translate3d(0, ${((1 - c3Sp) * 34).toFixed(2)}px, 0)`;

    // Term-by-term equation reveal (f=828..898)
    const termStarts = [828, 840, 852, 864, 874, 886];
    for (let i = 0; i < 6; i++) {
      const el = $('s04-t' + (i + 1));
      const t = easeOutCubic(remap(f, termStarts[i], termStarts[i] + 12));
      el.style.opacity = t.toFixed(3);
      el.style.transform = `translate3d(0, ${((1 - t) * 10).toFixed(2)}px, 0)`;
    }

    $('s04-anno-lhs').style.opacity = easeOutCubic(remap(f, 854, 868)).toFixed(3);

    // At f=905: (G_k(s) - v_k) gets verdigris underline + '= 0' cancellation callout!
    const zeroTarget = $('s04-zero-target');
    if (f >= 905) zeroTarget.classList.add('is-cancelled');
    else zeroTarget.classList.remove('is-cancelled');

    const zcSp = springOut(remap(f, 906, 926), 14, 0.62);
    const zc = $('s04-zero-callout');
    zc.style.opacity = clamp01(remap(f, 906, 914)).toFixed(3);
    zc.style.transform = `translate3d(0, ${((1 - zcSp) * 16).toFixed(2)}px, 0) scale(${(0.92 + 0.08 * zcSp).toFixed(4)})`;

    // At f=945: Embossed brass/verdigris wax seal stamps onto bottom-right corner!
    const st = stampSlam(f, 945, 11);
    const b4 = paperBoil(f, 401);
    const seal = $('s04-seal');
    seal.style.opacity = st.opacity.toFixed(3);
    seal.style.transform = `translate3d(${(b4.x + st.jolt).toFixed(2)}px, ${b4.y.toFixed(2)}px, 0) rotate(${(-4.2 + b4.r).toFixed(2)}deg) scale(${st.scale.toFixed(4)})`;
  }

  // --------------------------------------------------------------------------
  // SCENE 05 RENDERER (frames 1020..1289) — 28 LEAN 4 PROOFS
  // --------------------------------------------------------------------------

  const TERM_CMD_FULL = 'lake env lean scripts/PrintAxioms.lean';

  function renderS05(f) {
    // Gentle crane-up (+14px -> 0px across f=1020..1180)
    const craneT = easeOutCubic(remap(f, 1020, 1180));
    $('s05-cam').style.transform = `translate3d(0, ${((1 - craneT) * 14).toFixed(2)}px, 0)`;

    // 3 tabbed archival index cards fan into clean vertical stack (f=1042, 1085, 1128)
    const tabStarts = [1042, 1085, 1128];
    for (let i = 0; i < 3; i++) {
      const el = $('s05-tab-' + (i + 1));
      const f0 = tabStarts[i];
      const sp = springOut(remap(f, f0, f0 + 22), 13, 0.66);
      const op = clamp01(remap(f, f0, f0 + 8));
      el.style.opacity = op.toFixed(3);
      el.style.transform = `translate3d(0, ${((1 - sp) * 38).toFixed(2)}px, 0)`;
    }

    // Bottom archival ink terminal strip (f=1185+)
    const termWrap = $('s05-terminal');
    const termSp = springOut(remap(f, 1185, 1204), 13.5, 0.72);
    termWrap.style.opacity = clamp01(remap(f, 1185, 1193)).toFixed(3);
    termWrap.style.transform = `translate3d(0, ${((1 - termSp) * 28).toFixed(2)}px, 0)`;

    // Deterministic character typing of command (f=1188..1214)
    const charRatio = clamp01(remap(f, 1188, 1214));
    const charCount = Math.floor(charRatio * TERM_CMD_FULL.length);
    $('s05-term-cmd').textContent = TERM_CMD_FULL.slice(0, charCount);
    const cursorEl = $('s05-cursor');
    cursorEl.style.opacity = (f >= 1188 && f < 1220 && Math.floor(f / 6) % 2 === 0) ? '1' : '0';

    // Output lines snap in cleanly
    const passEl = $('s05-term-pass');
    const passT = easeOutCubic(remap(f, 1217, 1225));
    passEl.style.opacity = passT.toFixed(3);
    passEl.style.transform = `translate3d(${((1 - passT) * -14).toFixed(2)}px, 0, 0)`;

    const axEl = $('s05-term-axioms');
    const axT = easeOutCubic(remap(f, 1228, 1236));
    axEl.style.opacity = axT.toFixed(3);
    axEl.style.transform = `translate3d(${((1 - axT) * -14).toFixed(2)}px, 0, 0)`;

    // Verdigris VERIFIED IN CI stamp at f=1242
    const st = stampSlam(f, 1242, 10);
    const b5 = paperBoil(f, 501);
    const stamp = $('s05-stamp');
    stamp.style.opacity = st.opacity.toFixed(3);
    stamp.style.transform = `translate3d(${(b5.x + st.jolt).toFixed(2)}px, ${b5.y.toFixed(2)}px, 0) rotate(${(-6.0 + b5.r).toFixed(2)}deg) scale(${st.scale.toFixed(4)})`;
  }

  // --------------------------------------------------------------------------
  // SCENE 06 RENDERER (frames 1290..1559) — CHARCOAL HARDENING & HONEST SCIENCE
  // --------------------------------------------------------------------------

  function renderS06(f) {
    // Crisp whip-pan entry (f=1290..1304)
    const whipT = easeOutQuint(remap(f, 1290, 1304));
    $('s06-cam').style.transform = `translate3d(${((1 - whipT) * 86).toFixed(2)}px, 0, 0)`;

    // Left specimen card enters cleanly (f=1296..1314)
    const leftSp = springOut(remap(f, 1296, 1316), 13.5, 0.70);
    const leftCard = $('s06-card-left');
    leftCard.style.opacity = clamp01(remap(f, 1296, 1304)).toFixed(3);
    leftCard.style.transform = `translate3d(0, ${((1 - leftSp) * 28).toFixed(2)}px, 0)`;

    // Leak box prominent f=1310..1359 -> dims behind barrier after f=1366
    const leakBox = $('s06-leak-box');
    const leakIn = easeOutCubic(remap(f, 1306, 1318));
    const leakFade = easeOutCubic(remap(f, 1366, 1380));
    const leakOp = leakIn * (1 - 0.78 * leakFade);
    const leakScale = 1 - 0.04 * leakFade;
    const leakBoil = (f >= 1320 && f < 1360) ? paperBoil(f, 601) : { x: 0, y: 0, r: 0 };
    leakBox.style.opacity = leakOp.toFixed(3);
    leakBox.style.transform = `translate3d(${leakBoil.x.toFixed(2)}px, ${leakBoil.y.toFixed(2)}px, 0) scale(${leakScale.toFixed(4)})`;

    // Brass INLINE ASM BARRIER plate slams firmly at f=1360!
    const barSt = stampSlam(f, 1360, 11);
    const b6 = paperBoil(f, 602);
    const barEl = $('s06-barrier');
    barEl.style.opacity = barSt.opacity.toFixed(3);
    barEl.style.transform = `translate3d(${(b6.x * 0.65 + barSt.jolt).toFixed(2)}px, ${(b6.y * 0.65).toFixed(2)}px, 0) rotate(${(-1.0 + b6.r * 0.6).toFixed(2)}deg) scale(${barSt.scale.toFixed(4)})`;

    // Clean Verdigris 0 ERRORS / 0 CONTEXTS flips into prominence right after barrier lock (f=1370..1386)
    const cleanSp = springOut(remap(f, 1370, 1388), 14, 0.64);
    const cleanOp = clamp01(remap(f, 1370, 1378));
    const cleanBox = $('s06-clean-box');
    cleanBox.style.opacity = cleanOp.toFixed(3);
    cleanBox.style.transform = `translate3d(0, ${((1 - cleanSp) * 20).toFixed(2)}px, 0) scale(${(0.92 + 0.08 * cleanSp).toFixed(4)})`;

    // 4 stamped verification pills pop sequentially (f=1395, 1408, 1421, 1434)
    const pillStarts = [1395, 1408, 1421, 1434];
    for (let i = 0; i < 4; i++) {
      const p = $('s06-pill-' + (i + 1));
      const sp = springOut(remap(f, pillStarts[i], pillStarts[i] + 15), 14, 0.62);
      p.style.opacity = clamp01(remap(f, pillStarts[i], pillStarts[i] + 6)).toFixed(3);
      p.style.transform = `translate3d(0, ${((1 - sp) * 14).toFixed(2)}px, 0) scale(${(0.90 + 0.10 * sp).toFixed(4)})`;
    }

    // Right specimen card: Quasicrystal Audit (f=1425..1559)
    const rightSp = springOut(remap(f, 1425, 1446), 13.5, 0.68);
    const rightCard = $('s06-card-right');
    rightCard.style.opacity = clamp01(remap(f, 1425, 1434)).toFixed(3);
    rightCard.style.transform = `translate3d(0, ${((1 - rightSp) * 34).toFixed(2)}px, 0)`;

    // Hessian MinRank Bar 1: Linear Quasicrystal 3/16 (f=1448..1474)
    const qcT = easeOutCubic(remap(f, 1448, 1474));
    $('s06-bar-qc').style.width = `${(18.75 * qcT).toFixed(2)}%`;
    $('s06-score-qc').textContent = `${Math.round(3 * qcT)} / 16`;

    const colSt = stampSlam(f, 1472, 9);
    const b6c = paperBoil(f, 603);
    const colEl = $('s06-tag-collapsed');
    colEl.style.opacity = colSt.opacity.toFixed(3);
    colEl.style.transform = `translate3d(${b6c.x.toFixed(2)}px, ${b6c.y.toFixed(2)}px, 0) scale(${colSt.scale.toFixed(4)})`;

    // Hessian MinRank Bar 2: Unstructured Prod 16/16 (f=1476..1504)
    const prodT = easeOutCubic(remap(f, 1476, 1504));
    $('s06-bar-prod').style.width = `${(100 * prodT).toFixed(2)}%`;
    $('s06-score-prod').textContent = `${Math.round(16 * prodT)} / 16`;

    const fullSt = stampSlam(f, 1498, 9);
    const b6f = paperBoil(f, 604);
    const fullEl = $('s06-tag-fullrank');
    fullEl.style.opacity = fullSt.opacity.toFixed(3);
    fullEl.style.transform = `translate3d(${(b6f.x * 0.6).toFixed(2)}px, ${(b6f.y * 0.6).toFixed(2)}px, 0) scale(${fullSt.scale.toFixed(4)})`;

    // Honest Science bottom callout (f=1512+)
    const callT = springOut(remap(f, 1512, 1532), 13, 0.72);
    const callEl = $('s06-callout');
    callEl.style.opacity = clamp01(remap(f, 1512, 1520)).toFixed(3);
    callEl.style.transform = `translate3d(0, ${((1 - callT) * 18).toFixed(2)}px, 0)`;
  }

  // --------------------------------------------------------------------------
  // SCENE 07 RENDERER (frames 1560..1799) — REAL PROOF & SCULPTURAL END CARD
  // --------------------------------------------------------------------------

  function renderS07(f) {
    const phaseA = $('s07-phase-a');
    const phaseB = $('s07-phase-b');

    // Crossfade transition window: f=1686..1712
    const fadeOutA = easeInOutCubic(remap(f, 1686, 1704));
    const fadeInB = easeOutCubic(remap(f, 1690, 1714));

    // ---- PHASE A (f=1560..1705) ----
    if (f < 1706) {
      phaseA.style.display = 'flex';
      phaseA.style.opacity = (1 - fadeOutA).toFixed(3);
      phaseA.style.transform = `translate3d(0, ${(-22 * fadeOutA).toFixed(2)}px, 0)`;

      // Photo card settles smoothly into -1.2 deg archival mount
      const cardSp = springOut(remap(f, 1560, 1584), 12.5, 0.70);
      const photoCard = $('s07-photo-card');
      const cardY = (1 - cardSp) * 44;
      const cardRot = -1.2 + (1 - cardSp) * -2.6;
      const cardSc = 0.94 + 0.06 * cardSp;
      photoCard.style.opacity = clamp01(remap(f, 1560, 1570)).toFixed(3);
      photoCard.style.transform = `translate3d(0, ${cardY.toFixed(2)}px, 0) rotate(${cardRot.toFixed(2)}deg) scale(${cardSc.toFixed(4)})`;

      // Kraft masking-tape strips peel/press smoothly onto both top corners
      const tape1 = easeOutCubic(remap(f, 1566, 1584));
      const tape2 = easeOutCubic(remap(f, 1572, 1590));
      $('s07-tape-tl').style.opacity = tape1.toFixed(3);
      $('s07-tape-tl').style.transform = `translate3d(${((1 - tape1) * -24).toFixed(1)}px, ${((1 - tape1) * -18).toFixed(1)}px, 0) rotate(-28deg)`;
      $('s07-tape-tr').style.opacity = tape2.toFixed(3);
      $('s07-tape-tr').style.transform = `translate3d(${((1 - tape2) * 24).toFixed(1)}px, ${((1 - tape2) * -18).toFixed(1)}px, 0) rotate(28deg)`;

      // Self-drawing hand-sketched Vermilion wax-pencil oval around green VALID box (f=1608..1632)
      const oval1P = easeInOutCubic(remap(f, 1608, 1628));
      const oval2P = easeInOutCubic(remap(f, 1618, 1634));
      setStrokeDraw($('s07-wax-oval-1'), oval1P, s07Oval1Len);
      setStrokeDraw($('s07-wax-oval-2'), oval2P, s07Oval2Len);

      const b7 = f >= 1608 ? paperBoil(f, 701) : { x: 0, y: 0, r: 0 };
      $('s07-marker-svg').style.transform = `translate3d(${b7.x.toFixed(2)}px, ${b7.y.toFixed(2)}px, 0)`;

      // Red grease-pencil margin note
      const noteSt = stampSlam(f, 1624, 9);
      const b7n = paperBoil(f, 702);
      const noteEl = $('s07-wax-note');
      noteEl.style.opacity = noteSt.opacity.toFixed(3);
      noteEl.style.transform = `translate3d(${b7n.x.toFixed(2)}px, ${b7n.y.toFixed(2)}px, 0) rotate(${(2.4 + b7n.r).toFixed(2)}deg) scale(${noteSt.scale.toFixed(4)})`;

      // Clean Ecosystem Strip pops in below (f=1616+)
      const ecoSp = springOut(remap(f, 1616, 1636), 13.5, 0.68);
      const ecoEl = $('s07-ecosystem');
      ecoEl.style.opacity = clamp01(remap(f, 1616, 1626)).toFixed(3);
      ecoEl.style.transform = `translate3d(0, ${((1 - ecoSp) * 26).toFixed(2)}px, 0)`;
    } else {
      phaseA.style.display = 'none';
    }

    // ---- PHASE B (f=1690..1799): Serene Gallery-Grade Sculptural End Card ----
    if (f >= 1689) {
      phaseB.style.display = 'flex';
      const scB = 0.975 + 0.025 * fadeInB;
      const yB = (1 - fadeInB) * 24;
      phaseB.style.opacity = fadeInB.toFixed(3);
      phaseB.style.transform = `translate3d(0, ${yB.toFixed(2)}px, 0) scale(${scB.toFixed(4)})`;

      // Gentle meditative calm rotation on crystal emblem inner facets during final hold
      const holdT = remap(f, 1710, 1799);
      $('s07-end-emblem').style.transform = `scale(${(0.96 + 0.04 * fadeInB).toFixed(4)}) rotate(${(holdT * 2.5).toFixed(2)}deg)`;
    } else {
      phaseB.style.display = 'none';
    }
  }

  // --------------------------------------------------------------------------
  // Caption Track Renderer
  // --------------------------------------------------------------------------

  let lastCaptionIndex = -1;

  function renderCaption(f) {
    let idx = -1;
    for (let i = 0; i < CAPTIONS.length; i++) {
      if (f >= CAPTIONS[i].f0 && f <= CAPTIONS[i].f1) {
        idx = i;
        break;
      }
    }
    if (idx === -1) {
      captionCard.style.opacity = '0';
      return;
    }

    const cap = CAPTIONS[idx];
    if (idx !== lastCaptionIndex) {
      captionText.innerHTML = cap.html;
      captionNotch.style.background = cap.color;
      lastCaptionIndex = idx;
    }

    // Smooth 5-frame fade-in (except frame 0 which starts crisp & visible!)
    const fadeIn = cap.f0 === 0 ? 1 : easeOutCubic(remap(f, cap.f0, cap.f0 + 5));
    const fadeOut = cap.f1 === TOTAL_FRAMES - 1 ? 1 : 1 - easeInCubic(remap(f, cap.f1 - 4, cap.f1 + 1));
    const op = Math.min(fadeIn, fadeOut);
    captionCard.style.opacity = op.toFixed(3);
    captionCard.style.transform = `translate3d(0, ${((1 - fadeIn) * 6).toFixed(2)}px, 0)`;
  }

  // --------------------------------------------------------------------------
  // Master Deterministic Frame API: window.renderFrame(frameIdx)
  // --------------------------------------------------------------------------

  let activeSceneIdx = -1;

  function renderFrame(frameIdx) {
    const f = clamp(Math.floor(Number(frameIdx) || 0), 0, TOTAL_FRAMES - 1);

    // Determine active scene
    let sIdx = 0;
    for (let i = 0; i < SCENES.length; i++) {
      if (f >= SCENES[i].start && f <= SCENES[i].end) {
        sIdx = i;
        break;
      }
    }
    const sceneMeta = SCENES[sIdx];

    // Switch scene DOM visibility & paper stock when entering a new scene
    if (sIdx !== activeSceneIdx) {
      for (let i = 0; i < SCENES.length; i++) {
        const el = $(SCENES[i].elId);
        if (el) el.classList.toggle('is-active', i === sIdx);
      }
      stage.setAttribute('data-scene', sceneMeta.id);
      paperStock.style.background = sceneMeta.stock;
      blueprintGrid.style.opacity = String(sceneMeta.grid);
      chromePlate.textContent = `${sceneMeta.plate} / 07`;

      for (let i = 0; i < chromePips.length; i++) {
        chromePips[i].classList.toggle('active', i === sIdx);
        chromePips[i].classList.toggle('done', i < sIdx);
      }
      activeSceneIdx = sIdx;
    }

    // Dispatch exact scene renderer
    switch (sIdx) {
      case 0: renderS01(f); break;
      case 1: renderS02(f); break;
      case 2: renderS03(f); break;
      case 3: renderS04(f); break;
      case 4: renderS05(f); break;
      case 5: renderS06(f); break;
      case 6: renderS07(f); break;
    }

    renderCaption(f);
    return f;
  }

  // Expose public deterministic API
  window.renderFrame = renderFrame;
  window.POLARON_VIDEO_META = {
    width: 1080,
    height: 1080,
    fps: FPS,
    totalFrames: TOTAL_FRAMES,
    durationSeconds: TOTAL_FRAMES / FPS,
    scenes: SCENES.map((s) => ({ id: s.id, start: s.start, end: s.end }))
  };

  // --------------------------------------------------------------------------
  // Bootstrap (URL query flags: ?captions=0, ?frame=N, ?preview=1)
  // --------------------------------------------------------------------------

  function boot() {
    initGeometry();

    const params = new URLSearchParams(window.location.search);
    if (params.get('captions') === '0') {
      stage.classList.add('no-captions');
    }

    const initialFrame = params.has('frame') ? parseInt(params.get('frame'), 10) : 0;
    renderFrame(isNaN(initialFrame) ? 0 : initialFrame);

    // Optional live browser preview loop ONLY when ?preview=1 is explicitly requested
    if (params.get('preview') === '1') {
      let current = isNaN(initialFrame) ? 0 : clamp(initialFrame, 0, TOTAL_FRAMES - 1);
      let playing = true;
      let lastTs = performance.now();

      function tick(now) {
        if (playing) {
          const dt = (now - lastTs) / 1000;
          if (dt >= 1 / FPS) {
            const advance = Math.max(1, Math.floor(dt * FPS));
            current = (current + advance) % TOTAL_FRAMES;
            renderFrame(current);
            lastTs = now;
          }
        } else {
          lastTs = now;
        }
        requestAnimationFrame(tick);
      }

      stage.addEventListener('click', () => {
        playing = !playing;
      });
      window.addEventListener('keydown', (e) => {
        if (e.code === 'Space') {
          e.preventDefault();
          playing = !playing;
        } else if (e.code === 'ArrowRight') {
          playing = false;
          current = clamp(current + (e.shiftKey ? 30 : 1), 0, TOTAL_FRAMES - 1);
          renderFrame(current);
        } else if (e.code === 'ArrowLeft') {
          playing = false;
          current = clamp(current - (e.shiftKey ? 30 : 1), 0, TOTAL_FRAMES - 1);
          renderFrame(current);
        }
      });

      requestAnimationFrame(tick);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
