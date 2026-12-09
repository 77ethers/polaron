#!/usr/bin/env python3
"""Minimal Acoustic Foley & Audio Mix Synthesizer for the Polaron Launch Film.

Synthesizes a tactile, spacious, 60.0-second stereo 48 kHz WAV tailored to the
Archival Cut-Paper & Letterpress aesthetic defined in `video/STORYBOARD.md` and
`video/voiceover_script.json`.

Components:
  1. Minimal warm acoustic editorial bed:
     - Physically modeled muted felt-piano & rosewood marimba (clean decaying
       harmonic partials, soft hammer/mallet transients, zero harsh buzz).
     - Warm bowed cello / upright-bass pedal tone resolving to an open D major
       9th chord in Scene 7 (52-60 s), with a silky tail fade to silence at
       59.7-60.0 s.
  2. Physical-modeling tactile foley SFX aligned to exact storyboard frames:
     - Cotton-paper folio slides, ceramic fracture, wooden letterpress thud,
       mechanical registration clicks, crystalline polaron ping, rubber ink
       stamp, physical multi-fiber paper tear, ceramic mosaic clacks, 17-tick
       wooden GGM tree cascade, fountain-pen nib glide, harmonic fifth lock,
       archival index-tab snaps, verdigris wax seal + chime, paper whip,
       muted metallic ASM barrier drop, double verification chime, adhesive
       kraft masking-tape peel, dry wax-pencil circle scratch, and warm
       resolving Dmaj9 lockup chord.
  3. First-class voiceover (`--vo`) & Gemini SFX design (`--gemini-sfx`) hooks:
     - `--vo <path>` resamples any mono/stereo audio to 48 kHz stereo (via
       `ffmpeg` with stdlib `wave` fallback), normalizes active speech cleanly
       to -15 dBFS RMS, and smoothly sidechain-ducks the music bed by -7 dB
       (80 ms attack / 250 ms release).
     - `--gemini-sfx` reads `GEMINI_API_KEY` from the environment (never
       hardcoded) to request bespoke per-cue envelope & mix refinements via
       the Gemini API, with automatic fallback to deterministic DSP defaults.

Usage examples:
  python3 video/build_audio.py
  python3 video/build_audio.py --vo video/out/voiceover.wav
  python3 video/build_audio.py --no-bed --out video/out/sfx_only.wav
  GEMINI_API_KEY=... python3 video/build_audio.py --gemini-sfx
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import wave
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# Global Audio Constants
# ---------------------------------------------------------------------------

SAMPLE_RATE: int = 48_000
DURATION_S: float = 60.0
NUM_SAMPLES: int = int(round(SAMPLE_RATE * DURATION_S))  # 2,880,000 exact

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT_PATH = SCRIPT_DIR / "out" / "audio_mix.wav"
DEFAULT_VO_SCRIPT_PATH = SCRIPT_DIR / "voiceover_script.json"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"

# ---------------------------------------------------------------------------
# Core Utility & DSP Primitives (Pure NumPy, Deterministic)
# ---------------------------------------------------------------------------


def db_to_lin(db: float) -> float:
    return float(10.0 ** (db / 20.0))


def lin_to_db(val: float, floor_db: float = -120.0) -> float:
    if val <= 0.0:
        return floor_db
    return max(floor_db, float(20.0 * math.log10(val)))


def midi_to_hz(midi: float) -> float:
    return float(440.0 * (2.0 ** ((midi - 69.0) / 12.0)))


def rms_db(audio: np.ndarray) -> float:
    mean_sq = float(np.mean(np.square(audio, dtype=np.float64)))
    return lin_to_db(math.sqrt(max(mean_sq, 0.0)))


def peak_db(audio: np.ndarray) -> float:
    pk = float(np.max(np.abs(audio)))
    return lin_to_db(pk)


def anti_click_env(
    n_samples: int,
    attack_s: float = 0.003,
    release_s: float = 0.008,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Raised-cosine anti-click attack & release envelope (attack >= 2 ms)."""
    env = np.ones(n_samples, dtype=np.float64)
    att = max(int(round(max(attack_s, 0.002) * sr)), 1)
    rel = max(int(round(max(release_s, 0.002) * sr)), 1)
    att = min(att, n_samples // 2)
    rel = min(rel, n_samples - att)
    if att > 0:
        t = np.linspace(0.0, math.pi, att, endpoint=False)
        env[:att] = 0.5 * (1.0 - np.cos(t))
    if rel > 0:
        t = np.linspace(0.0, math.pi, rel, endpoint=True)
        env[n_samples - rel :] *= 0.5 * (1.0 + np.cos(t))
    return env


def pan_stereo(mono: np.ndarray, pan: float = 0.0) -> np.ndarray:
    """Constant-power stereo panner (-1.0 left .. 0.0 center .. +1.0 right)."""
    p = float(np.clip(pan, -1.0, 1.0))
    angle = (p + 1.0) * (math.pi / 4.0)
    gl = math.cos(angle)
    gr = math.sin(angle)
    out = np.empty((2, mono.shape[0]), dtype=np.float64)
    out[0] = mono * gl
    out[1] = mono * gr
    return out


def pan_stereo_dynamic(mono: np.ndarray, pan_curve: np.ndarray) -> np.ndarray:
    """Constant-power stereo panning with sample-accurate pan trajectory."""
    p = np.clip(pan_curve, -1.0, 1.0)
    angle = (p + 1.0) * (math.pi / 4.0)
    out = np.empty((2, mono.shape[0]), dtype=np.float64)
    out[0] = mono * np.cos(angle)
    out[1] = mono * np.sin(angle)
    return out


def place_stereo(
    dest: np.ndarray,
    clip: np.ndarray,
    time_s: float,
    gain: float = 1.0,
    sr: int = SAMPLE_RATE,
) -> None:
    """Accumulates a stereo clip (2, M) into dest (2, N) at exact time_s."""
    start = int(round(time_s * sr))
    n_dest = dest.shape[1]
    n_clip = clip.shape[1]
    if start >= n_dest or start + n_clip <= 0:
        return
    src_start = max(0, -start)
    dst_start = max(0, start)
    length = min(n_clip - src_start, n_dest - dst_start)
    if length <= 0:
        return
    dest[:, dst_start : dst_start + length] += clip[:, src_start : src_start + length] * gain


def pink_noise(n_samples: int, rng: np.random.Generator) -> np.ndarray:
    """Exact 1/f spectral pink noise normalized to unit RMS."""
    if n_samples <= 0:
        return np.zeros(0, dtype=np.float64)
    n_fft = 1 << (n_samples - 1).bit_length()
    white = rng.standard_normal(n_fft)
    spec = np.fft.rfft(white)
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / SAMPLE_RATE)
    # 1 / sqrt(f) amplitude gives 1/f power density (-3 dB/oct)
    shaping = 1.0 / np.sqrt(np.maximum(freqs, 18.0))
    shaping[0] = 0.0
    pink = np.fft.irfft(spec * shaping, n=n_fft)[:n_samples]
    std = float(np.std(pink))
    if std > 1e-12:
        pink /= std
    return pink


def minimum_phase_filter(
    x: np.ndarray,
    low_hz: float | None = None,
    high_hz: float | None = None,
    order: int = 2,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Exact causal minimum-phase Butterworth filter via bilinear transform.

    All poles lie strictly in the left half-plane, eliminating pre-ringing on
    crisp foley transients while running in a single rfft/irfft pass.
    """
    n = x.shape[0]
    if n == 0:
        return x.copy()
    pad = min(max(1024, n // 4), 8192)
    n_fft = 1 << (n + pad - 1).bit_length()
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / sr)
    # Bilinear pre-warped frequency axis (clamped strictly below Nyquist)
    omega = np.tan(math.pi * np.minimum(freqs, 0.4995 * sr) / sr)
    h = np.ones_like(freqs, dtype=np.complex128)

    if low_hz is not None and low_hz > 0.0:
        wc = math.tan(math.pi * min(low_hz, 0.48 * sr) / sr)
        s = 1j * (omega / max(wc, 1e-9))
        if order <= 1:
            h *= s / (s + 1.0)
        else:
            h *= (s * s) / (s * s + math.sqrt(2.0) * s + 1.0)
        h[0] = 0.0

    if high_hz is not None and high_hz < 0.49 * sr:
        wc = math.tan(math.pi * min(high_hz, 0.48 * sr) / sr)
        s = 1j * (omega / max(wc, 1e-9))
        if order <= 1:
            h *= 1.0 / (s + 1.0)
        else:
            h *= 1.0 / (s * s + math.sqrt(2.0) * s + 1.0)
        h[-1] = 0.0

    y = np.fft.irfft(np.fft.rfft(x, n=n_fft) * h, n=n_fft)[:n]
    return y


def swept_bandpass_filter(
    x: np.ndarray,
    center_hz_curve: np.ndarray,
    q: float = 2.2,
    n_bands: int = 12,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Smooth, zipper-free time-varying bandpass via log-spaced filterbank."""
    n = x.shape[0]
    f_min = max(60.0, float(np.min(center_hz_curve)) * 0.85)
    f_max = min(0.45 * sr, float(np.max(center_hz_curve)) * 1.15)
    if f_max <= f_min * 1.02:
        bw_ratio = 2.0 ** (0.5 / max(q, 0.5))
        return minimum_phase_filter(
            x, low_hz=f_min / bw_ratio, high_hz=f_min * bw_ratio, order=2, sr=sr
        )

    centers = np.geomspace(f_min, f_max, n_bands)
    log_centers = np.log(centers)
    log_curve = np.log(np.clip(center_hz_curve, f_min, f_max))
    step = float(log_centers[1] - log_centers[0])
    sigma = step * 0.85

    bw_half = 2.0 ** (0.5 / max(q, 0.5))
    out = np.zeros(n, dtype=np.float64)
    weight_sum = np.zeros(n, dtype=np.float64)

    for fc, lfc in zip(centers, log_centers):
        w = np.exp(-0.5 * ((log_curve - lfc) / sigma) ** 2)
        if float(np.max(w)) < 1e-4:
            continue
        band = minimum_phase_filter(
            x,
            low_hz=max(40.0, fc / bw_half),
            high_hz=min(0.46 * sr, fc * bw_half),
            order=2,
            sr=sr,
        )
        out += band * w
        weight_sum += w

    return out / np.maximum(weight_sum, 1e-6)


def apply_high_shelf_tilt(
    stereo: np.ndarray, pivot_hz: float, high_db: float, sr: int = SAMPLE_RATE
) -> np.ndarray:
    """Exact causal 1st-order bilinear high-shelf EQ for stereo stems."""
    if abs(high_db) < 0.05:
        return stereo.copy()
    n = stereo.shape[1]
    n_fft = 1 << (n + 2048 - 1).bit_length()
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / sr)
    omega = np.tan(math.pi * np.minimum(freqs, 0.4995 * sr) / sr)
    wp = math.tan(math.pi * min(max(pivot_hz, 50.0), 0.45 * sr) / sr)
    s = 1j * (omega / wp)
    g = math.sqrt(db_to_lin(high_db))
    h = (1.0 + g * s) / (1.0 + s / g)

    out = np.empty_like(stereo)
    for ch in range(2):
        out[ch] = np.fft.irfft(np.fft.rfft(stereo[ch], n=n_fft) * h, n=n_fft)[:n]
    return out


# ---------------------------------------------------------------------------
# Wooden-Room Reverb (Multi-Tap Early Reflections + Schroeder Comb / Allpass)
# ---------------------------------------------------------------------------


def _schroeder_allpass(x: np.ndarray, delay: int, gain: float) -> np.ndarray:
    """Vectorized block-wise Schroeder allpass filter: exact for any delay D."""
    n = x.shape[0]
    w = np.zeros(n, dtype=np.float64)
    y = np.zeros(n, dtype=np.float64)
    # Block of size `delay` has zero intra-block dependency
    first = min(delay, n)
    w[:first] = x[:first]
    y[:first] = -gain * w[:first]
    for s in range(delay, n, delay):
        e = min(s + delay, n)
        prev = w[s - delay : e - delay]
        cur = x[s:e] + gain * prev
        w[s:e] = cur
        y[s:e] = -gain * cur + prev
    return y


def _damped_comb_ir(
    ir_len: int, delay: int, feedback: float, damp_hz: float, sr: int = SAMPLE_RATE
) -> np.ndarray:
    """Impulse response of a warm wood-damped Schroeder comb filter."""
    ir = np.zeros(ir_len, dtype=np.float64)
    # Build impulse train and apply progressive HF wood absorption by order
    n_echoes = ir_len // delay
    for k in range(1, n_echoes + 1):
        idx = k * delay
        if idx >= ir_len:
            break
        ir[idx] += feedback**k
    # Warm absorption filter simulating timber shelves & cotton paper
    ir = minimum_phase_filter(ir, low_hz=125.0, high_hz=damp_hz, order=1, sr=sr)
    return ir


def build_wooden_room_ir(
    duration_s: float = 1.25, sr: int = SAMPLE_RATE
) -> np.ndarray:
    """Constructs a warm stereo wooden archival-room Schroeder impulse response."""
    ir_len = int(round(duration_s * sr))
    ir = np.zeros((2, ir_len), dtype=np.float64)

    # 1. Early wooden wall / drafting-table reflections (6..38 ms)
    early_taps = [
        # (time_ms, gain_L, gain_R)
        (6.4, 0.32, 0.14),
        (11.2, 0.13, 0.29),
        (17.8, 0.23, 0.16),
        (23.5, 0.14, 0.22),
        (30.1, 0.17, 0.12),
        (37.4, 0.11, 0.16),
    ]
    for ms, gl, gr in early_taps:
        idx = int(round((ms / 1000.0) * sr))
        if idx < ir_len:
            ir[0, idx] += gl
            ir[1, idx] += gr

    # 2. Four parallel Schroeder comb filters per channel (decorrelated primes)
    combs_l = [(1559, 0.77, 2900.0), (1747, 0.75, 2650.0), (1973, 0.73, 2400.0), (2179, 0.71, 2200.0)]
    combs_r = [(1597, 0.77, 2850.0), (1789, 0.75, 2600.0), (2011, 0.73, 2380.0), (2221, 0.71, 2150.0)]

    tail_l = np.zeros(ir_len, dtype=np.float64)
    tail_r = np.zeros(ir_len, dtype=np.float64)
    for d, fb, hz in combs_l:
        tail_l += _damped_comb_ir(ir_len, d, fb, hz, sr=sr)
    for d, fb, hz in combs_r:
        tail_r += _damped_comb_ir(ir_len, d, fb, hz, sr=sr)

    # 3. Two series Schroeder allpass diffusers per channel
    for d, g in [(241, 0.62), (557, 0.58)]:
        tail_l = _schroeder_allpass(tail_l, d, g)
    for d, g in [(263, 0.62), (593, 0.58)]:
        tail_r = _schroeder_allpass(tail_r, d, g)

    # Smooth wooden decay envelope & subtle cross-room warmth
    t = np.arange(ir_len, dtype=np.float64) / sr
    decay_env = np.exp(-t / 0.34)
    tail_fade = np.ones(ir_len, dtype=np.float64)
    fade_n = int(0.15 * sr)
    tail_fade[-fade_n:] = 0.5 * (1.0 + np.cos(np.linspace(0.0, math.pi, fade_n)))
    env = decay_env * tail_fade

    ir[0] += 0.24 * tail_l * env
    ir[1] += 0.24 * tail_r * env

    # Subtle 12% acoustic cross-bleed so panned foley blooms naturally in the room
    l_mix = 0.88 * ir[0] + 0.12 * ir[1]
    r_mix = 0.88 * ir[1] + 0.12 * ir[0]
    ir[0] = minimum_phase_filter(l_mix, low_hz=135.0, high_hz=3400.0, order=2, sr=sr)
    ir[1] = minimum_phase_filter(r_mix, low_hz=135.0, high_hz=3400.0, order=2, sr=sr)

    # Normalize IR energy to unity gain so wet send values are intuitive
    energy = float(np.sqrt(np.mean(np.sum(ir**2, axis=1))))
    if energy > 1e-9:
        ir /= energy
    return ir


def apply_stereo_reverb(stereo: np.ndarray, ir: np.ndarray) -> np.ndarray:
    """Fast FFT stereo convolution with wooden room impulse response."""
    n = stereo.shape[1]
    m = ir.shape[1]
    n_fft = 1 << (n + m - 2).bit_length()
    out = np.empty_like(stereo)
    for ch in range(2):
        spec_x = np.fft.rfft(stereo[ch], n=n_fft)
        spec_h = np.fft.rfft(ir[ch], n=n_fft)
        out[ch] = np.fft.irfft(spec_x * spec_h, n=n_fft)[:n]
    return out


# ---------------------------------------------------------------------------
# Physically Modeled Acoustic Instruments (Editorial Bed)
# ---------------------------------------------------------------------------


def synth_felt_piano_note(
    midi: float,
    duration_s: float,
    velocity: float = 0.7,
    rng: np.random.Generator | None = None,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Muted felt upright piano: clean decaying inharmonic partials + felt thump."""
    if rng is None:
        rng = np.random.default_rng(1001)
    f0 = midi_to_hz(midi)
    n = max(int(round(duration_s * sr)), 256)
    t = np.arange(n, dtype=np.float64) / sr

    # Upright piano string stiffness inharmonicity
    b_coeff = 0.00014 * ((f0 / 261.63) ** 0.55)
    # Soft felt damper heavily attenuates upper partials
    bright = 0.55 + 0.45 * velocity
    partial_amps = [1.0, 0.38 * bright, 0.13 * bright, 0.042 * bright, 0.012 * bright]

    sig = np.zeros(n, dtype=np.float64)
    base_tau = max(0.35, min(duration_s * 0.72, 2.4 * ((261.63 / f0) ** 0.32)))

    for k, amp in enumerate(partial_amps, start=1):
        fk = k * f0 * math.sqrt(1.0 + b_coeff * (k**2))
        if fk > 0.42 * sr:
            break
        tau_k = base_tau / (k**1.22)
        if k == 1:
            # Two-stage piano soundboard sustain
            env = 0.62 * np.exp(-t / (tau_k * 0.55)) + 0.38 * np.exp(-t / (tau_k * 1.65))
        else:
            env = np.exp(-t / tau_k)
        # Subtle two-string unison detuning (±0.4 cents) on lower partials
        if k <= 2:
            detune = 2.0 ** (0.4 / 1200.0)
            phase = rng.uniform(0.0, 2.0 * math.pi)
            wave_k = 0.55 * np.sin(2.0 * math.pi * fk * t + phase) + 0.45 * np.sin(
                2.0 * math.pi * (fk * detune) * t + phase * 0.7
            )
        else:
            wave_k = np.sin(2.0 * math.pi * fk * t + rng.uniform(0.0, 2.0 * math.pi))
        sig += amp * env * wave_k

    # Soft felt-hammer keybed thump (intimate upright felt character)
    thump_n = min(n, int(0.045 * sr))
    thump_t = np.arange(thump_n, dtype=np.float64) / sr
    noise = pink_noise(thump_n, rng)
    felt_thud = minimum_phase_filter(noise, low_hz=90.0, high_hz=440.0, order=2, sr=sr)
    felt_thud *= np.exp(-thump_t / 0.011) * (0.095 * (0.4 + 0.6 * velocity))
    sig[:thump_n] += felt_thud

    # Gentle low-pass warmth & anti-click envelope
    sig = minimum_phase_filter(sig, high_hz=min(2800.0, 5.2 * f0 + 600.0), order=1, sr=sr)
    sig *= anti_click_env(n, attack_s=0.007, release_s=min(0.18, duration_s * 0.22), sr=sr)
    sig *= 0.24 * (velocity**1.25)
    return sig


def synth_marimba_note(
    midi: float,
    duration_s: float,
    velocity: float = 0.68,
    rng: np.random.Generator | None = None,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Rosewood marimba: fundamental + arch-tuned 4th partial + soft yarn mallet."""
    if rng is None:
        rng = np.random.default_rng(2002)
    f0 = midi_to_hz(midi)
    n = max(int(round(duration_s * sr)), 256)
    t = np.arange(n, dtype=np.float64) / sr

    tau_fund = max(0.16, min(duration_s * 0.65, 0.42 * ((293.66 / f0) ** 0.38)))
    modes = [
        (1.000, 1.00, tau_fund),
        (2.000, 0.085, tau_fund * 0.42),  # resonator tube warmth
        (3.985, 0.21 * velocity, min(0.095, tau_fund * 0.24)),  # rosewood arch overtone
        (9.250, 0.035 * velocity, 0.011),  # wood strike transient
    ]

    sig = np.zeros(n, dtype=np.float64)
    for ratio, amp, tau in modes:
        fk = f0 * ratio
        if fk > 0.42 * sr:
            continue
        sig += amp * np.exp(-t / tau) * np.sin(2.0 * math.pi * fk * t)

    # Soft yarn-mallet wood knock
    knock_n = min(n, int(0.025 * sr))
    kt = np.arange(knock_n, dtype=np.float64) / sr
    knock = minimum_phase_filter(
        pink_noise(knock_n, rng), low_hz=260.0, high_hz=min(1400.0, 3.0 * f0), order=2, sr=sr
    )
    sig[:knock_n] += knock * np.exp(-kt / 0.0055) * (0.065 * velocity)

    sig *= anti_click_env(n, attack_s=0.003, release_s=min(0.09, duration_s * 0.25), sr=sr)
    sig *= 0.22 * (velocity**1.2)
    return sig


def synth_cello_pedal(
    midi: float,
    duration_s: float,
    level: float = 0.65,
    attack_s: float = 0.45,
    release_s: float = 0.60,
    rng: np.random.Generator | None = None,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Warm bowed cello / upright-bass pedal tone (clean decaying partials)."""
    if rng is None:
        rng = np.random.default_rng(3003)
    f0 = midi_to_hz(midi)
    n = max(int(round(duration_s * sr)), 512)
    t = np.arange(n, dtype=np.float64) / sr

    # Natural subtle vibrato blooming gently after initial attack
    vib_rate = 4.45 + rng.uniform(-0.15, 0.15)
    vib_depth = 0.0017 * (1.0 - np.exp(-t / 0.70))
    inst_freq = f0 * (1.0 + vib_depth * np.sin(2.0 * math.pi * vib_rate * t))
    phase_base = 2.0 * math.pi * np.cumsum(inst_freq) / sr

    # Clean warm wooden harmonic spectrum (zero sawtooth buzz)
    harmonics = [1.00, 0.72, 0.39, 0.17, 0.065, 0.022]
    sig = np.zeros(n, dtype=np.float64)
    for k, amp in enumerate(harmonics, start=1):
        if k * f0 > 1400.0:
            break
        # Subtle bow-pressure shimmer on upper harmonics
        shimmer = 1.0 + (0.04 * k) * np.sin(2.0 * math.pi * (0.31 + 0.09 * k) * t)
        sig += amp * shimmer * np.sin(k * phase_base + rng.uniform(0.0, 2.0 * math.pi))

    # Ultra-subtle warm bow-rosin air (gives organic acoustic realism)
    rosin = minimum_phase_filter(
        pink_noise(n, rng), low_hz=260.0, high_hz=820.0, order=2, sr=sr
    )
    sig += 0.018 * rosin

    # Gentle breathing dynamics + smooth bow envelope
    breath = 0.94 + 0.06 * np.sin(2.0 * math.pi * 0.32 * t + 0.4)
    sig = minimum_phase_filter(sig, low_hz=36.0, high_hz=920.0, order=2, sr=sr)
    sig *= breath * anti_click_env(
        n,
        attack_s=min(attack_s, duration_s * 0.4),
        release_s=min(release_s, duration_s * 0.4),
        sr=sr,
    )
    sig *= 0.21 * level
    return sig


def synth_brass_swell(
    duration_s: float = 1.45,
    rng: np.random.Generator | None = None,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Restrained warm French-horn resonant swell (D2 + A2) for S01 push-in."""
    if rng is None:
        rng = np.random.default_rng(3101)
    n = int(round(duration_s * sr))
    t = np.arange(n, dtype=np.float64) / sr
    u = t / max(duration_s, 1e-6)
    swell = (u**1.65) * anti_click_env(n, attack_s=0.18, release_s=0.045, sr=sr)

    sig = np.zeros(n, dtype=np.float64)
    for midi, weight in [(38, 0.72), (45, 0.48), (50, 0.26)]:  # D2, A2, D3
        f0 = midi_to_hz(midi)
        # Upper brass harmonics bloom softly as swell rises
        sig += weight * np.sin(2.0 * math.pi * f0 * t)
        sig += weight * 0.45 * (0.35 + 0.65 * u) * np.sin(2.0 * math.pi * 2.0 * f0 * t)
        sig += weight * 0.22 * (u**1.4) * np.sin(2.0 * math.pi * 3.0 * f0 * t)
        sig += weight * 0.09 * (u**1.8) * np.sin(2.0 * math.pi * 4.0 * f0 * t)

    sig = minimum_phase_filter(sig, low_hz=45.0, high_hz=680.0, order=2, sr=sr)
    return sig * swell * 0.14


# ---------------------------------------------------------------------------
# Acoustic Editorial Bed Composition (60.0 s across Scenes S01-S07)
# ---------------------------------------------------------------------------


def render_acoustic_bed(room_ir: np.ndarray) -> np.ndarray:
    """Renders the 60.0 s minimal acoustic editorial bed (dry + wooden room)."""
    rng = np.random.default_rng(77_2026)
    dry = np.zeros((2, NUM_SAMPLES), dtype=np.float64)
    wet_send = np.zeros((2, NUM_SAMPLES), dtype=np.float64)

    def add_piano(
        t_s: float,
        midi: float,
        dur: float,
        vel: float = 0.65,
        pan: float | None = None,
        reverb: float = 0.30,
    ) -> None:
        note = synth_felt_piano_note(midi, dur, velocity=vel, rng=rng)
        if pan is None:
            # Subtle realistic acoustic piano stereo spread by register
            pan = float(np.clip((midi - 62.0) / 55.0, -0.26, 0.26))
        st = pan_stereo(note, pan)
        place_stereo(dry, st, t_s)
        place_stereo(wet_send, st, t_s, gain=reverb)

    def add_marimba(
        t_s: float,
        midi: float,
        dur: float,
        vel: float = 0.62,
        pan: float = 0.0,
        reverb: float = 0.24,
    ) -> None:
        note = synth_marimba_note(midi, dur, velocity=vel, rng=rng)
        st = pan_stereo(note, pan)
        place_stereo(dry, st, t_s)
        place_stereo(wet_send, st, t_s, gain=reverb)

    def add_cello(
        t_s: float,
        midi: float,
        dur: float,
        level: float = 0.65,
        att: float = 0.45,
        rel: float = 0.55,
        pan: float = -0.05,
        reverb: float = 0.22,
    ) -> None:
        note = synth_cello_pedal(midi, dur, level=level, attack_s=att, release_s=rel, rng=rng)
        st = pan_stereo(note, pan)
        place_stereo(dry, st, t_s)
        place_stereo(wet_send, st, t_s, gain=reverb)

    # -----------------------------------------------------------------------
    # S01 Hook (0.0 - 5.0 s): Quiet tension on D2 pedal + sparse felt piano
    # -----------------------------------------------------------------------
    add_cello(0.12, 38, 4.86, level=0.58, att=0.45, rel=0.35, pan=-0.04)  # D2
    add_piano(0.18, 50, 2.8, vel=0.46, pan=-0.16)  # D3
    add_piano(0.24, 57, 2.6, vel=0.40, pan=0.05)   # A3
    add_piano(1.55, 65, 2.2, vel=0.44, pan=0.14)   # F4 (minor tension)
    add_piano(2.85, 64, 1.9, vel=0.42, pan=0.10)   # E4 (sus2 suspension)
    add_piano(3.85, 57, 1.15, vel=0.38, pan=-0.06) # A3
    # Low resonant brass swell into S02 impact cut (3.52 - 4.97 s)
    swell = pan_stereo(synth_brass_swell(1.45, rng=rng), pan=0.0)
    place_stereo(dry, swell, 3.52)
    place_stereo(wet_send, swell, 3.52, gain=0.28)

    # -----------------------------------------------------------------------
    # S02 Reveal (5.0 - 12.0 s): Crisp rhythmic momentum (120 BPM editorial pulse)
    # -----------------------------------------------------------------------
    # Cello harmonic progression: D2 -> F2 -> G2 -> A2
    add_cello(5.04, 38, 3.15, level=0.72, att=0.28, rel=0.45)  # D2
    add_cello(8.00, 41, 2.20, level=0.70, att=0.32, rel=0.45)  # F2
    add_cello(10.00, 43, 1.25, level=0.68, att=0.24, rel=0.35) # G2
    add_cello(11.00, 45, 1.35, level=0.68, att=0.24, rel=0.40) # A2

    # Warm felt-piano harmonic pillars
    s02_chords = [
        (5.02, [50, 57, 65], 2.4, 0.56),      # Dm
        (6.50, [50, 62, 64], 1.7, 0.44),      # Dsus2
        (8.00, [53, 60, 64], 2.1, 0.52),      # Fmaj7
        (10.00, [55, 62, 64], 1.3, 0.50),     # G6
        (11.00, [57, 64, 67], 1.35, 0.48),    # Am7
    ]
    for t_c, notes, dur, vel in s02_chords:
        for idx, m in enumerate(notes):
            add_piano(t_c + idx * 0.018, m, dur, vel=vel * (0.92**idx))

    # Tactile wooden marimba editorial pulse (clean syncopated momentum)
    s02_marimba = [
        (5.25, 62, 0.45, 0.56, -0.18), (5.50, 69, 0.40, 0.48, 0.16),
        (5.75, 65, 0.38, 0.44, -0.10), (6.25, 64, 0.45, 0.52, 0.14),
        (6.75, 62, 0.45, 0.48, -0.16), (7.25, 69, 0.42, 0.50, 0.18),
        (7.50, 65, 0.40, 0.46, -0.12), (7.75, 64, 0.40, 0.44, 0.10),
        (8.50, 69, 0.45, 0.52, 0.18),  (8.75, 65, 0.40, 0.46, -0.14),
        (9.00, 64, 0.45, 0.50, 0.12),  (9.25, 60, 0.42, 0.45, -0.18),
        (10.25, 67, 0.42, 0.50, 0.16), (10.50, 64, 0.40, 0.46, -0.12),
        (10.75, 62, 0.40, 0.44, 0.10), (11.25, 67, 0.42, 0.48, 0.16),
        (11.50, 64, 0.42, 0.46, -0.12), (11.75, 69, 0.45, 0.44, 0.18),
    ]
    for t_m, m, d, v, p in s02_marimba:
        add_marimba(t_m, m, d, vel=v, pan=p)

    # -----------------------------------------------------------------------
    # S03 Math / MQ (12.0 - 22.0 s): Crystal legato -> tear breath -> discrete F2
    # -----------------------------------------------------------------------
    # Part A (12.0 - 16.45 s): continuous real-number crystal slope
    add_cello(12.00, 45, 2.35, level=0.66, att=0.35, rel=0.45)  # A2
    add_cello(14.15, 41, 2.25, level=0.62, att=0.35, rel=0.38)  # F2 (lifts for 16.60s tear!)

    s03a_piano = [
        (12.00, 57, 2.2, 0.48), (12.04, 64, 2.1, 0.46), (12.75, 69, 1.8, 0.44),
        (13.50, 76, 1.6, 0.38), (14.25, 65, 1.9, 0.48), (14.30, 60, 1.8, 0.44),
        (15.00, 64, 1.25, 0.42), (15.75, 62, 0.85, 0.36),
    ]
    for t_p, m, d, v in s03a_piano:
        add_piano(t_p, m, d, vel=v)

    # Brief musical breath 16.45 - 17.25 s so physical paper tear (16.60 s) shines!
    # Part B (17.35 - 22.0 s): discrete F2 mosaic (crisp staccato marimba)
    add_cello(17.45, 43, 2.55, level=0.68, att=0.35, rel=0.45)  # G2
    add_cello(19.80, 45, 2.35, level=0.70, att=0.35, rel=0.45)  # A2

    s03b_marimba = [
        (17.35, 62, 0.35, 0.50, -0.20), (17.62, 65, 0.32, 0.46, 0.16),
        (18.25, 67, 0.36, 0.54, -0.18), (18.50, 69, 0.34, 0.50, 0.20),
        (18.75, 62, 0.35, 0.48, -0.16), (19.00, 72, 0.38, 0.52, 0.22),
        (19.25, 69, 0.35, 0.48, -0.14), (19.50, 67, 0.36, 0.46, 0.14),
        (20.00, 69, 0.38, 0.54, 0.18),  (20.25, 64, 0.35, 0.48, -0.18),
        (20.50, 67, 0.35, 0.50, 0.14),  (20.75, 69, 0.36, 0.52, -0.12),
        (21.00, 72, 0.40, 0.50, 0.20),  (21.25, 69, 0.36, 0.46, -0.16),
        (21.50, 64, 0.42, 0.48, 0.12),  (21.75, 67, 0.38, 0.44, -0.14),
    ]
    for t_m, m, d, v, p in s03b_marimba:
        add_marimba(t_m, m, d, vel=v, pan=p)
    add_piano(18.25, 55, 1.8, vel=0.46)  # G3
    add_piano(20.00, 57, 2.0, vel=0.48)  # A3

    # -----------------------------------------------------------------------
    # S04 Architecture / VOLEitH (22.0 - 34.0 s): Interlocking correlation
    # -----------------------------------------------------------------------
    add_cello(22.00, 38, 3.25, level=0.72, att=0.30, rel=0.45)  # D2
    add_cello(25.00, 43, 3.25, level=0.70, att=0.35, rel=0.45)  # G2
    add_cello(28.00, 45, 3.55, level=0.72, att=0.35, rel=0.40)  # A2
    add_cello(31.50, 38, 2.65, level=0.74, att=0.22, rel=0.45)  # D2 (soundness lock!)

    # Interlocking two-voice marimba (left) + felt piano (right) correlation
    vole_bars = [
        # (start_s, bass_midi, marimba_seq, piano_seq)
        (22.0, 50, [62, 65, 69, 64, 62, 69], [57, 64, 62, 65, 57, 64]),
        (25.0, 55, [62, 67, 69, 64, 67, 62], [55, 62, 67, 64, 55, 62]),
        (28.0, 57, [64, 67, 69, 72, 69, 67], [57, 64, 67, 64, 57, 69]),
    ]
    for bar_s, bass_m, m_seq, p_seq in vole_bars:
        add_piano(bar_s, bass_m, 2.8, vel=0.52, pan=-0.12)
        for i in range(6):
            tm = bar_s + i * 0.50
            tp = tm + 0.25
            # Leave delicate acoustic air right on 27.30s fountain-pen glide
            atten = 0.65 if 27.15 <= tm <= 28.05 else 1.0
            add_marimba(tm, m_seq[i], 0.42, vel=0.50 * atten, pan=-0.22)
            if tp < 31.35:
                atten_p = 0.65 if 27.15 <= tp <= 28.05 else 1.0
                add_piano(tp, p_seq[i], 0.62, vel=0.44 * atten_p, pan=0.22)

    # 31.50 - 34.0 s: 134.4-BIT SOUNDNESS open harmonic cadence
    for idx, m in enumerate([50, 57, 64, 69]):
        add_piano(31.50 + idx * 0.02, m, 2.45, vel=0.54 - idx * 0.04)
    add_marimba(32.50, 64, 0.85, vel=0.42, pan=-0.14)
    add_marimba(33.25, 69, 0.75, vel=0.38, pan=0.14)

    # -----------------------------------------------------------------------
    # S05 Lean 4 Proofs (34.0 - 43.0 s): Calm scholarly precision
    # -----------------------------------------------------------------------
    add_cello(34.00, 41, 2.25, level=0.54, att=0.42, rel=0.45)  # F2
    add_cello(36.00, 43, 2.25, level=0.54, att=0.42, rel=0.45)  # G2
    add_cello(38.00, 45, 1.80, level=0.52, att=0.38, rel=0.40)  # A2
    add_cello(39.60, 38, 3.45, level=0.58, att=0.32, rel=0.45)  # D2 (wax seal bloom)

    # Spacious chamber-music felt-piano chords (minimal rhythmic density)
    s05_chords = [
        (34.05, [53, 60, 64, 69], 2.15, 0.43),  # Fmaj7
        (36.05, [55, 62, 64, 71], 2.15, 0.41),  # G6
        (38.05, [57, 64, 67], 1.75, 0.40),      # Am7
        (39.65, [50, 57, 64, 65], 3.20, 0.46),  # Dm9 (verdigris seal)
    ]
    for t_c, notes, dur, vel in s05_chords:
        for idx, m in enumerate(notes):
            add_piano(t_c + idx * 0.032, m, dur, vel=vel * (0.94**idx), reverb=0.35)

    # Subtle scholarly marimba punctuation between index tabs
    add_marimba(35.35, 69, 0.65, vel=0.36, pan=0.16)
    add_marimba(37.00, 71, 0.65, vel=0.34, pan=-0.16)
    add_marimba(41.20, 64, 0.85, vel=0.36, pan=0.12)
    add_marimba(42.10, 62, 0.80, vel=0.34, pan=-0.12)

    # -----------------------------------------------------------------------
    # S06 Hardening & Science (43.0 - 52.0 s): Darker subtle low-register focus
    # -----------------------------------------------------------------------
    add_cello(43.08, 38, 2.35, level=0.70, att=0.28, rel=0.35)  # D2 (dark charcoal focus)
    add_cello(45.50, 36, 2.75, level=0.70, att=0.35, rel=0.45)  # C2 (grounded barrier lock)
    add_cello(48.00, 43, 2.25, level=0.68, att=0.35, rel=0.45)  # G2 (honest science)
    add_cello(50.00, 45, 1.92, level=0.66, att=0.32, rel=0.35)  # A2 (lift to major S07)

    # Low-register damped felt-piano ostinato (quiet, focused, serious)
    s06_low_piano = [
        (43.12, 50, 1.10, 0.50, -0.18), (43.62, 45, 0.95, 0.44, -0.22),
        (44.12, 50, 0.95, 0.46, -0.16), (44.62, 53, 0.72, 0.44, -0.10),
        # Brief 45.25 - 45.55 s breathing gap for metallic barrier drop!
        (45.65, 48, 1.50, 0.52, -0.20), (45.70, 55, 1.45, 0.46, -0.06),
        (46.25, 62, 1.10, 0.42, 0.08),  (47.00, 55, 1.25, 0.46, -0.08),
        (47.50, 60, 1.00, 0.44, 0.06),  (48.05, 55, 1.95, 0.50, -0.14),
        (48.10, 62, 1.90, 0.46, 0.06),  (48.75, 65, 1.30, 0.44, 0.14),
        (49.50, 62, 1.10, 0.42, 0.04),  (50.05, 57, 1.85, 0.50, -0.10),
        (50.10, 64, 1.80, 0.46, 0.08),  (50.75, 67, 1.20, 0.44, 0.16),
        (51.30, 64, 0.75, 0.40, 0.10),
    ]
    for t_p, m, d, v, p in s06_low_piano:
        add_piano(t_p, m, d, vel=v, pan=p, reverb=0.26)

    # Restrained low wooden marimba ticks in S06
    for t_m, m, p in [(46.0, 55, -0.18), (47.25, 60, 0.16), (48.50, 62, -0.16), (49.75, 64, 0.18)]:
        add_marimba(t_m, m, 0.50, vel=0.40, pan=p, reverb=0.22)

    # -----------------------------------------------------------------------
    # S07 Live Proof & CTA (52.0 - 60.0 s): Warm open D MAJOR 9th resolution!
    # -----------------------------------------------------------------------
    # Warm open fifth cello/bass foundation (D2 + gentle A2 harmonic)
    add_cello(52.12, 38, 7.62, level=0.76, att=0.45, rel=1.35, pan=-0.04, reverb=0.30)  # D2
    add_cello(55.40, 45, 4.35, level=0.48, att=0.75, rel=1.25, pan=0.06, reverb=0.34)   # A2

    # Bright, open Dmaj9 arpeggio (F#4 = MIDI 66 lifts minor into warm daylight!)
    s07_notes = [
        (52.45, 50, 3.2, 0.52, -0.18),  # D3
        (52.85, 57, 2.9, 0.48, -0.06),  # A3
        (53.25, 64, 2.7, 0.48, 0.08),   # E4 (9th)
        (54.15, 66, 2.6, 0.52, 0.16),   # F#4 (warm major 3rd!)
        (54.75, 69, 2.5, 0.48, 0.20),   # A4
        (55.35, 74, 2.6, 0.44, 0.24),   # D5
    ]
    for t_p, m, d, v, p in s07_notes:
        add_piano(t_p, m, d, vel=v, pan=p, reverb=0.36)

    # Soft marimba warmth reinforcing Dmaj9
    add_marimba(52.95, 66, 0.75, vel=0.44, pan=-0.16, reverb=0.30)  # F#4
    add_marimba(54.45, 64, 0.75, vel=0.42, pan=0.16, reverb=0.30)   # E4
    add_marimba(55.65, 69, 0.90, vel=0.40, pan=-0.14, reverb=0.32)  # A4

    # Final resolving open D major 9th chord bed bloom at 56.30 s (tail to 59.85 s)
    final_dmaj9 = [
        (56.30, 50, 3.55, 0.58, -0.22),  # D3
        (56.33, 57, 3.52, 0.54, -0.12),  # A3
        (56.36, 64, 3.49, 0.52, -0.02),  # E4
        (56.39, 66, 3.46, 0.54, 0.08),   # F#4
        (56.42, 69, 3.43, 0.48, 0.16),   # A4
        (56.45, 74, 3.40, 0.42, 0.22),   # D5
        (56.48, 76, 3.37, 0.36, 0.26),   # E5
    ]
    for t_p, m, d, v, p in final_dmaj9:
        add_piano(t_p, m, d, vel=v, pan=p, reverb=0.40)

    # Combine dry + lush wooden room reverb
    wet = apply_stereo_reverb(wet_send, room_ir)
    bed = dry + 0.52 * wet

    # Gentle editorial warmth EQ (keeps bed airy and non-fatiguing)
    bed = apply_high_shelf_tilt(bed, pivot_hz=2600.0, high_db=-1.2)
    return bed


# ---------------------------------------------------------------------------
# Tactile Physical-Modeling Foley SFX Synthesizers
# ---------------------------------------------------------------------------


def sfx_paper_folio_slide(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """0.05 s: Warm cotton-paper folio slide (600-2800 Hz pink friction swell)."""
    dur = 0.44 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    u = t / dur

    noise = pink_noise(n, rng)
    # Cotton-fiber mid-high friction + gentle low paper-sheet rustle
    f_curve = (720.0 + 1750.0 * np.sin(math.pi * (u**0.82))) * brightness
    friction = swept_bandpass_filter(noise, f_curve, q=1.5, n_bands=10)
    body = minimum_phase_filter(
        pink_noise(n, rng), low_hz=240.0, high_hz=680.0 * brightness, order=2
    )
    # Smooth friction swell with subtle tactile settling brush
    env = (np.sin(math.pi * (u**0.72)) ** 1.35) * anti_click_env(n, 0.008, 0.045)
    mono = (0.78 * friction + 0.26 * body) * env * 0.52
    return pan_stereo_dynamic(mono, np.linspace(-0.24, 0.14, n))


def sfx_ceramic_fracture_tap(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """0.65 s: Dry ceramic/glass fracture tap (S01 RSA obelisk crack)."""
    dur = 0.24 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE

    # High-Q inharmonic ceramic/mineral modal partials
    modes = [
        (1840.0, 0.55, 0.022),
        (2760.0, 0.85, 0.019),
        (3940.0, 0.70, 0.015),
        (5420.0, 0.48, 0.011),
        (7180.0, 0.26, 0.008),
    ]
    sig = np.zeros(n, dtype=np.float64)
    for freq, amp, tau in modes:
        f = min(freq * brightness, 0.44 * SAMPLE_RATE)
        sig += amp * np.exp(-t / (tau * decay_scale)) * np.sin(
            2.0 * math.pi * f * t + rng.uniform(0.0, 2.0 * math.pi)
        )

    # Crisp 3 ms stone/glass micro-impact impulse
    imp_n = min(n, int(0.018 * SAMPLE_RATE))
    it = np.arange(imp_n, dtype=np.float64) / SAMPLE_RATE
    imp = minimum_phase_filter(
        pink_noise(imp_n, rng), low_hz=1500.0, high_hz=min(9500.0, 8200.0 * brightness), order=2
    )
    sig[:imp_n] += imp * np.exp(-it / 0.0028) * 1.15

    # Two subtle hairline fracture micro-ticks trailing the initial crack
    for delay_s, amp_h, f_scale in [(0.032, 0.34, 1.12), (0.078, 0.19, 1.28)]:
        idx = int(round(delay_s * SAMPLE_RATE))
        sub_n = min(n - idx, int(0.025 * SAMPLE_RATE))
        if sub_n > 32:
            st = np.arange(sub_n, dtype=np.float64) / SAMPLE_RATE
            tick = (
                np.sin(2.0 * math.pi * min(3400.0 * f_scale * brightness, 18000.0) * st)
                * np.exp(-st / 0.004)
                + 0.45
                * minimum_phase_filter(
                    pink_noise(sub_n, rng), low_hz=2200.0, high_hz=7800.0, order=2
                )
                * np.exp(-st / 0.003)
            )
            sig[idx : idx + sub_n] += tick * amp_h

    sig *= anti_click_env(n, attack_s=0.002, release_s=0.025) * 0.42
    return pan_stereo(sig, -0.12)


def sfx_letterpress_thud(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """5.00 s: Warm wooden letterpress stamp thud (85 Hz body + woody knock)."""
    dur = 0.28 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE

    # Low 85 Hz press platen body with rapid impact pitch-drop (122 -> 82 Hz)
    f_body = 82.0 + 40.0 * np.exp(-t / 0.014)
    phase = 2.0 * math.pi * np.cumsum(f_body) / SAMPLE_RATE
    body = np.sin(phase) * np.exp(-t / (0.068 * decay_scale))

    # Damped hardwood press block cavity modes
    wood = (
        0.52 * np.sin(2.0 * math.pi * 208.0 * t) * np.exp(-t / (0.024 * decay_scale))
        + 0.34 * np.sin(2.0 * math.pi * 435.0 * brightness * t) * np.exp(-t / 0.015)
        + 0.16 * np.sin(2.0 * math.pi * 880.0 * brightness * t) * np.exp(-t / 0.008)
    )

    # Heavy cotton-paper press contact transient
    press_n = min(n, int(0.038 * SAMPLE_RATE))
    pt = np.arange(press_n, dtype=np.float64) / SAMPLE_RATE
    contact = minimum_phase_filter(
        pink_noise(press_n, rng), low_hz=450.0, high_hz=2300.0 * brightness, order=2
    )
    wood[:press_n] += contact * np.exp(-pt / 0.0075) * 0.48

    mono = (0.95 * body + 0.58 * wood) * anti_click_env(n, 0.0025, 0.030) * 0.62
    return pan_stereo(mono, 0.0)


def sfx_mechanical_click(
    rng: np.random.Generator,
    pitch_scale: float = 1.0,
    pan: float = 0.0,
    decay_scale: float = 1.0,
    brightness: float = 1.0,
) -> np.ndarray:
    """5.95 / 7.05 / 8.20 s: Delicate precision mechanical registration click."""
    dur = 0.095 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE

    modes = [
        (345.0 * pitch_scale, 0.48, 0.014),
        (1420.0 * pitch_scale * brightness, 0.72, 0.0085),
        (2780.0 * pitch_scale * brightness, 0.65, 0.0065),
        (4920.0 * pitch_scale * brightness, 0.32, 0.0045),
    ]
    sig = np.zeros(n, dtype=np.float64)
    for freq, amp, tau in modes:
        if freq < 0.44 * SAMPLE_RATE:
            sig += amp * np.exp(-t / (tau * decay_scale)) * np.sin(2.0 * math.pi * freq * t)

    imp_n = min(n, int(0.012 * SAMPLE_RATE))
    it = np.arange(imp_n, dtype=np.float64) / SAMPLE_RATE
    imp = minimum_phase_filter(
        pink_noise(imp_n, rng), low_hz=1200.0, high_hz=5800.0 * brightness, order=2
    )
    sig[:imp_n] += imp * np.exp(-it / 0.0022) * 0.55

    sig *= anti_click_env(n, 0.002, 0.015) * 0.42
    return pan_stereo(sig, pan)


def sfx_cardstock_slide(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """9.55 s: Soft heavier cardstock slide (Ed25519 + Polaron hybrid ribbon)."""
    dur = 0.36 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    u = t / dur

    f_curve = (540.0 + 1380.0 * np.sin(math.pi * (u**0.78))) * brightness
    slide = swept_bandpass_filter(pink_noise(n, rng), f_curve, q=1.7, n_bands=10)
    env = (np.sin(math.pi * (u**0.75)) ** 1.2) * anti_click_env(n, 0.008, 0.035)
    mono = slide * env * 0.44

    # Soft cardstock seat tap near end of slide
    tap_idx = int(round(0.25 * decay_scale * SAMPLE_RATE))
    tap_n = min(n - tap_idx, int(0.030 * SAMPLE_RATE))
    if tap_n > 32:
        tt = np.arange(tap_n, dtype=np.float64) / SAMPLE_RATE
        tap = 0.22 * np.sin(2.0 * math.pi * 240.0 * tt) * np.exp(-tt / 0.008)
        mono[tap_idx : tap_idx + tap_n] += tap * anti_click_env(tap_n, 0.002, 0.006)

    return pan_stereo_dynamic(mono, np.linspace(-0.20, 0.22, n))


def sfx_crystal_ping(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """12.50 s: Delicate crystalline brass-polaron harmonic ping."""
    dur = 1.15 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    f0 = 659.25  # E5 (matches D Dorian / A harmonic palette)

    # Glass/crystal chime partials (harmonic + subtle crystalline plate overtone)
    partials = [
        (1.000, 1.00, 0.42),
        (2.000, 0.36 * brightness, 0.24),
        (2.756, 0.18 * brightness, 0.14),
        (4.000, 0.11 * brightness, 0.08),
        (5.404, 0.06 * brightness, 0.04),
    ]
    sig = np.zeros(n, dtype=np.float64)
    for ratio, amp, tau in partials:
        f = f0 * ratio
        if f < 0.44 * SAMPLE_RATE:
            sig += amp * np.exp(-t / (tau * decay_scale)) * np.sin(2.0 * math.pi * f * t)

    # Delicate glass-bead contact micro-click
    imp_n = min(n, int(0.010 * SAMPLE_RATE))
    it = np.arange(imp_n, dtype=np.float64) / SAMPLE_RATE
    imp = minimum_phase_filter(pink_noise(imp_n, rng), low_hz=2600.0, high_hz=8500.0, order=2)
    sig[:imp_n] += imp * np.exp(-it / 0.0018) * 0.22

    sig *= anti_click_env(n, 0.0025, 0.12) * 0.32
    return pan_stereo(sig, -0.10)


def sfx_rubber_ink_stamp(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """15.25 s: Dry red rubber ink-stamp thump (BROKEN OVER R)."""
    dur = 0.22 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE

    # Cushioned rubber stamp body (108 -> 66 Hz) + wooden stamp handle knock
    f_rub = 66.0 + 42.0 * np.exp(-t / 0.011)
    rub = np.sin(2.0 * math.pi * np.cumsum(f_rub) / SAMPLE_RATE) * np.exp(-t / (0.042 * decay_scale))
    handle = (
        0.48 * np.sin(2.0 * math.pi * 385.0 * t) * np.exp(-t / 0.016)
        + 0.26 * np.sin(2.0 * math.pi * 760.0 * brightness * t) * np.exp(-t / 0.009)
    )
    impact_n = min(n, int(0.025 * SAMPLE_RATE))
    it = np.arange(impact_n, dtype=np.float64) / SAMPLE_RATE
    impact = minimum_phase_filter(
        pink_noise(impact_n, rng), low_hz=400.0, high_hz=1900.0 * brightness, order=2
    )
    mono = 0.85 * rub + 0.45 * handle
    mono[:impact_n] += impact * np.exp(-it / 0.006) * 0.42

    # Authentic wet-ink rubber lift suction micro-puff at +48 ms
    lift_idx = int(round(0.048 * SAMPLE_RATE))
    lift_n = min(n - lift_idx, int(0.032 * SAMPLE_RATE))
    if lift_n > 32:
        lt = np.arange(lift_n, dtype=np.float64) / SAMPLE_RATE
        lift = minimum_phase_filter(
            pink_noise(lift_n, rng), low_hz=950.0, high_hz=2600.0 * brightness, order=2
        )
        lift_env = np.sin(math.pi * (lt / (lift_n / SAMPLE_RATE))) ** 1.4
        mono[lift_idx : lift_idx + lift_n] += lift * lift_env * 0.22

    mono *= anti_click_env(n, 0.0025, 0.025) * 0.56
    return pan_stereo(mono, 0.16)


def sfx_physical_paper_tear(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """16.60 s: Authentic 0.55 s physical cardstock tear.

    Combines:
      - Bandpass-swept pink noise (1200 -> 4500 Hz) with organic fiber flutter
      - 58 clustered micro-fiber cellulose fracture snaps
      - Low-mid cardstock sheet separation body resonance
      - Diagonal stereo motion (-0.34 -> +0.34)
    """
    dur = 0.55 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    u = t / dur

    # 1. Swept pink noise tearing continuum (1200 -> 4500 Hz)
    base_noise = pink_noise(n, rng)
    # Rapid irregular roughness modulation (40-85 Hz organic fiber jitter)
    flutter = minimum_phase_filter(pink_noise(n, rng), low_hz=28.0, high_hz=95.0, order=2)
    flutter_mod = np.clip(1.0 + 0.52 * flutter, 0.30, 1.85)

    # Pitch climbs as tear accelerates across the sheet, with subtle organic wobble
    wobble = 1.0 + 0.08 * np.sin(2.0 * math.pi * 11.5 * t)
    f_sweep = (1220.0 + 3180.0 * (u**1.15)) * wobble * brightness
    tear_bed = swept_bandpass_filter(base_noise, f_sweep, q=1.65, n_bands=14) * flutter_mod

    # Envelope: initial nick -> accelerating rip -> clean finish flick
    rip_env = (
        0.55 * np.exp(-((u - 0.06) / 0.055) ** 2)
        + 1.00 * np.exp(-((u - 0.48) / 0.34) ** 2)
        + 0.42 * np.exp(-((u - 0.88) / 0.09) ** 2)
    )
    rip_env = np.clip(rip_env, 0.0, 1.15) * anti_click_env(n, 0.004, 0.028)

    # 2. Dense sequence of micro-fiber cellulose fracture snaps
    snaps = np.zeros(n, dtype=np.float64)
    # Slightly denser in the middle of the rip
    snap_positions = np.sort(rng.beta(1.35, 1.25, size=62))
    for sp in snap_positions:
        idx = int(round(sp * (n - 180)))
        snap_len = int(round(rng.uniform(0.0018, 0.0048) * SAMPLE_RATE))
        snap_len = min(snap_len, n - idx)
        if snap_len < 32:
            continue
        st = np.arange(snap_len, dtype=np.float64) / SAMPLE_RATE
        burst = pink_noise(snap_len, rng)
        fc_lo = rng.uniform(1400.0, 2600.0) * brightness
        fc_hi = min(0.45 * SAMPLE_RATE, fc_lo * rng.uniform(2.0, 2.8))
        burst = minimum_phase_filter(burst, low_hz=fc_lo, high_hz=fc_hi, order=2)
        burst_env = np.exp(-st / rng.uniform(0.0007, 0.0019)) * anti_click_env(
            snap_len, 0.0004, 0.001
        )
        amp = rng.uniform(0.35, 1.05) * (0.55 + 0.65 * math.sin(math.pi * sp))
        snaps[idx : idx + snap_len] += burst * burst_env * amp

    # 3. Low-mid cardstock body flutter as sheets separate
    card_body = minimum_phase_filter(
        pink_noise(n, rng), low_hz=260.0, high_hz=740.0 * brightness, order=2
    ) * (rip_env * 0.28)

    mono = (0.72 * tear_bed * rip_env + 0.56 * snaps + card_body) * anti_click_env(n, 0.003, 0.025)
    mono *= 0.48
    return pan_stereo_dynamic(mono, np.linspace(-0.34, 0.34, n))


def sfx_ceramic_tile_click(
    rng: np.random.Generator,
    pitch_scale: float = 1.0,
    pan: float = 0.0,
    decay_scale: float = 1.0,
    brightness: float = 1.0,
) -> np.ndarray:
    """17.50 / 17.75 / 18.00 s: Soft discrete ceramic tile clack (Pauli F_2 mosaic)."""
    dur = 0.11 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE

    modes = [
        (290.0 * pitch_scale, 0.32, 0.015),  # table settle
        (1640.0 * pitch_scale * brightness, 0.80, 0.014),
        (2890.0 * pitch_scale * brightness, 0.66, 0.010),
        (4620.0 * pitch_scale * brightness, 0.36, 0.007),
    ]
    sig = np.zeros(n, dtype=np.float64)
    for freq, amp, tau in modes:
        if freq < 0.44 * SAMPLE_RATE:
            sig += amp * np.exp(-t / (tau * decay_scale)) * np.sin(2.0 * math.pi * freq * t)

    imp_n = min(n, int(0.010 * SAMPLE_RATE))
    it = np.arange(imp_n, dtype=np.float64) / SAMPLE_RATE
    imp = minimum_phase_filter(
        pink_noise(imp_n, rng), low_hz=1500.0, high_hz=6400.0 * brightness, order=2
    )
    sig[:imp_n] += imp * np.exp(-it / 0.002) * 0.44

    sig *= anti_click_env(n, 0.002, 0.016) * 0.36
    return pan_stereo(sig, pan)


def sfx_wooden_tick_cascade(
    rng: np.random.Generator,
    n_ticks: int = 6,
    base_pitch: float = 1.0,
    pan_start: float = -0.25,
    pan_end: float = 0.0,
    decay_scale: float = 1.0,
    brightness: float = 1.0,
) -> np.ndarray:
    """22.35 / 22.65 / 22.95 s: Fanned wooden abacus/tally tick mini-cascade."""
    spacing_s = 0.036
    dur = n_ticks * spacing_s + 0.12 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    out = np.zeros((2, n), dtype=np.float64)

    for i in range(n_ticks):
        t_off = i * spacing_s + rng.uniform(-0.002, 0.002)
        p_scale = base_pitch * (1.0 + 0.045 * i)
        tick_dur = 0.065 * decay_scale
        tn = int(round(tick_dur * SAMPLE_RATE))
        tt = np.arange(tn, dtype=np.float64) / SAMPLE_RATE

        # Warm rosewood / maple block resonant modes
        sig = (
            0.78 * np.sin(2.0 * math.pi * (680.0 * p_scale) * tt) * np.exp(-tt / 0.009)
            + 0.56
            * np.sin(2.0 * math.pi * (1420.0 * p_scale * brightness) * tt)
            * np.exp(-tt / 0.006)
            + 0.24
            * np.sin(2.0 * math.pi * (2850.0 * p_scale * brightness) * tt)
            * np.exp(-tt / 0.0035)
        )
        sig *= anti_click_env(tn, 0.002, 0.010) * (0.28 if i == 0 else 0.19)
        pan_i = pan_start + (pan_end - pan_start) * (i / max(n_ticks - 1, 1))
        place_stereo(out, pan_stereo(sig, pan_i), max(0.0, t_off))

    return out


def sfx_fountain_pen_glide(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """27.30 s: Subtle fountain-pen nib ink glide on textured cotton paper."""
    dur = 0.78 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    u = t / dur

    # Calligraphic 3-stroke envelope as the collapse equation draws
    strokes = (
        0.92 * np.exp(-((u - 0.18) / 0.14) ** 2)
        + 1.00 * np.exp(-((u - 0.52) / 0.16) ** 2)
        + 0.78 * np.exp(-((u - 0.82) / 0.12) ** 2)
    )
    f_curve = (2300.0 + 1450.0 * np.sin(2.0 * math.pi * 1.9 * u) ** 2) * brightness
    nib = swept_bandpass_filter(pink_noise(n, rng), f_curve, q=2.1, n_bands=10)
    paper_drag = minimum_phase_filter(
        pink_noise(n, rng), low_hz=720.0, high_hz=1550.0 * brightness, order=2
    )
    # Subtle micro-tooth of cotton rag paper
    grain = 0.85 + 0.25 * np.sin(2.0 * math.pi * 38.0 * t + 1.5 * np.sin(2.0 * math.pi * 6.0 * t))
    mono = (0.76 * nib + 0.24 * paper_drag) * strokes * grain * anti_click_env(n, 0.012, 0.040)
    mono *= 0.26
    return pan_stereo_dynamic(mono, np.linspace(-0.20, 0.24, n))


def sfx_harmonic_lock_chord(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """31.50 s: Pure harmonic fifth glass/marimba lock chord (134.4-BIT SOUNDNESS)."""
    dur = 1.75 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    out = np.zeros((2, n), dtype=np.float64)

    # Pure open fifth stack: D4, A4, D5, A5 (marimba warmth + glass sustain)
    tones = [
        (62, 0.000, 0.65, -0.18),  # D4
        (69, 0.016, 0.62, 0.16),   # A4
        (74, 0.032, 0.52, -0.08),  # D5
        (81, 0.048, 0.34, 0.10),   # A5 (crystalline harmonic)
    ]
    for midi, delay_s, vel, pan in tones:
        m_note = synth_marimba_note(midi, dur - delay_s, velocity=vel, rng=rng)
        # Blend in pure glass harmonic shimmer
        f0 = midi_to_hz(midi)
        gn = m_note.shape[0]
        gt = np.arange(gn, dtype=np.float64) / SAMPLE_RATE
        glass = (
            0.14
            * vel
            * np.exp(-gt / (0.62 * decay_scale))
            * np.sin(2.0 * math.pi * f0 * gt)
            + 0.05
            * vel
            * brightness
            * np.exp(-gt / (0.34 * decay_scale))
            * np.sin(2.0 * math.pi * (2.0 * f0) * gt)
        ) * anti_click_env(gn, 0.006, 0.18)
        place_stereo(out, pan_stereo(m_note * 0.85 + glass, pan), delay_s)

    # Crisp subtle precision detent click right at t=0
    lock_click = sfx_mechanical_click(rng, pitch_scale=1.12, pan=0.0, decay_scale=0.8)
    place_stereo(out, lock_click, 0.0, gain=0.45)
    return out


def sfx_index_tab_snap(
    rng: np.random.Generator,
    pitch_scale: float = 1.0,
    pan: float = 0.0,
    decay_scale: float = 1.0,
    brightness: float = 1.0,
) -> np.ndarray:
    """34.70 / 36.15 / 37.60 s: Crisp archival manila index-tab snap."""
    dur = 0.15 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE

    # Brief cardstock bend (0..22 ms) before crisp snap release at 22 ms
    bend_n = min(n, int(0.026 * SAMPLE_RATE))
    bt = np.arange(bend_n, dtype=np.float64) / SAMPLE_RATE
    bend = minimum_phase_filter(
        pink_noise(bend_n, rng), low_hz=750.0, high_hz=2400.0 * brightness, order=2
    )
    bend *= (bt / (bend_n / SAMPLE_RATE)) ** 1.4 * 0.24

    snap_idx = int(0.020 * SAMPLE_RATE)
    sn = n - snap_idx
    st = np.arange(sn, dtype=np.float64) / SAMPLE_RATE
    card_pop = (
        0.72 * np.sin(2.0 * math.pi * (310.0 * pitch_scale) * st) * np.exp(-st / 0.015)
        + 0.42
        * np.sin(2.0 * math.pi * (920.0 * pitch_scale * brightness) * st)
        * np.exp(-st / 0.009)
    )
    edge_snap = minimum_phase_filter(
        pink_noise(sn, rng), low_hz=1600.0, high_hz=5200.0 * brightness, order=2
    ) * np.exp(-st / 0.0055)

    mono = np.zeros(n, dtype=np.float64)
    mono[:bend_n] += bend
    mono[snap_idx:] += (card_pop * 0.58 + edge_snap * 0.68) * anti_click_env(sn, 0.002, 0.018)
    mono *= anti_click_env(n, 0.002, 0.018) * 0.46
    return pan_stereo(mono, pan)


def sfx_wax_seal_and_chime(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """39.60 s: Verdigris archival wax-seal thump + warm verification chime."""
    dur = 1.65 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    out = np.zeros((2, n), dtype=np.float64)

    # 1. Heavy brass seal pressing into warm wax
    thump_n = min(n, int(0.24 * SAMPLE_RATE))
    tt = np.arange(thump_n, dtype=np.float64) / SAMPLE_RATE
    f_wax = 62.0 + 38.0 * np.exp(-tt / 0.016)
    wax_thud = np.sin(2.0 * math.pi * np.cumsum(f_wax) / SAMPLE_RATE) * np.exp(-tt / 0.058)
    brass_body = 0.34 * np.sin(2.0 * math.pi * 515.0 * tt) * np.exp(-tt / 0.022)
    squish = minimum_phase_filter(
        pink_noise(thump_n, rng), low_hz=320.0, high_hz=1350.0, order=2
    ) * np.exp(-tt / 0.014) * 0.30
    seal = (0.88 * wax_thud + brass_body + squish) * anti_click_env(thump_n, 0.0025, 0.025) * 0.56
    place_stereo(out, pan_stereo(seal, 0.0), 0.0)

    # 2. Warm verification chime (+90 ms: A4 -> D5 celesta/marimba harmonic pair)
    for delay_s, midi, pan in [(0.090, 69, -0.10), (0.205, 74, 0.12)]:
        cn = int(round(1.25 * decay_scale * SAMPLE_RATE))
        ct = np.arange(cn, dtype=np.float64) / SAMPLE_RATE
        f0 = midi_to_hz(midi)
        chime = (
            1.00 * np.exp(-ct / (0.44 * decay_scale)) * np.sin(2.0 * math.pi * f0 * ct)
            + 0.28
            * brightness
            * np.exp(-ct / (0.20 * decay_scale))
            * np.sin(2.0 * math.pi * (2.0 * f0) * ct)
            + 0.09
            * brightness
            * np.exp(-ct / (0.09 * decay_scale))
            * np.sin(2.0 * math.pi * (3.0 * f0) * ct)
        ) * anti_click_env(cn, 0.004, 0.14) * 0.28
        place_stereo(out, pan_stereo(chime, pan), delay_s)

    return out


def sfx_paper_whip(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """43.00 s: Crisp subtle paper whip transitioning into S06 dark charcoal folio."""
    dur = 0.26 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    u = t / dur

    # Fast asymmetric page-turn air sweep
    env = ((u**0.65) * ((1.0 - u) ** 1.85)) * 4.4
    env = np.clip(env, 0.0, 1.1) * anti_click_env(n, 0.004, 0.025)
    f_curve = (420.0 + 2350.0 * np.exp(-((u - 0.30) / 0.26) ** 2)) * brightness
    whoosh = swept_bandpass_filter(pink_noise(n, rng), f_curve, q=1.35, n_bands=10)
    mono = whoosh * env * 0.48
    return pan_stereo_dynamic(mono, np.linspace(0.32, -0.32, n))


def sfx_subtle_warning_tap(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """44.10 s: Restrained muted double warning tap for S06 LLVM cmov alert."""
    dur = 0.24 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    out = np.zeros((2, n), dtype=np.float64)
    for idx, (delay_s, freq) in enumerate([(0.0, 520.0), (0.095, 490.0)]):
        tn = int(round(0.08 * SAMPLE_RATE))
        tt = np.arange(tn, dtype=np.float64) / SAMPLE_RATE
        tap = (
            0.75 * np.sin(2.0 * math.pi * freq * tt) * np.exp(-tt / 0.012)
            + 0.30
            * np.sin(2.0 * math.pi * (2.14 * freq * brightness) * tt)
            * np.exp(-tt / 0.007)
        ) * anti_click_env(tn, 0.0025, 0.012) * (0.20 if idx == 0 else 0.16)
        place_stereo(out, pan_stereo(tap, -0.08 if idx == 0 else 0.08), delay_s)
    return out


def sfx_metallic_barrier_drop(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """45.35 s: Muted precision metallic barrier drop (INLINE ASM BARRIER)."""
    dur = 0.32 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    mono = np.zeros(n, dtype=np.float64)

    # 1. Brief precision machined brass/steel slide (0..65 ms)
    slide_n = int(0.068 * SAMPLE_RATE)
    st = np.arange(slide_n, dtype=np.float64) / SAMPLE_RATE
    su = st / (slide_n / SAMPLE_RATE)
    slide = swept_bandpass_filter(
        pink_noise(slide_n, rng), (2600.0 - 1100.0 * su) * brightness, q=2.5, n_bands=8
    )
    mono[:slide_n] += slide * (su**0.8) * anti_click_env(slide_n, 0.004, 0.008) * 0.22

    # 2. Dead-solid damped metallic seat lock at +58 ms (muted, zero harsh clang)
    lock_idx = int(0.058 * SAMPLE_RATE)
    ln = n - lock_idx
    lt = np.arange(ln, dtype=np.float64) / SAMPLE_RATE
    f_stop = 96.0 + 48.0 * np.exp(-lt / 0.010)
    stop_thud = np.sin(2.0 * math.pi * np.cumsum(f_stop) / SAMPLE_RATE) * np.exp(-lt / 0.044)

    metal_modes = [
        (785.0 * brightness, 0.56, 0.036),
        (1495.0 * brightness, 0.44, 0.025),
        (2610.0 * brightness, 0.28, 0.016),
        (4180.0 * brightness, 0.12, 0.009),
    ]
    metal = np.zeros(ln, dtype=np.float64)
    for freq, amp, tau in metal_modes:
        if freq < 0.44 * SAMPLE_RATE:
            metal += amp * np.exp(-lt / (tau * decay_scale)) * np.sin(2.0 * math.pi * freq * lt)

    click_n = min(ln, int(0.015 * SAMPLE_RATE))
    ct = np.arange(click_n, dtype=np.float64) / SAMPLE_RATE
    click = minimum_phase_filter(
        pink_noise(click_n, rng), low_hz=1400.0, high_hz=4800.0 * brightness, order=2
    ) * np.exp(-ct / 0.0025)
    metal[:click_n] += click * 0.45

    lock = (0.90 * stop_thud + 0.54 * metal) * anti_click_env(ln, 0.002, 0.030) * 0.58
    mono[lock_idx:] += lock
    return pan_stereo(mono, 0.0)


def sfx_double_verification_chime(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """46.50 s: Clean double verification chime (0 LEAKS / 0 CONTEXTS)."""
    dur = 1.55 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    out = np.zeros((2, n), dtype=np.float64)

    # Crisp pure open-fifth pair: A4 (440 Hz) -> E5 (659.25 Hz)
    for delay_s, midi, pan in [(0.000, 69, -0.14), (0.135, 76, 0.14)]:
        cn = int(round((dur - delay_s) * SAMPLE_RATE))
        ct = np.arange(cn, dtype=np.float64) / SAMPLE_RATE
        f0 = midi_to_hz(midi)
        tone = (
            1.00 * np.exp(-ct / (0.40 * decay_scale)) * np.sin(2.0 * math.pi * f0 * ct)
            + 0.30
            * brightness
            * np.exp(-ct / (0.18 * decay_scale))
            * np.sin(2.0 * math.pi * (2.0 * f0) * ct)
            + 0.08
            * brightness
            * np.exp(-ct / (0.07 * decay_scale))
            * np.sin(2.0 * math.pi * (3.0 * f0) * ct)
        )
        # Tiny crystalline mallet touch
        mn = min(cn, int(0.008 * SAMPLE_RATE))
        mt = np.arange(mn, dtype=np.float64) / SAMPLE_RATE
        mallet = minimum_phase_filter(pink_noise(mn, rng), low_hz=2200.0, high_hz=6800.0, order=2)
        tone[:mn] += mallet * np.exp(-mt / 0.0018) * 0.16
        tone *= anti_click_env(cn, 0.0025, 0.14) * 0.30
        place_stereo(out, pan_stereo(tone, pan), delay_s)

    return out


def sfx_kraft_tape_peel(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """52.00 s: Tactile 0.45 s kraft masking-tape peel.

    Combines:
      - Dense high-mid adhesive stick-slip micro-crackles (2400-8500 Hz)
      - Smooth pitch-rising narrow-band peel tone (950 -> 2950 Hz)
      - Subtle kraft paper flexing body (380-820 Hz)
      - Clean stereo sweep (-0.30 -> +0.30)
    """
    dur = 0.45 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    u = t / dur

    # 1. Smooth pitch-rising adhesive pull resonance
    f_pull = (960.0 + 1980.0 * (u**1.08)) * brightness
    pull_noise = swept_bandpass_filter(pink_noise(n, rng), f_pull, q=2.6, n_bands=12)
    # Continuous stick-slip micro-tremolo (~55-95 Hz rising with peel speed)
    ss_phase = 2.0 * math.pi * np.cumsum(52.0 + 42.0 * u) / SAMPLE_RATE
    stick_slip = 0.78 + 0.22 * np.sin(ss_phase)
    pull_env = (np.sin(math.pi * (u**0.82)) ** 0.95) * anti_click_env(n, 0.006, 0.025)
    pull = pull_noise * stick_slip * pull_env

    # 2. High-mid adhesive micro-crackles (~48 stick-slip ticks across 0.45 s)
    crackles = np.zeros(n, dtype=np.float64)
    c_pos = np.sort(rng.uniform(0.02, 0.95, size=50))
    for cp in c_pos:
        idx = int(round(cp * (n - 140)))
        clen = int(round(rng.uniform(0.0010, 0.0026) * SAMPLE_RATE))
        clen = min(clen, n - idx)
        if clen < 24:
            continue
        ct = np.arange(clen, dtype=np.float64) / SAMPLE_RATE
        # Adhesive micro-pop: high-passed crisp tick
        tick = minimum_phase_filter(
            pink_noise(clen, rng),
            low_hz=2500.0 * brightness,
            high_hz=min(0.45 * SAMPLE_RATE, 8400.0 * brightness),
            order=2,
        )
        tick *= np.exp(-ct / rng.uniform(0.00045, 0.0011)) * anti_click_env(clen, 0.0003, 0.0007)
        amp = rng.uniform(0.28, 0.88) * (0.45 + 0.65 * math.sin(math.pi * cp))
        crackles[idx : idx + clen] += tick * amp

    # 3. Subtle kraft-paper backing bend
    backing = minimum_phase_filter(
        pink_noise(n, rng), low_hz=380.0, high_hz=860.0 * brightness, order=2
    ) * (pull_env * 0.26)

    # 4. Crisp adhesive lift-off release flick near end (u ~ 0.89)
    lift_idx = int(round(0.87 * n))
    ln = n - lift_idx
    if ln > 48:
        lt = np.arange(ln, dtype=np.float64) / SAMPLE_RATE
        lift = minimum_phase_filter(
            pink_noise(ln, rng), low_hz=1800.0, high_hz=5600.0 * brightness, order=2
        ) * np.exp(-lt / 0.009) * 0.34
        crackles[lift_idx:] += lift

    mono = (0.76 * pull + 0.52 * crackles + backing) * anti_click_env(n, 0.004, 0.022) * 0.46
    return pan_stereo_dynamic(mono, np.linspace(-0.30, 0.30, n))


def sfx_wax_pencil_circle(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """53.60 s: Subtle dry wax-pencil circle scratch (VALID highlight)."""
    dur = 0.50 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    t = np.arange(n, dtype=np.float64) / SAMPLE_RATE
    u = t / dur

    # Circular hand velocity modulates pitch & pressure gently around the loop
    loop_speed = 0.72 + 0.28 * np.sin(2.0 * math.pi * u - 0.5) ** 2
    f_curve = (1150.0 + 1450.0 * loop_speed) * brightness
    wax = swept_bandpass_filter(pink_noise(n, rng), f_curve, q=1.9, n_bands=10)
    # Matte paper wax-grain texture
    grain = 0.80 + 0.24 * minimum_phase_filter(pink_noise(n, rng), low_hz=18.0, high_hz=68.0, order=2)
    env = (np.sin(math.pi * (u**0.85)) ** 0.75) * loop_speed * anti_click_env(n, 0.010, 0.032)
    mono = wax * grain * env * 0.32
    pan_loop = 0.16 * np.sin(2.0 * math.pi * u)
    return pan_stereo_dynamic(mono, pan_loop)


def sfx_resolving_lockup_chord(
    rng: np.random.Generator, decay_scale: float = 1.0, brightness: float = 1.0
) -> np.ndarray:
    """56.30 s: Warm resolving acoustic marimba + felt-piano Dmaj9 lockup."""
    dur = 3.50 * decay_scale
    n = int(round(dur * SAMPLE_RATE))
    out = np.zeros((2, n), dtype=np.float64)

    # Gently rolled acoustic marimba + felt-piano D major 9th chord
    voicing = [
        (50, 0.000, 0.56, -0.22, "piano"),   # D3
        (57, 0.018, 0.54, -0.12, "marimba"), # A3
        (64, 0.036, 0.52, -0.02, "piano"),   # E4 (9th)
        (66, 0.054, 0.56, 0.08, "marimba"),  # F#4 (major 3rd)
        (69, 0.072, 0.48, 0.16, "piano"),    # A4
        (74, 0.090, 0.44, 0.22, "marimba"),  # D5
        (76, 0.108, 0.36, 0.26, "piano"),    # E5
    ]
    for midi, delay_s, vel, pan, inst in voicing:
        rem = max(0.5, dur - delay_s)
        if inst == "piano":
            sig = synth_felt_piano_note(midi, rem, velocity=vel * brightness, rng=rng)
        else:
            sig = synth_marimba_note(midi, rem, velocity=vel * brightness, rng=rng)
        place_stereo(out, pan_stereo(sig * 0.82, pan), delay_s)

    return out


# ---------------------------------------------------------------------------
# Foley Cue Manifest & Gemini SFX Tuning Hook
# ---------------------------------------------------------------------------


@dataclass
class SfxCueSpec:
    cue_id: str
    time_s: float
    scene: str
    description: str
    gain_db: float = 0.0
    pan_offset: float = 0.0
    decay_scale: float = 1.0
    brightness: float = 1.0
    reverb_send: float = 0.16
    gemini_prompt_note: str = ""


def default_sfx_specs() -> list[SfxCueSpec]:
    """Exact storyboard SFX schedule matching STORYBOARD.md & prompt spec."""
    return [
        SfxCueSpec("s01_folio_slide", 0.05, "S01_Hook", "Warm cotton-paper folio slide", gain_db=3.0, reverb_send=0.14),
        SfxCueSpec("s01_rsa_crack", 0.65, "S01_Hook", "Dry ceramic/glass fracture tap (RSA obelisk crack)", gain_db=-2.8, reverb_send=0.22),
        SfxCueSpec("s02_letterpress_thud", 5.00, "S02_Reveal", "Warm wooden letterpress stamp thud (POLARON reveal)", gain_db=0.8, reverb_send=0.16),
        SfxCueSpec("s02_metric_click_1", 5.95, "S02_Reveal", "Precision mechanical click (64 B plate)", gain_db=1.5, reverb_send=0.14),
        SfxCueSpec("s02_metric_click_2", 7.05, "S02_Reveal", "Precision mechanical click (3,955 B plate)", gain_db=1.5, reverb_send=0.14),
        SfxCueSpec("s02_metric_click_3", 8.20, "S02_Reveal", "Precision mechanical click (3.2 ms plate)", gain_db=1.5, reverb_send=0.14),
        SfxCueSpec("s02_cardstock_slide", 9.55, "S02_Reveal", "Soft cardstock slide (Ed25519 + Polaron hybrid ribbon)", gain_db=4.5, reverb_send=0.14),
        SfxCueSpec("s03_crystal_ping", 12.50, "S03_Math_MQ", "Delicate crystalline harmonic ping (polaron electron)", gain_db=3.5, reverb_send=0.30),
        SfxCueSpec("s03_red_ink_stamp", 15.25, "S03_Math_MQ", "Dry red rubber ink-stamp thump (BROKEN OVER R)", gain_db=0.6, reverb_send=0.14),
        SfxCueSpec("s03_paper_tear", 16.60, "S03_Math_MQ", "Authentic physical cardstock tear (0.55 s micro-fiber snaps)", gain_db=6.0, reverb_send=0.15),
        SfxCueSpec("s03_tile_click_1", 17.50, "S03_Math_MQ", "Discrete ceramic tile click 1 (Pauli F_2 mosaic)", gain_db=1.5, reverb_send=0.16),
        SfxCueSpec("s03_tile_click_2", 17.75, "S03_Math_MQ", "Discrete ceramic tile click 2 (Pauli F_2 mosaic)", gain_db=1.5, reverb_send=0.16),
        SfxCueSpec("s03_tile_click_3", 18.00, "S03_Math_MQ", "Discrete ceramic tile click 3 (Pauli F_2 mosaic)", gain_db=1.5, reverb_send=0.16),
        SfxCueSpec("s04_ggm_cascade_1", 22.35, "S04_Architecture_VOLE", "Soft wooden tick cascade 1 (17 GGM trees fanning out)", gain_db=7.5, reverb_send=0.18),
        SfxCueSpec("s04_ggm_cascade_2", 22.65, "S04_Architecture_VOLE", "Soft wooden tick cascade 2 (17 GGM trees fanning out)", gain_db=7.5, reverb_send=0.18),
        SfxCueSpec("s04_ggm_cascade_3", 22.95, "S04_Architecture_VOLE", "Soft wooden tick cascade 3 (17 GGM trees fanning out)", gain_db=7.5, reverb_send=0.18),
        SfxCueSpec("s04_pen_ink_glide", 27.30, "S04_Architecture_VOLE", "Subtle fountain-pen ink glide as equation draws", gain_db=8.5, reverb_send=0.12),
        SfxCueSpec("s04_soundness_lock", 31.50, "S04_Architecture_VOLE", "Pure harmonic fifth glass/marimba lock chord (134.4-bit soundness)", gain_db=3.2, reverb_send=0.30),
        SfxCueSpec("s05_tab_snap_1", 34.70, "S05_Lean4_Proofs", "Archival index-tab snap (Barrett)", gain_db=5.0, reverb_send=0.14),
        SfxCueSpec("s05_tab_snap_2", 36.15, "S05_Lean4_Proofs", "Archival index-tab snap (Fields)", gain_db=5.0, reverb_send=0.14),
        SfxCueSpec("s05_tab_snap_3", 37.60, "S05_Lean4_Proofs", "Archival index-tab snap (GF2_136)", gain_db=5.0, reverb_send=0.14),
        SfxCueSpec("s05_wax_seal_chime", 39.60, "S05_Lean4_Proofs", "Verdigris archival wax-seal thump + warm verification chime", gain_db=1.0, reverb_send=0.26),
        SfxCueSpec("s06_paper_whip", 43.00, "S06_Hardening_Challenges", "Crisp subtle paper whip into dark charcoal folio", gain_db=3.5, reverb_send=0.14),
        SfxCueSpec("s06_cmov_warning_tap", 44.10, "S06_Hardening_Challenges", "Restrained subtle warning tap (LLVM cmov alert)", gain_db=7.5, reverb_send=0.16),
        SfxCueSpec("s06_asm_barrier_drop", 45.35, "S06_Hardening_Challenges", "Muted precision metallic barrier drop (INLINE ASM BARRIER)", gain_db=0.8, reverb_send=0.18),
        SfxCueSpec("s06_zero_leaks_chime", 46.50, "S06_Hardening_Challenges", "Clean double verification chime (0 LEAKS / 0 CONTEXTS)", gain_db=2.5, reverb_send=0.28),
        SfxCueSpec("s07_kraft_tape_peel", 52.00, "S07_Live_Proof_CTA", "Tactile kraft masking-tape peel (0.45 s adhesive micro-crackles)", gain_db=7.2, reverb_send=0.14),
        SfxCueSpec("s07_wax_pencil_circle", 53.60, "S07_Live_Proof_CTA", "Subtle dry wax-pencil circle scratch (VALID highlight)", gain_db=6.8, reverb_send=0.12),
        SfxCueSpec("s07_resolving_chord", 56.30, "S07_Live_Proof_CTA", "Warm resolving acoustic marimba/piano Dmaj9 lockup chord", gain_db=5.8, reverb_send=0.34),
    ]


def fetch_gemini_sfx_tuning(
    specs: list[SfxCueSpec],
    model: str = DEFAULT_GEMINI_MODEL,
    vo_script_path: Path = DEFAULT_VO_SCRIPT_PATH,
    manifest_out: Path | None = None,
) -> list[SfxCueSpec]:
    """Optionally consults Gemini API (using GEMINI_API_KEY) to refine SFX params.

    Never hardcodes any key and always falls back cleanly to deterministic DSP
    defaults if GEMINI_API_KEY is unset or the API is unreachable.
    """
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    tuned = [SfxCueSpec(**asdict(s)) for s in specs]

    if not api_key:
        print(
            "[gemini-sfx] GEMINI_API_KEY is not set in environment; "
            "using deterministic acoustic DSP defaults.",
            file=sys.stderr,
        )
        if manifest_out is not None:
            _write_sfx_manifest(manifest_out, tuned, source="deterministic_defaults")
        return tuned

    vo_context = {}
    if vo_script_path.exists():
        try:
            vo_context = json.loads(vo_script_path.read_text(encoding="utf-8"))
        except Exception:
            vo_context = {}

    cue_summary = [
        {
            "cue_id": s.cue_id,
            "time_s": s.time_s,
            "scene": s.scene,
            "description": s.description,
            "decay_scale": s.decay_scale,
            "brightness": s.brightness,
            "reverb_send": s.reverb_send,
        }
        for s in specs
    ]

    prompt = (
        "You are a minimalist acoustic foley sound designer working on an Archival "
        "Cut-Paper & Letterpress 60-second launch film for Polaron (post-quantum "
        "cryptography). Keep the aesthetic quiet, tactile, physical, and editorial "
        "(never EDM, never harsh).\n\n"
        f"Voiceover timing context:\n{json.dumps(vo_context.get('scenes', []), indent=2)}\n\n"
        f"SFX cues to refine:\n{json.dumps(cue_summary, indent=2)}\n\n"
        "Return ONLY valid JSON of the form:\n"
        '{"cues": [{"cue_id": "...", "gain_trim_db": float (-2.5..2.5), '
        '"pan_offset": float (-0.25..0.25), "decay_scale": float (0.8..1.25), '
        '"brightness": float (0.8..1.2), "reverb_send": float (0.08..0.38), '
        '"gemini_prompt_note": "short tactile foley direction"}]}'
    )

    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model}:generateContent"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.35,
            "maxOutputTokens": 4096,
            "responseMimeType": "application/json",
            "thinkingConfig": {"thinkingBudget": 0},
        },
    }

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        parts = body["candidates"][0]["content"]["parts"]
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        text = text.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
        parsed = json.loads(text)
        cue_map: dict[str, dict[str, Any]] = {
            c["cue_id"]: c for c in parsed.get("cues", []) if isinstance(c, dict) and "cue_id" in c
        }
        applied = 0
        for s in tuned:
            override = cue_map.get(s.cue_id)
            if not override:
                continue
            if "gain_trim_db" in override:
                s.gain_db += float(np.clip(float(override["gain_trim_db"]), -2.5, 2.5))
            if "pan_offset" in override:
                s.pan_offset = float(np.clip(float(override["pan_offset"]), -0.25, 0.25))
            if "decay_scale" in override:
                s.decay_scale = float(np.clip(float(override["decay_scale"]), 0.78, 1.30))
            if "brightness" in override:
                s.brightness = float(np.clip(float(override["brightness"]), 0.78, 1.25))
            if "reverb_send" in override:
                s.reverb_send = float(np.clip(float(override["reverb_send"]), 0.06, 0.40))
            if "gemini_prompt_note" in override:
                s.gemini_prompt_note = str(override["gemini_prompt_note"])[:220]
            applied += 1
        print(f"[gemini-sfx] Applied Gemini ({model}) sound-design tuning to {applied}/{len(tuned)} cues.")
        if manifest_out is not None:
            _write_sfx_manifest(manifest_out, tuned, source=f"gemini:{model}")
        return tuned
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(
            f"[gemini-sfx] Gemini request unavailable ({type(exc).__name__}: {exc}); "
            "falling back cleanly to deterministic DSP defaults.",
            file=sys.stderr,
        )
        if manifest_out is not None:
            _write_sfx_manifest(manifest_out, tuned, source="deterministic_fallback")
        return tuned


def _write_sfx_manifest(path: Path, specs: list[SfxCueSpec], source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "source": source,
        "sample_rate": SAMPLE_RATE,
        "duration_seconds": DURATION_S,
        "cues": [asdict(s) for s in specs],
    }
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"[sfx-manifest] Wrote {path}")


# ---------------------------------------------------------------------------
# Foley Stem Renderer
# ---------------------------------------------------------------------------


def _shift_stereo_pan(clip: np.ndarray, pan_offset: float) -> np.ndarray:
    """Subtle balance trim when Gemini applies a pan_offset."""
    if abs(pan_offset) < 1e-4:
        return clip
    p = float(np.clip(pan_offset, -0.35, 0.35))
    out = clip.copy()
    out[0] *= math.cos((p + 1.0) * math.pi / 4.0) * math.sqrt(2.0)
    out[1] *= math.sin((p + 1.0) * math.pi / 4.0) * math.sqrt(2.0)
    return out


def render_foley_stem(specs: list[SfxCueSpec], room_ir: np.ndarray) -> np.ndarray:
    """Renders all tactile foley SFX cues with close-mic'd wooden room send."""
    rng = np.random.default_rng(77_48000)
    dry = np.zeros((2, NUM_SAMPLES), dtype=np.float64)
    wet_send = np.zeros((2, NUM_SAMPLES), dtype=np.float64)

    for s in specs:
        d = s.decay_scale
        b = s.brightness
        cid = s.cue_id

        if cid == "s01_folio_slide":
            clip = sfx_paper_folio_slide(rng, decay_scale=d, brightness=b)
        elif cid == "s01_rsa_crack":
            clip = sfx_ceramic_fracture_tap(rng, decay_scale=d, brightness=b)
        elif cid == "s02_letterpress_thud":
            clip = sfx_letterpress_thud(rng, decay_scale=d, brightness=b)
        elif cid == "s02_metric_click_1":
            clip = sfx_mechanical_click(rng, pitch_scale=0.96, pan=-0.26, decay_scale=d, brightness=b)
        elif cid == "s02_metric_click_2":
            clip = sfx_mechanical_click(rng, pitch_scale=1.02, pan=0.00, decay_scale=d, brightness=b)
        elif cid == "s02_metric_click_3":
            clip = sfx_mechanical_click(rng, pitch_scale=1.09, pan=0.26, decay_scale=d, brightness=b)
        elif cid == "s02_cardstock_slide":
            clip = sfx_cardstock_slide(rng, decay_scale=d, brightness=b)
        elif cid == "s03_crystal_ping":
            clip = sfx_crystal_ping(rng, decay_scale=d, brightness=b)
        elif cid == "s03_red_ink_stamp":
            clip = sfx_rubber_ink_stamp(rng, decay_scale=d, brightness=b)
        elif cid == "s03_paper_tear":
            clip = sfx_physical_paper_tear(rng, decay_scale=d, brightness=b)
        elif cid == "s03_tile_click_1":
            clip = sfx_ceramic_tile_click(rng, pitch_scale=0.95, pan=-0.24, decay_scale=d, brightness=b)
        elif cid == "s03_tile_click_2":
            clip = sfx_ceramic_tile_click(rng, pitch_scale=1.03, pan=0.02, decay_scale=d, brightness=b)
        elif cid == "s03_tile_click_3":
            clip = sfx_ceramic_tile_click(rng, pitch_scale=1.11, pan=0.26, decay_scale=d, brightness=b)
        elif cid == "s04_ggm_cascade_1":
            clip = sfx_wooden_tick_cascade(
                rng, n_ticks=6, base_pitch=0.94, pan_start=-0.28, pan_end=-0.08, decay_scale=d, brightness=b
            )
        elif cid == "s04_ggm_cascade_2":
            clip = sfx_wooden_tick_cascade(
                rng, n_ticks=6, base_pitch=1.02, pan_start=-0.06, pan_end=0.10, decay_scale=d, brightness=b
            )
        elif cid == "s04_ggm_cascade_3":
            # 6 + 6 + 5 = 17 subtle wooden ticks for the 17 GGM trees!
            clip = sfx_wooden_tick_cascade(
                rng, n_ticks=5, base_pitch=1.10, pan_start=0.10, pan_end=0.28, decay_scale=d, brightness=b
            )
        elif cid == "s04_pen_ink_glide":
            clip = sfx_fountain_pen_glide(rng, decay_scale=d, brightness=b)
        elif cid == "s04_soundness_lock":
            clip = sfx_harmonic_lock_chord(rng, decay_scale=d, brightness=b)
        elif cid == "s05_tab_snap_1":
            clip = sfx_index_tab_snap(rng, pitch_scale=0.96, pan=-0.24, decay_scale=d, brightness=b)
        elif cid == "s05_tab_snap_2":
            clip = sfx_index_tab_snap(rng, pitch_scale=1.03, pan=0.00, decay_scale=d, brightness=b)
        elif cid == "s05_tab_snap_3":
            clip = sfx_index_tab_snap(rng, pitch_scale=1.10, pan=0.24, decay_scale=d, brightness=b)
        elif cid == "s05_wax_seal_chime":
            clip = sfx_wax_seal_and_chime(rng, decay_scale=d, brightness=b)
        elif cid == "s06_paper_whip":
            clip = sfx_paper_whip(rng, decay_scale=d, brightness=b)
        elif cid == "s06_cmov_warning_tap":
            clip = sfx_subtle_warning_tap(rng, decay_scale=d, brightness=b)
        elif cid == "s06_asm_barrier_drop":
            clip = sfx_metallic_barrier_drop(rng, decay_scale=d, brightness=b)
        elif cid == "s06_zero_leaks_chime":
            clip = sfx_double_verification_chime(rng, decay_scale=d, brightness=b)
        elif cid == "s07_kraft_tape_peel":
            clip = sfx_kraft_tape_peel(rng, decay_scale=d, brightness=b)
        elif cid == "s07_wax_pencil_circle":
            clip = sfx_wax_pencil_circle(rng, decay_scale=d, brightness=b)
        elif cid == "s07_resolving_chord":
            clip = sfx_resolving_lockup_chord(rng, decay_scale=d, brightness=b)
        else:
            continue

        clip = _shift_stereo_pan(clip, s.pan_offset)
        gain = db_to_lin(s.gain_db)
        place_stereo(dry, clip, s.time_s, gain=gain)
        place_stereo(wet_send, clip, s.time_s, gain=gain * s.reverb_send)

    # Subtle archival typewriter ticker clicks leading into S05 wax seal (per STORYBOARD.md)
    for idx, t_tick in enumerate([38.55, 38.75, 38.95]):
        tick = sfx_mechanical_click(rng, pitch_scale=1.18 + 0.03 * idx, pan=-0.10 + 0.10 * idx)
        place_stereo(dry, tick, t_tick, gain=0.28)
        place_stereo(wet_send, tick, t_tick, gain=0.04)

    # Subtle brass archival pin click as the live browser folio settles after tape peel
    pin = sfx_mechanical_click(rng, pitch_scale=1.32, pan=0.14, decay_scale=0.85, brightness=1.12)
    place_stereo(dry, pin, 52.52, gain=0.55)
    place_stereo(wet_send, pin, 52.52, gain=0.08)

    wet = apply_stereo_reverb(wet_send, room_ir)
    return dry + 0.45 * wet


# ---------------------------------------------------------------------------
# Voiceover Loader, Speech Normalizer, & Smooth Sidechain Ducker
# ---------------------------------------------------------------------------


def load_voiceover_48k_stereo(vo_path: Path) -> np.ndarray:
    """Loads any mono/stereo audio file, resampled cleanly to 48 kHz stereo (2, N)."""
    if not vo_path.exists():
        raise FileNotFoundError(f"Voiceover file not found: {vo_path}")

    raw_stereo: np.ndarray | None = None
    ffmpeg_bin = shutil.which("ffmpeg")
    if ffmpeg_bin is not None:
        cmd = [
            ffmpeg_bin,
            "-v",
            "error",
            "-i",
            str(vo_path),
            "-ar",
            str(SAMPLE_RATE),
            "-ac",
            "2",
            "-c:a",
            "pcm_f32le",
            "-f",
            "f32le",
            "pipe:1",
        ]
        proc = subprocess.run(cmd, capture_output=True, check=False)
        if proc.returncode == 0 and len(proc.stdout) >= 8:
            samples = np.frombuffer(proc.stdout, dtype=np.float32).astype(np.float64)
            frames = samples.shape[0] // 2
            raw_stereo = samples[: frames * 2].reshape(frames, 2).T

    if raw_stereo is None:
        # Pure stdlib fallback for uncompressed PCM WAV if ffmpeg is absent
        with wave.open(str(vo_path), "rb") as wf:
            n_ch = wf.getnchannels()
            sw = wf.getsampwidth()
            sr_in = wf.getframerate()
            n_frames = wf.getnframes()
            raw_bytes = wf.readframes(n_frames)
        if sw == 2:
            arr = np.frombuffer(raw_bytes, dtype=np.int16).astype(np.float64) / 32768.0
        elif sw == 4:
            arr = np.frombuffer(raw_bytes, dtype=np.int32).astype(np.float64) / 2147483648.0
        elif sw == 1:
            arr = (np.frombuffer(raw_bytes, dtype=np.uint8).astype(np.float64) - 128.0) / 128.0
        else:
            raise RuntimeError(f"Unsupported WAV sample width ({sw} bytes) without ffmpeg.")
        arr = arr.reshape(-1, n_ch).T
        if n_ch == 1:
            arr = np.vstack([arr[0], arr[0]])
        elif n_ch > 2:
            arr = arr[:2]
        if sr_in != SAMPLE_RATE:
            new_len = int(round(arr.shape[1] * (SAMPLE_RATE / sr_in)))
            x_old = np.linspace(0.0, 1.0, arr.shape[1], endpoint=False)
            x_new = np.linspace(0.0, 1.0, new_len, endpoint=False)
            arr = np.vstack([np.interp(x_new, x_old, arr[0]), np.interp(x_new, x_old, arr[1])])
        raw_stereo = arr

    # Fit cleanly onto exact 60.0 s timeline
    out = np.zeros((2, NUM_SAMPLES), dtype=np.float64)
    copy_len = min(raw_stereo.shape[1], NUM_SAMPLES)
    out[:, :copy_len] = raw_stereo[:, :copy_len]
    if raw_stereo.shape[1] > NUM_SAMPLES:
        fade = int(0.03 * SAMPLE_RATE)
        out[:, -fade:] *= 0.5 * (1.0 + np.cos(np.linspace(0.0, math.pi, fade)))
    return out


def normalize_speech_rms(
    vo: np.ndarray,
    target_rms_db: float = -15.0,
    activity_gate_db: float = -42.0,
) -> tuple[np.ndarray, float]:
    """Cleans rumble and normalizes active speech cleanly to target_rms_db (-15 dBFS)."""
    cleaned = np.empty_like(vo)
    for ch in range(2):
        # Gentle 75 Hz speech HPF clears plosive rumble without thinning voice
        cleaned[ch] = minimum_phase_filter(vo[ch], low_hz=75.0, order=2)

    # Measure RMS over active speech windows (20 ms hops) so pauses don't skew gain
    hop = int(0.020 * SAMPLE_RATE)  # 960 samples
    n_hops = cleaned.shape[1] // hop
    mono = 0.5 * (cleaned[0, : n_hops * hop] + cleaned[1, : n_hops * hop]).reshape(n_hops, hop)
    frame_rms = np.sqrt(np.mean(mono**2, axis=1) + 1e-12)
    gate_lin = db_to_lin(activity_gate_db)
    active = frame_rms[frame_rms >= gate_lin]

    if active.size == 0:
        # Very quiet or silent VO file: don't amplify noise floor wildly
        return cleaned, 0.0

    active_rms = float(np.sqrt(np.mean(active**2)))
    gain_db = target_rms_db - lin_to_db(active_rms)
    # Clamp excessive gain so an ultra-quiet noise floor isn't boosted arbitrarily
    gain_db = float(np.clip(gain_db, -24.0, 30.0))
    scaled = cleaned * db_to_lin(gain_db)

    # Gentle transparent speech peak guard at -2.2 dBFS before summing
    scaled = lookahead_soft_limiter(scaled, ceiling_db=-2.2, release_s=0.080)
    return scaled, gain_db


def compute_sidechain_duck_gain(
    vo: np.ndarray,
    duck_db: float = -7.0,
    attack_s: float = 0.080,
    release_s: float = 0.250,
    threshold_db: float = -34.0,
    knee_db: float = 12.0,
    lookahead_s: float = 0.018,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Computes smooth sidechain ducking gain curve for the music bed.

    Uses 1 ms control-rate envelope detection with 18 ms lookahead, soft-knee
    speech detection, and an exact 80 ms attack / 250 ms release smoother.
    """
    ctrl_step = sr // 1000  # 48 samples = 1.0 ms
    n_ctrl = NUM_SAMPLES // ctrl_step
    mono = 0.5 * (vo[0, : n_ctrl * ctrl_step] + vo[1, : n_ctrl * ctrl_step])
    sq_frames = np.mean(mono.reshape(n_ctrl, ctrl_step) ** 2, axis=1)

    # 20 ms short-time RMS energy detector
    win_ms = 20
    kernel = np.ones(win_ms, dtype=np.float64) / win_ms
    rms_ctrl = np.sqrt(np.convolve(sq_frames, kernel, mode="same") + 1e-12)
    level_db = 20.0 * np.log10(np.maximum(rms_ctrl, 1e-6))

    # Apply subtle lookahead so bed ducks gracefully as speech consonants start
    la_frames = int(round(lookahead_s * 1000.0))
    if la_frames > 0:
        level_db = np.concatenate([level_db[la_frames:], np.full(la_frames, -120.0)])

    # Smooth soft-knee target gain reduction in [duck_db .. 0.0]
    u = np.clip((level_db - threshold_db) / max(knee_db, 1.0), 0.0, 1.0)
    smooth_u = u * u * (3.0 - 2.0 * u)
    target_gr_db = duck_db * smooth_u  # negative dB when speech is present

    # Exact 1-pole asymmetric attack (80 ms) / release (250 ms) follower on dB GR
    dt = ctrl_step / sr
    a_att = 1.0 - math.exp(-dt / max(attack_s, 1e-4))
    a_rel = 1.0 - math.exp(-dt / max(release_s, 1e-4))

    gr_db = np.empty(n_ctrl, dtype=np.float64)
    state = 0.0
    for i in range(n_ctrl):
        tgt = float(target_gr_db[i])
        if tgt < state:
            # Speech onset -> duck deeper (80 ms attack)
            state += a_att * (tgt - state)
        else:
            # Speech pause -> recover bed (250 ms release)
            state += a_rel * (tgt - state)
        gr_db[i] = state

    # Interpolate smoothly back to 48 kHz sample rate
    x_ctrl = (np.arange(n_ctrl, dtype=np.float64) + 0.5) * ctrl_step
    x_full = np.arange(NUM_SAMPLES, dtype=np.float64)
    gr_full = np.interp(x_full, x_ctrl, gr_db)
    return 10.0 ** (gr_full / 20.0)


# ---------------------------------------------------------------------------
# Mastering Limiter & 16-Bit TPDF-Dithered WAV Export
# ---------------------------------------------------------------------------


def lookahead_soft_limiter(
    stereo: np.ndarray,
    ceiling_db: float = -1.4,
    lookahead_s: float = 0.005,
    release_s: float = 0.090,
    sr: int = SAMPLE_RATE,
) -> np.ndarray:
    """Transparent lookahead peak limiter with soft-knee safety ceiling."""
    ceiling = db_to_lin(ceiling_db)
    soft_thresh = db_to_lin(ceiling_db - 0.35)
    n = stereo.shape[1]
    ctrl_step = 48  # 1.0 ms control frames
    n_ctrl = (n + ctrl_step - 1) // ctrl_step
    pad_n = n_ctrl * ctrl_step - n

    peaks = np.maximum(np.abs(stereo[0]), np.abs(stereo[1]))
    if pad_n > 0:
        peaks = np.concatenate([peaks, np.zeros(pad_n, dtype=np.float64)])
    frame_pk = np.max(peaks.reshape(n_ctrl, ctrl_step), axis=1)

    # Lookahead peak hold window (5 ms)
    la_frames = max(1, int(round(lookahead_s * 1000.0)))
    padded_pk = np.concatenate([frame_pk, np.zeros(la_frames, dtype=np.float64)])
    held_pk = frame_pk.copy()
    for shift in range(1, la_frames + 1):
        held_pk = np.maximum(held_pk, padded_pk[shift : shift + n_ctrl])

    req_gain = np.minimum(1.0, soft_thresh / np.maximum(held_pk, 1e-9))

    # Fast 1.5 ms attack, smooth 90 ms release
    dt = ctrl_step / sr
    a_att = 1.0 - math.exp(-dt / 0.0015)
    a_rel = 1.0 - math.exp(-dt / max(release_s, 0.01))
    gain_ctrl = np.empty(n_ctrl, dtype=np.float64)
    g = 1.0
    for i in range(n_ctrl):
        rg = float(req_gain[i])
        if rg < g:
            g += a_att * (rg - g)
        else:
            g += a_rel * (rg - g)
        gain_ctrl[i] = g

    x_ctrl = (np.arange(n_ctrl, dtype=np.float64) + 0.5) * ctrl_step
    x_full = np.arange(n, dtype=np.float64)
    gain_full = np.interp(x_full, x_ctrl, gain_ctrl)

    out = stereo * gain_full[np.newaxis, :]

    # Asymptotic soft-clip guard strictly above soft_thresh -> never exceeds ceiling
    headroom = max(ceiling - soft_thresh, 1e-4)
    abs_out = np.abs(out)
    over = abs_out > soft_thresh
    if np.any(over):
        excess = abs_out[over] - soft_thresh
        shaped = soft_thresh + headroom * np.tanh(excess / headroom)
        out[over] = np.sign(out[over]) * shaped

    return out


def apply_master_fades(stereo: np.ndarray, sr: int = SAMPLE_RATE) -> np.ndarray:
    """Clean 15 ms opening anti-click fade and smooth 59.70-60.00 s tail fade."""
    out = stereo.copy()
    n = out.shape[1]

    # Gentle 15 ms opening fade-in from zero
    fade_in = int(round(0.015 * sr))
    out[:, :fade_in] *= 0.5 * (1.0 - np.cos(np.linspace(0.0, math.pi, fade_in, endpoint=False)))

    # Silky raised-cosine tail fade to silence across 59.70 - 60.00 s
    fade_start = int(round(59.70 * sr))
    zero_tail = int(round(0.005 * sr))  # final 5 ms exact digital zero
    fade_end = n - zero_tail
    fade_len = max(1, fade_end - fade_start)
    out[:, fade_start:fade_end] *= 0.5 * (
        1.0 + np.cos(np.linspace(0.0, math.pi, fade_len, endpoint=True))
    )
    out[:, fade_end:] = 0.0
    return out


def write_wav_16bit_stereo(path: Path, stereo: np.ndarray, sr: int = SAMPLE_RATE) -> None:
    """Writes 48 kHz 16-bit PCM stereo WAV with gentle TPDF dither."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(77_16)
    # TPDF dither (±1 LSB), gated off on the final silent 5 ms tail
    dither = (rng.uniform(-0.5, 0.5, size=stereo.shape) + rng.uniform(-0.5, 0.5, size=stereo.shape)) / 32768.0
    silent_mask = np.max(np.abs(stereo), axis=0) < 1e-6
    dither[:, silent_mask] = 0.0

    quant = np.clip(np.round((stereo + dither) * 32767.0), -32768, 32767).astype("<i2")
    interleaved = np.empty(quant.shape[1] * 2, dtype="<i2")
    interleaved[0::2] = quant[0]
    interleaved[1::2] = quant[1]

    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(interleaved.tobytes())


# ---------------------------------------------------------------------------
# Main Mix Assembly & CLI
# ---------------------------------------------------------------------------


def build_audio_mix(
    out_path: Path,
    vo_path: Path | None = None,
    no_bed: bool = False,
    gemini_sfx: bool = False,
    gemini_model: str = DEFAULT_GEMINI_MODEL,
    bed_db: float | None = None,
    export_manifest: Path | None = None,
) -> dict[str, Any]:
    """Synthesizes and masters the complete 60.0 s stereo 48 kHz WAV mix."""
    room_ir = build_wooden_room_ir(duration_s=1.25, sr=SAMPLE_RATE)

    # 1. Prepare foley specs (with optional Gemini API tuning)
    specs = default_sfx_specs()
    manifest_target = export_manifest
    if gemini_sfx and manifest_target is None:
        manifest_target = out_path.parent / "sfx_manifest.json"
    if gemini_sfx:
        specs = fetch_gemini_sfx_tuning(
            specs, model=gemini_model, manifest_out=manifest_target
        )
    elif manifest_target is not None:
        _write_sfx_manifest(manifest_target, specs, source="deterministic_defaults")

    # 2. Render tactile foley stem
    foley = render_foley_stem(specs, room_ir)

    # 3. Render acoustic bed (unless --no-bed)
    bed = np.zeros((2, NUM_SAMPLES), dtype=np.float64)
    bed_rms_actual = -120.0
    if not no_bed:
        bed = render_acoustic_bed(room_ir)
        # Calibrate bed cleanly:
        #   - With --vo: -22.0 dBFS nominal RMS (ducks smoothly to -29 dBFS under speech)
        #   - Standalone: -18.4 dBFS unweighted RMS (~ -20 dB spacious acoustic bed,
        #     allowing tactile foley to read crisply while keeping full mix in -18..-14 dB)
        target_bed_db = bed_db if bed_db is not None else (-22.0 if vo_path is not None else -18.4)
        cur_bed_db = rms_db(bed)
        bed *= db_to_lin(target_bed_db - cur_bed_db)
        bed_rms_actual = rms_db(bed)

    # 4. Calibrate tactile foley presence cleanly relative to aesthetic target
    foley_peak = peak_db(foley)
    target_foley_peak = -3.8 if vo_path is not None else -2.6
    if foley_peak > -90.0:
        foley *= db_to_lin(target_foley_peak - foley_peak)
    foley_rms_actual = rms_db(foley)

    # 5. Optional Voiceover (--vo) with -15 dBFS normalization & -7 dB sidechain ducking
    vo = np.zeros((2, NUM_SAMPLES), dtype=np.float64)
    vo_gain_applied = 0.0
    max_duck_db = 0.0
    if vo_path is not None:
        vo_raw = load_voiceover_48k_stereo(vo_path)
        vo, vo_gain_applied = normalize_speech_rms(vo_raw, target_rms_db=-15.0)
        if not no_bed:
            duck_gain = compute_sidechain_duck_gain(
                vo, duck_db=-7.0, attack_s=0.080, release_s=0.250
            )
            max_duck_db = lin_to_db(float(np.min(duck_gain)))
            bed *= duck_gain[np.newaxis, :]

    # 6. Sum stems + master HPF + transparent lookahead limiter + tail fade
    mix = bed + foley + vo
    for ch in range(2):
        mix[ch] = minimum_phase_filter(mix[ch], low_hz=28.0, order=2)

    mix = apply_master_fades(mix, sr=SAMPLE_RATE)
    mix = lookahead_soft_limiter(mix, ceiling_db=-1.5, lookahead_s=0.005, release_s=0.090)
    # Re-apply final 5 ms digital silence guard after limiter
    mix[:, -int(0.005 * SAMPLE_RATE) :] = 0.0

    write_wav_16bit_stereo(out_path, mix, sr=SAMPLE_RATE)

    metrics = {
        "out_path": str(out_path),
        "duration_s": NUM_SAMPLES / SAMPLE_RATE,
        "sample_rate": SAMPLE_RATE,
        "channels": 2,
        "bed_enabled": not no_bed,
        "bed_rms_dbfs": round(bed_rms_actual, 2),
        "foley_rms_dbfs": round(foley_rms_actual, 2),
        "foley_cues": len(specs),
        "vo_path": str(vo_path) if vo_path is not None else None,
        "vo_norm_gain_db": round(vo_gain_applied, 2),
        "max_bed_duck_db": round(max_duck_db, 2),
        "mix_rms_dbfs": round(rms_db(mix), 2),
        "mix_peak_dbfs": round(peak_db(mix), 2),
    }
    return metrics


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Synthesize the 60.0 s stereo 48 kHz minimal acoustic bed & tactile "
            "foley WAV for the Polaron launch film."
        )
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT_PATH,
        help=f"Output stereo 48 kHz WAV path (default: {DEFAULT_OUT_PATH})",
    )
    parser.add_argument(
        "--vo",
        type=Path,
        default=None,
        help=(
            "Optional voiceover audio path (any mono/stereo WAV/audio; auto-resampled "
            "to 48 kHz stereo, normalized to -15 dBFS RMS, smoothly ducking bed by -7 dB)."
        ),
    )
    parser.add_argument(
        "--no-bed",
        action="store_true",
        help="Omit the minimal acoustic music bed (renders tactile foley SFX-only track, plus --vo if given).",
    )
    parser.add_argument(
        "--gemini-sfx",
        action="store_true",
        help=(
            "Read GEMINI_API_KEY from environment to design/tune per-beat SFX "
            "envelope & mix parameters via the Gemini API (graceful fallback if unset)."
        ),
    )
    parser.add_argument(
        "--gemini-model",
        type=str,
        default=os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL),
        help=f"Gemini model ID when --gemini-sfx is enabled (default: {DEFAULT_GEMINI_MODEL}).",
    )
    parser.add_argument(
        "--bed-db",
        type=float,
        default=None,
        help="Optional manual override for nominal acoustic bed RMS in dBFS.",
    )
    parser.add_argument(
        "--export-manifest",
        type=Path,
        default=None,
        help="Optional path to export the structured SFX cue manifest JSON.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    metrics = build_audio_mix(
        out_path=args.out,
        vo_path=args.vo,
        no_bed=args.no_bed,
        gemini_sfx=args.gemini_sfx,
        gemini_model=args.gemini_model,
        bed_db=args.bed_db,
        export_manifest=args.export_manifest,
    )
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
