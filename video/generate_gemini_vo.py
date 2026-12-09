#!/usr/bin/env python3
"""
Generate time-aligned studio voiceover for the 60s Polaron launch film using
Gemini 2.5 Native TTS (`gemini-2.5-flash-preview-tts` / `gemini-2.5-pro-preview-tts`).

Reads `GEMINI_API_KEY` strictly from the environment (never hardcoded).
Generates one clean take per scene (S01..S07) with crisp editorial pacing,
trims dead silence, guarantees zero overlap across scene cuts, and places all
7 takes onto an exact 60.000s 48 kHz mono WAV (`video/out/gemini_vo.wav`).

Usage:
  GEMINI_API_KEY=... python3 video/generate_gemini_vo.py
  GEMINI_API_KEY=... python3 video/generate_gemini_vo.py --voice Charon
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import wave
from pathlib import Path
from typing import Any

import numpy as np

VIDEO_DIR = Path(__file__).resolve().parent
OUT_DIR = VIDEO_DIR / "out"
TAKES_DIR = OUT_DIR / "vo_takes"
DEFAULT_OUT = OUT_DIR / "gemini_vo.wav"
SAMPLE_RATE = 48000
TOTAL_DURATION = 60.0
TOTAL_SAMPLES = int(SAMPLE_RATE * TOTAL_DURATION)

BASE_PACE = (
    "Speak briskly, cleanly, and confidently like a modern Stripe or Apple keynote "
    "engineering film narrator (~175 words per minute, crisp modern pacing, short natural "
    "pauses between sentences, zero slow theatrical pauses)."
)

# Exact scene windows matching video/STORYBOARD.md (zero overlap guaranteed)
SCENE_LINES: list[dict[str, Any]] = [
    {
        "id": "S01_Hook",
        "start_s": 0.14,
        "end_s": 4.86,
        "text": (
            "Quantum computers break R-S-A and Ed25519. "
            "Almost every replacement bets on lattices."
        ),
        "style": f"{BASE_PACE} Crisp hook energy, subtle weight on 'lattices'.",
    },
    {
        "id": "S02_Reveal",
        "start_s": 5.14,
        "end_s": 11.82,
        "text": (
            "Meet Polaron: trapdoor-free post-quantum signatures. "
            "Sixty-four byte keys, three-millisecond signing, and Ed25519 hybrids."
        ),
        "style": f"{BASE_PACE} Confident product reveal, crisp diction on each metric.",
    },
    {
        "id": "S03_Math_MQ",
        "start_s": 12.16,
        "end_s": 21.80,
        "text": (
            "It starts with crystal conductivity. "
            "Over real numbers, gradient descent cracks it instantly. "
            "Moving to unstructured F-two shatters the slope, leaving pure quadratic hardness."
        ),
        "style": f"{BASE_PACE} Lucid 3Blue1Brown explainer tone, clean contrast on 'shatters'.",
    },
    {
        "id": "S04_Architecture_VOLE",
        "start_s": 22.16,
        "end_s": 33.80,
        "text": (
            "To prove knowledge without leaking a bit, Polaron runs VOLE in the Head. "
            "Seventeen A-E-S trees build a correlation over G-F two to the one-thirty-six. "
            "One quadratic check gives one-thirty-four-bit soundness."
        ),
        "style": (
            f"{BASE_PACE} Pronounce 'VOLE' to rhyme with 'mole'. "
            "Clear, intelligent step-by-step build."
        ),
    },
    {
        "id": "S05_Lean4_Proofs",
        "start_s": 34.16,
        "end_s": 42.80,
        "text": (
            "Paper proofs aren't enough. "
            "Twenty-eight Lean four theorems verify Barrett reduction, field irreducibility, "
            "and bit-exact C99 arithmetic, with zero sorry and zero native decide."
        ),
        "style": f"{BASE_PACE} Grounded engineering authority, crisp punch on 'zero sorry' and 'zero native decide'.",
    },
    {
        "id": "S06_Hardening_Challenges",
        "start_s": 43.16,
        "end_s": 51.80,
        "text": (
            "Valgrind caught L-L-V-M leaking secrets. "
            "Inline barriers brought zero leaks, backed by fuzzing and ARM64 C-I. "
            "Linear quasicrystals failed MinRank, so nineteen challenges invite attack."
        ),
        "style": f"{BASE_PACE} Direct systems-security candor, crisp arrival on 'zero leaks' and 'nineteen challenges'.",
    },
    {
        "id": "S07_Live_Proof_CTA",
        "start_s": 52.16,
        "end_s": 58.90,
        "text": (
            "Sign, tamper, or crack a warm-up challenge live in WebAssembly. "
            "Open source on GitHub."
        ),
        "style": f"{BASE_PACE} Warm, grounded closing cadence; brief pause before 'Open source on GitHub.'",
    },
]


def call_gemini_tts(
    api_key: str,
    model: str,
    voice: str,
    text: str,
    style: str,
) -> tuple[bytes, int]:
    """Call Gemini Native TTS REST API and return (raw_pcm_s16le_bytes, sample_rate)."""
    prompt = (
        f"Style direction (do not read aloud): {style}\n\n"
        f"Read the following script verbatim with no extra words:\n{text}"
    )
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "responseModalities": ["AUDIO"],
            "speechConfig": {
                "voiceConfig": {
                    "prebuiltVoiceConfig": {"voiceName": voice}
                }
            },
        },
    }
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Gemini TTS returned no candidates: {data}")
    parts = candidates[0].get("content", {}).get("parts", [])
    for part in parts:
        inline = part.get("inlineData")
        if inline and inline.get("data"):
            mime = inline.get("mimeType", "")
            rate = 24000
            for token in mime.split(";"):
                token = token.strip()
                if token.startswith("rate="):
                    rate = int(token.split("=", 1)[1])
            return base64.b64decode(inline["data"]), rate
    raise RuntimeError(f"Gemini TTS returned no inline audio data: {parts}")


def trim_silence(samples: np.ndarray, sr: int, thresh: float = 0.010, pad_ms: float = 20.0) -> np.ndarray:
    """Trim leading and trailing silence with clean fade-in/out."""
    abs_s = np.abs(samples)
    idx = np.where(abs_s > thresh)[0]
    if idx.size == 0:
        return samples
    pad = int(sr * pad_ms / 1000.0)
    i0 = max(0, int(idx[0]) - pad)
    i1 = min(samples.size, int(idx[-1]) + pad)
    out = samples[i0:i1].copy()
    fade = min(int(sr * 0.012), out.size // 4)
    if fade > 1:
        out[:fade] *= np.linspace(0.0, 1.0, fade)
        out[-fade:] *= np.linspace(1.0, 0.0, fade)
    return out


def resample_and_fit(
    samples: np.ndarray,
    in_sr: int,
    out_sr: int,
    max_duration: float,
) -> tuple[np.ndarray, float]:
    """Resample to out_sr via ffmpeg and fit strictly inside max_duration."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError("ffmpeg is required to resample TTS audio.")

    dur = samples.size / float(in_sr)
    tempo = 1.0
    if dur > max_duration:
        tempo = dur / max_duration + 0.008

    with tempfile.TemporaryDirectory() as td:
        in_wav = Path(td) / "in.wav"
        out_wav = Path(td) / "out.wav"
        pcm16 = np.clip(samples * 32767.0, -32768, 32767).astype(np.int16)
        with wave.open(str(in_wav), "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(in_sr)
            wf.writeframes(pcm16.tobytes())

        filters = ["highpass=f=70"]
        if tempo > 1.001:
            # Chain atempo filters safely if > 2.0 (never expected with brisk pacing)
            rem = tempo
            while rem > 1.95:
                filters.append("atempo=1.95")
                rem /= 1.95
            filters.append(f"atempo={rem:.4f}")
        cmd = [
            ffmpeg,
            "-y",
            "-loglevel", "error",
            "-i", str(in_wav),
            "-af", ",".join(filters),
            "-ar", str(out_sr),
            "-ac", "1",
            "-c:a", "pcm_s16le",
            str(out_wav),
        ]
        subprocess.run(cmd, check=True)
        with wave.open(str(out_wav), "rb") as wf:
            raw = wf.readframes(wf.getnframes())
            arr = np.frombuffer(raw, dtype=np.int16).astype(np.float64) / 32768.0
    # Strict clamp to max_duration with clean 15ms tail fade if rounding added a few samples
    max_samples = int(round(max_duration * out_sr))
    if arr.size > max_samples:
        arr = arr[:max_samples].copy()
        f = min(int(out_sr * 0.015), arr.size // 4)
        arr[-f:] *= np.linspace(1.0, 0.0, f)
    return arr, tempo


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate time-aligned Gemini TTS voiceover for Polaron launch film.")
    parser.add_argument("--model", default="gemini-2.5-flash-preview-tts", help="Gemini TTS model ID.")
    parser.add_argument("--fallback-model", default="gemini-2.5-pro-preview-tts", help="Fallback TTS model.")
    parser.add_argument("--voice", default="Charon", help="Prebuilt Gemini voice name (e.g. Charon, Orus, Fenrir).")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output 60s 48kHz WAV path.")
    parser.add_argument("--reuse-takes", action="store_true", help="Reuse cached per-scene takes in video/out/vo_takes/.")
    args = parser.parse_args()

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key and not args.reuse_takes:
        print("error: GEMINI_API_KEY environment variable is not set.", file=sys.stderr)
        return 1

    TAKES_DIR.mkdir(parents=True, exist_ok=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    timeline = np.zeros(TOTAL_SAMPLES, dtype=np.float64)

    for scene in SCENE_LINES:
        sid = scene["id"]
        start_s = float(scene["start_s"])
        end_s = float(scene["end_s"])
        budget = end_s - start_s
        take_wav = TAKES_DIR / f"{sid}.wav"

        if args.reuse_takes and take_wav.is_file():
            with wave.open(str(take_wav), "rb") as wf:
                in_sr = wf.getframerate()
                raw_pcm = wf.readframes(wf.getnframes())
            arr = trim_silence(np.frombuffer(raw_pcm, dtype=np.int16).astype(np.float64) / 32768.0, in_sr)
        else:
            best_arr: np.ndarray | None = None
            best_sr = 24000
            best_pcm = b""
            for attempt in range(2):
                style = scene["style"]
                if attempt == 1:
                    style += " Deliver noticeably faster (~200 words per minute) with minimal gaps so it stays compact."
                raw_pcm, in_sr = call_gemini_tts(
                    api_key=api_key,
                    model=args.model,
                    voice=args.voice,
                    text=scene["text"],
                    style=style,
                )
                cand = trim_silence(np.frombuffer(raw_pcm, dtype=np.int16).astype(np.float64) / 32768.0, in_sr)
                cand_dur = cand.size / float(in_sr)
                if best_arr is None or cand_dur < (best_arr.size / float(best_sr)):
                    best_arr, best_sr, best_pcm = cand, in_sr, raw_pcm
                if cand_dur <= budget * 1.12:
                    break
            assert best_arr is not None
            arr, in_sr = best_arr, best_sr
            with wave.open(str(take_wav), "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(in_sr)
                wf.writeframes(best_pcm)

        raw_dur = arr.size / float(in_sr)
        fitted, tempo = resample_and_fit(arr, in_sr, SAMPLE_RATE, budget)

        # Normalize each scene take cleanly to consistent -17 dBFS RMS
        rms = float(np.sqrt(np.mean(fitted * fitted) + 1e-12))
        fitted *= (10.0 ** (-17.0 / 20.0)) / rms
        peak = float(np.max(np.abs(fitted)) + 1e-12)
        if peak > 0.85:
            fitted *= 0.85 / peak

        fit_dur = fitted.size / float(SAMPLE_RATE)
        slack = max(0.0, budget - fit_dur)
        offset_s = start_s + min(0.15, slack * 0.25)
        assert offset_s + fit_dur <= end_s + 0.02, f"{sid} overflowed scene window!"

        i0 = int(round(offset_s * SAMPLE_RATE))
        i1 = min(TOTAL_SAMPLES, i0 + fitted.size)
        timeline[i0:i1] += fitted[: i1 - i0]

        print(
            f"  [VO] {sid:24s} | raw={raw_dur:4.2f}s -> fit={fit_dur:4.2f}s "
            f"(budget={budget:4.2f}s, tempo={tempo:.3f}x) @ {offset_s:5.2f}s..{offset_s + fit_dur:5.2f}s",
            flush=True,
        )

    peak_all = float(np.max(np.abs(timeline)) + 1e-12)
    if peak_all > 0.90:
        timeline *= 0.90 / peak_all
    pcm_out = np.clip(timeline * 32767.0, -32768, 32767).astype(np.int16)
    with wave.open(str(args.out), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(SAMPLE_RATE)
        wf.writeframes(pcm_out.tobytes())

    print(f"Wrote 60.00s Gemini TTS voiceover timeline -> {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
