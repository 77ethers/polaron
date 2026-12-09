#!/usr/bin/env python3
"""Deterministic headless-Chromium frame renderer for the Polaron launch film.

Serves ``video/`` over a quiet local HTTP server on ``127.0.0.1:0``, drives
``/stage/index.html?captions=<0|1>`` via Playwright (``window.renderFrame(i)``),
and either:
  - renders 28 curated QA keyframes + archival contact sheets (``--qa-only``),
  - captures a crisp 1080x1080 poster PNG (``--poster``),
  - streams all 1,800 lossless PNG frames into ``ffmpeg`` (H.264/AAC MP4), or
  - stream-copies video with a swapped audio/VO track in ~1s (``--mux-only``).
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import http.server
import os
import shutil
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterator, Sequence

VIDEO_DIR = Path(__file__).resolve().parent
STAGE_INDEX = VIDEO_DIR / "stage" / "index.html"
OUT_DIR = VIDEO_DIR / "out"
QA_FRAMES_DIR = OUT_DIR / "qa_frames"
DEFAULT_AUDIO_WAV = OUT_DIR / "audio_mix.wav"
DEFAULT_VIDEO_MP4 = OUT_DIR / "polaron_launch_1080x1080.mp4"
DEFAULT_VO_MP4 = OUT_DIR / "polaron_launch_1080x1080_vo.mp4"
DEFAULT_POSTER_PNG = OUT_DIR / "polaron_launch_poster.png"

WIDTH = 1080
HEIGHT = 1080
DEFAULT_FPS = 30
TOTAL_FRAMES = 1800
PROGRESS_INTERVAL = 150  # Every 5.0 seconds of video at 30 fps
DEFAULT_POSTER_FRAME = 275

# 28 curated QA keyframes: 4 timestamps across each of the 7 scenes (S01-S07)
QA_FRAMES: tuple[int, ...] = (
    0, 45, 110, 146,         # S01 Hook (0.0-5.0s, f0-f149)
    155, 200, 260, 330,      # S02 Reveal (5.0-12.0s, f150-f359)
    375, 465, 510, 610,      # S03 Math / MQ (12.0-22.0s, f360-f659)
    680, 765, 895, 975,      # S04 Architecture / VOLEitH (22.0-34.0s, f660-f1019)
    1040, 1125, 1210, 1270,  # S05 Lean 4 Proofs (34.0-43.0s, f1020-f1289)
    1320, 1375, 1455, 1535,  # S06 Hardening & Science (43.0-52.0s, f1290-f1559)
    1580, 1635, 1715, 1780,  # S07 Live Proof & CTA (52.0-60.0s, f1560-f1799)
)


class _QuietThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        # Ignore abrupt client disconnects during browser teardown
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


class _StageRequestHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".js": "application/javascript; charset=utf-8",
        ".mjs": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".woff2": "font/woff2",
        ".ttf": "font/ttf",
        ".otf": "font/otf",
        ".wasm": "application/wasm",
    }

    def __init__(self, *args, verbose: bool = False, **kwargs) -> None:
        self._verbose = verbose
        super().__init__(*args, **kwargs)

    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/favicon.ico":
            favicon = Path(self.directory) / "favicon.ico"
            if not favicon.is_file():
                self.send_response(204)
                self.end_headers()
                return
        super().do_GET()

    def log_message(self, format: str, *args) -> None:
        if self._verbose:
            sys.stderr.write(f"[http] {self.address_string()} - {format % args}\n")


@contextlib.contextmanager
def serve_video_root(root_dir: Path, verbose: bool = False) -> Iterator[tuple[str, int]]:
    """Run an ephemeral threaded HTTP server bound to 127.0.0.1:0 serving root_dir."""
    handler = functools.partial(_StageRequestHandler, directory=str(root_dir), verbose=verbose)
    server = _QuietThreadingHTTPServer(("127.0.0.1", 0), handler)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, name="polaron-stage-http", daemon=True)
    thread.start()
    try:
        yield str(host), int(port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def detect_chrome_executable(explicit_path: str | None = None) -> str | None:
    """Resolve Chrome/Chromium executable path (or None for Playwright's bundled Chromium)."""
    if explicit_path:
        path = Path(explicit_path)
        if not path.is_file():
            raise FileNotFoundError(f"Specified --chrome executable not found: {explicit_path}")
        return str(path)

    env_chrome = os.environ.get("CHROME_PATH")
    if env_chrome and Path(env_chrome).is_file():
        return env_chrome

    preferred = Path("/usr/bin/google-chrome")
    if preferred.is_file() and os.access(preferred, os.X_OK):
        return str(preferred)

    for candidate in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved

    return None


def require_ffmpeg() -> str:
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise RuntimeError("ffmpeg was not found on PATH. Install ffmpeg before rendering or muxing.")
    return ffmpeg_bin


def _format_duration(seconds: float) -> str:
    if seconds < 0:
        seconds = 0.0
    if seconds >= 60.0:
        mins, rem = divmod(seconds, 60.0)
        return f"{int(mins)}m{rem:04.1f}s"
    return f"{seconds:5.1f}s"


@contextlib.contextmanager
def open_stage_page(
    *,
    captions: int,
    chrome_path: str | None,
    verbose: bool = False,
):
    """Launch headless Chromium, load /stage/index.html, and wait until fully ready."""
    if not STAGE_INDEX.is_file():
        raise FileNotFoundError(
            f"Stage HTML not found: {STAGE_INDEX}. "
            "Ensure video/stage/index.html exists before rendering."
        )

    from playwright.sync_api import sync_playwright

    with serve_video_root(VIDEO_DIR, verbose=verbose) as (host, port):
        stage_url = f"http://{host}:{port}/stage/index.html?captions={captions}"
        launch_kwargs: dict = {
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--force-color-profile=srgb",
                "--disable-lcd-text",
                "--autoplay-policy=no-user-gesture-required",
            ],
        }
        if chrome_path:
            launch_kwargs["executable_path"] = chrome_path

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**launch_kwargs)
            try:
                context = browser.new_context(
                    viewport={"width": WIDTH, "height": HEIGHT},
                    device_scale_factor=1,
                )
                page = context.new_page()

                page.on("pageerror", lambda err: print(f"[stage pageerror] {err}", file=sys.stderr))
                page.on(
                    "console",
                    lambda msg: (
                        print(f"[stage console.{msg.type}] {msg.text}", file=sys.stderr)
                        if msg.type == "error" or verbose
                        else None
                    ),
                )

                page.goto(stage_url, wait_until="load", timeout=30_000)
                page.wait_for_function("typeof window.renderFrame === 'function'", timeout=15_000)

                broken_images = page.evaluate(
                    """async () => {
                        if (document.fonts && document.fonts.ready) {
                            await document.fonts.ready;
                        }
                        const imgs = Array.from(document.images);
                        await Promise.all(imgs.map((img) => {
                            if (img.complete) return Promise.resolve();
                            return new Promise((resolve) => {
                                img.addEventListener('load', resolve, { once: true });
                                img.addEventListener('error', resolve, { once: true });
                            });
                        }));
                        await Promise.all(imgs.map((img) => (
                            img.naturalWidth > 0 && typeof img.decode === 'function'
                                ? img.decode().catch(() => {})
                                : Promise.resolve()
                        )));
                        // Flush two animation frames so fonts and decoded bitmaps are ready
                        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
                        return imgs
                            .filter((img) => img.getAttribute('src') && img.naturalWidth === 0)
                            .map((img) => img.getAttribute('src'));
                    }"""
                )
                if broken_images:
                    print(
                        f"warning: broken <img> asset(s) detected on stage: {broken_images}",
                        file=sys.stderr,
                    )

                yield page
            finally:
                browser.close()


def capture_frame_png(page, frame_idx: int) -> bytes:
    """Seek stage deterministically to frame_idx and capture lossless 1080x1080 PNG bytes."""
    page.evaluate("(idx) => window.renderFrame(idx)", frame_idx)
    return page.screenshot(type="png")


def capture_frame(page, frame_idx: int, pipe_format: str = "jpeg") -> bytes:
    """Seek stage deterministically to frame_idx and capture PNG or quality-98 JPEG bytes."""
    page.evaluate("(idx) => window.renderFrame(idx)", frame_idx)
    if pipe_format == "png":
        return page.screenshot(type="png")
    return page.screenshot(type="jpeg", quality=98)


def run_qa_only(
    page,
    *,
    qa_frames: Sequence[int],
    fps: int,
    qa_dir: Path = QA_FRAMES_DIR,
    out_dir: Path = OUT_DIR,
) -> dict[str, Path]:
    """Render curated QA keyframes into video/out/qa_frames/ and build contact sheets."""
    qa_dir.mkdir(parents=True, exist_ok=True)
    for stale in qa_dir.glob("f_*.png"):
        stale.unlink()

    total = len(qa_frames)
    t0 = time.monotonic()
    print(f"Rendering {total} QA keyframes to {qa_dir} ...", flush=True)

    for idx, frame_idx in enumerate(qa_frames, start=1):
        png_bytes = capture_frame_png(page, frame_idx)
        frame_path = qa_dir / f"f_{frame_idx:04d}.png"
        frame_path.write_bytes(png_bytes)
        if idx % 7 == 0 or idx == total:
            elapsed = time.monotonic() - t0
            rate = idx / max(elapsed, 1e-6)
            print(
                f"  [qa {idx:2d}/{total}] f{frame_idx:04d} ({frame_idx / fps:4.1f}s) · {rate:4.1f} fps",
                flush=True,
            )

    if str(VIDEO_DIR) not in sys.path:
        sys.path.insert(0, str(VIDEO_DIR))
    import make_qa_sheet  # noqa: E402

    sheets = make_qa_sheet.build_qa_sheets(frames_dir=qa_dir, out_dir=out_dir, fps=fps)
    elapsed = time.monotonic() - t0
    print(f"QA sheets complete in {elapsed:.1f}s:", flush=True)
    for key, path in sheets.items():
        size_kb = path.stat().st_size / 1024.0
        print(f"  [{key}] {path} ({size_kb:.1f} KiB)", flush=True)
    return sheets


def run_poster(page, *, frame_idx: int, out_path: Path) -> Path:
    """Capture a single crisp lossless 1080x1080 PNG poster frame."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    png_bytes = capture_frame_png(page, frame_idx)
    out_path.write_bytes(png_bytes)
    size_kb = len(png_bytes) / 1024.0
    print(f"Saved poster frame f{frame_idx} -> {out_path} ({size_kb:.1f} KiB)", flush=True)
    return out_path


def run_full_render(
    page,
    *,
    start_frame: int,
    end_frame: int,
    fps: int,
    out_path: Path,
    audio_path: Path | None,
    pipe_format: str = "jpeg",
    verbose: bool = False,
) -> Path:
    """Stream PNG or quality-98 JPEG frames directly into ffmpeg H.264/AAC encoder."""
    ffmpeg_bin = require_ffmpeg()
    if audio_path is not None and not audio_path.is_file():
        raise FileNotFoundError(
            f"Audio track not found: {audio_path}. "
            "Run 'make -C video audio' first, or pass --no-audio."
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    total = end_frame - start_frame + 1
    pipe_vcodec = "png" if pipe_format == "png" else "mjpeg"

    cmd: list[str] = [
        ffmpeg_bin,
        "-y",
        "-loglevel",
        "info" if verbose else "error",
        "-f",
        "image2pipe",
        "-vcodec",
        pipe_vcodec,
        "-r",
        str(fps),
        "-i",
        "-",
    ]

    if audio_path is not None:
        if start_frame > 0:
            cmd.extend(["-ss", f"{start_frame / float(fps):.6f}"])
        cmd.extend(["-i", str(audio_path)])
        cmd.extend(
            [
                "-map", "0:v:0",
                "-map", "1:a:0",
                "-c:v", "libx264",
                "-preset", "medium",
                "-crf", "18",
                "-pix_fmt", "yuv420p",
                "-c:a", "aac",
                "-b:a", "192k",
                "-ar", "48000",
                "-movflags", "+faststart",
                "-shortest",
                str(out_path),
            ]
        )
    else:
        cmd.extend(
            [
                "-map", "0:v:0",
                "-c:v", "libx264",
                "-preset", "medium",
                "-crf", "18",
                "-pix_fmt", "yuv420p",
                "-an",
                "-movflags", "+faststart",
                str(out_path),
            ]
        )

    audio_desc = str(audio_path) if audio_path is not None else "disabled (--no-audio)"
    print(
        f"Rendering frames {start_frame}..{end_frame} ({total} frames, {total / fps:.1f}s @ {fps}fps, pipe={pipe_format}) -> {out_path}",
        flush=True,
    )
    print(f"  Audio: {audio_desc}", flush=True)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    assert proc.stderr is not None

    stderr_chunks: list[bytes] = []

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        for chunk in iter(lambda: proc.stderr.read(4096), b""):
            stderr_chunks.append(chunk)
            if verbose:
                sys.stderr.write(chunk.decode("utf-8", errors="replace"))

    stderr_thread = threading.Thread(target=_drain_stderr, name="ffmpeg-stderr", daemon=True)
    stderr_thread.start()

    t0 = time.monotonic()
    rendered = 0
    try:
        for offset, frame_idx in enumerate(range(start_frame, end_frame + 1), start=1):
            frame_bytes = capture_frame(page, frame_idx, pipe_format=pipe_format)
            try:
                proc.stdin.write(frame_bytes)
            except BrokenPipeError:
                break
            rendered = offset

            if offset % PROGRESS_INTERVAL == 0 or offset == total:
                elapsed = time.monotonic() - t0
                fps_actual = offset / max(elapsed, 1e-6)
                eta = (total - offset) / max(fps_actual, 1e-6)
                pct = (offset / total) * 100.0
                print(
                    f"  [{offset:4d}/{total:4d}] {pct:5.1f}% | "
                    f"{offset / fps:4.1f}s / {total / fps:4.1f}s | "
                    f"{fps_actual:5.1f} fps | elapsed {_format_duration(elapsed)} | ETA {_format_duration(eta)}",
                    flush=True,
                )
    except KeyboardInterrupt:
        print("\nRender interrupted by user; terminating ffmpeg...", file=sys.stderr)
        proc.terminate()
        raise
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass

    retcode = proc.wait()
    stderr_thread.join(timeout=5.0)
    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()

    if retcode != 0 or rendered != total:
        msg = f"ffmpeg encoding failed (exit {retcode}, piped {rendered}/{total} frames)"
        if stderr_text:
            msg = f"{msg}:\n{stderr_text}"
        raise RuntimeError(msg)

    elapsed = time.monotonic() - t0
    size_mb = out_path.stat().st_size / (1024.0 * 1024.0)
    print(
        f"Render complete: {out_path} ({size_mb:.2f} MiB, {total} frames in {elapsed:.1f}s, "
        f"avg {total / max(elapsed, 1e-6):.1f} fps)",
        flush=True,
    )
    return out_path


def run_mux_only(
    *,
    video_in: Path,
    audio_path: Path,
    out_path: Path,
    verbose: bool = False,
) -> Path:
    """Stream-copy existing H.264 video with a new audio track in ~1 second."""
    ffmpeg_bin = require_ffmpeg()
    if not video_in.is_file():
        raise FileNotFoundError(
            f"Input video not found: {video_in}. Run 'make -C video render' first."
        )
    if not audio_path.is_file():
        raise FileNotFoundError(
            f"Input audio not found: {audio_path}. Run 'make -C video audio' first."
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    in_place = out_path.resolve() == video_in.resolve()
    target_path = out_path.with_suffix(".mux_tmp.mp4") if in_place else out_path

    cmd = [
        ffmpeg_bin,
        "-y",
        "-loglevel",
        "info" if verbose else "error",
        "-i",
        str(video_in),
        "-i",
        str(audio_path),
        "-map",
        "0:v",
        "-map",
        "1:a",
        "-c:v",
        "copy",
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        "-ar",
        "48000",
        "-movflags",
        "+faststart",
        "-shortest",
        str(target_path),
    ]

    t0 = time.monotonic()
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        if in_place and target_path.exists():
            target_path.unlink()
        raise RuntimeError(f"ffmpeg mux failed (exit {result.returncode}):\n{result.stderr.strip()}")

    if in_place:
        os.replace(target_path, out_path)

    elapsed = time.monotonic() - t0
    size_mb = out_path.stat().st_size / (1024.0 * 1024.0)
    print(f"Muxed {video_in.name} + {audio_path.name} -> {out_path} ({size_mb:.2f} MiB in {elapsed:.2f}s)", flush=True)
    return out_path


def _parse_qa_frames(raw: str | None) -> list[int]:
    if not raw:
        return list(QA_FRAMES)
    frames: list[int] = []
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            continue
        val = int(tok)
        if not (0 <= val < TOTAL_FRAMES):
            raise ValueError(f"QA frame index out of range 0..{TOTAL_FRAMES - 1}: {val}")
        frames.append(val)
    if not frames:
        raise ValueError("--qa-frames cannot be empty")
    return frames


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render the 1080x1080 Polaron 60s launch film via headless Chromium + ffmpeg."
    )
    parser.add_argument(
        "--qa-only",
        action="store_true",
        help="Render 28 curated keyframes across S01-S07 and build QA contact sheets.",
    )
    parser.add_argument(
        "--qa-frames",
        type=str,
        default=None,
        help="Optional comma-separated frame indices overriding the default 28 QA keyframes.",
    )
    parser.add_argument(
        "--poster",
        action="store_true",
        help=f"Save a crisp 1080x1080 poster PNG (default: {DEFAULT_POSTER_PNG}).",
    )
    parser.add_argument(
        "--poster-frame",
        type=int,
        default=DEFAULT_POSTER_FRAME,
        help=f"Frame index to capture for --poster (default: {DEFAULT_POSTER_FRAME}; e.g. 275 or 1740).",
    )
    parser.add_argument(
        "--mux-only",
        action="store_true",
        help="Skip rendering; stream-copy video and mux with --audio in ~1 second.",
    )
    parser.add_argument(
        "--video-in",
        type=Path,
        default=DEFAULT_VIDEO_MP4,
        help=f"Source MP4 for --mux-only (default: {DEFAULT_VIDEO_MP4}).",
    )
    parser.add_argument(
        "--start-frame",
        type=int,
        default=0,
        help="First frame index inclusive for MP4 render (default: 0).",
    )
    parser.add_argument(
        "--end-frame",
        type=int,
        default=TOTAL_FRAMES - 1,
        help=f"Last frame index inclusive for MP4 render (default: {TOTAL_FRAMES - 1}).",
    )
    parser.add_argument(
        "--fps",
        type=int,
        default=DEFAULT_FPS,
        help=f"Video frame rate (default: {DEFAULT_FPS}).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output path (defaults to polaron_launch_1080x1080.mp4, _vo.mp4 for --mux-only, or _poster.png for --poster).",
    )
    parser.add_argument(
        "--audio",
        type=Path,
        default=DEFAULT_AUDIO_WAV,
        help=f"Audio WAV file to mux into MP4 (default: {DEFAULT_AUDIO_WAV}).",
    )
    parser.add_argument(
        "--no-audio",
        action="store_true",
        help="Encode video-only MP4 without an audio track.",
    )
    parser.add_argument(
        "--captions",
        type=int,
        choices=(0, 1),
        default=1,
        help="Enable (1) or hide (0) burned-in editorial captions on the stage (default: 1).",
    )
    parser.add_argument(
        "--pipe-format",
        choices=("jpeg", "png"),
        default="jpeg",
        help="Image pipe format into ffmpeg: jpeg (quality=98, ~2.5x faster) or png (lossless) (default: jpeg).",
    )
    parser.add_argument(
        "--chrome",
        type=str,
        default=None,
        help="Explicit path to Google Chrome or Chromium executable (auto-detected if omitted).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose HTTP, browser console, and ffmpeg logging.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        if args.mux_only:
            out_path = args.out if args.out is not None else DEFAULT_VO_MP4
            run_mux_only(
                video_in=args.video_in,
                audio_path=args.audio,
                out_path=out_path,
                verbose=args.verbose,
            )
            return 0

        if not (0 <= args.poster_frame < TOTAL_FRAMES):
            raise ValueError(f"--poster-frame must be within 0..{TOTAL_FRAMES - 1}")
        if not (0 <= args.start_frame <= args.end_frame < TOTAL_FRAMES):
            raise ValueError(
                f"Invalid frame range {args.start_frame}..{args.end_frame}; "
                f"expected 0 <= start <= end <= {TOTAL_FRAMES - 1}"
            )
        if args.fps <= 0:
            raise ValueError("--fps must be a positive integer")

        qa_frames = _parse_qa_frames(args.qa_frames) if args.qa_only else []

        # Fail fast before launching Chrome if full-render prerequisites are missing
        is_full_render = not args.qa_only and not args.poster
        audio_path = None if args.no_audio else args.audio
        if is_full_render:
            require_ffmpeg()
            if audio_path is not None and not audio_path.is_file():
                raise FileNotFoundError(
                    f"Audio track not found: {audio_path}. "
                    "Run 'make -C video audio' first, or pass --no-audio."
                )

        chrome_path = detect_chrome_executable(args.chrome)
        if args.verbose:
            print(f"[browser] executable={chrome_path or 'playwright-bundled'}", flush=True)

        with open_stage_page(
            captions=args.captions,
            chrome_path=chrome_path,
            verbose=args.verbose,
        ) as page:
            if args.qa_only:
                run_qa_only(page, qa_frames=qa_frames, fps=args.fps)
                if args.poster:
                    poster_out = args.out if args.out is not None else DEFAULT_POSTER_PNG
                    run_poster(page, frame_idx=args.poster_frame, out_path=poster_out)
                return 0

            if args.poster:
                poster_out = args.out if args.out is not None else DEFAULT_POSTER_PNG
                run_poster(page, frame_idx=args.poster_frame, out_path=poster_out)
                return 0

            video_out = args.out if args.out is not None else DEFAULT_VIDEO_MP4
            run_full_render(
                page,
                start_frame=args.start_frame,
                end_frame=args.end_frame,
                fps=args.fps,
                out_path=video_out,
                audio_path=audio_path,
                pipe_format=args.pipe_format,
                verbose=args.verbose,
            )
            return 0

    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
