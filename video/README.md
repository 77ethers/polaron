# Polaron 60-Second Launch Film Pipeline

Deterministic `1080 × 1080` (1:1 HD Square, `30 fps`, `60.0 s`, `1,800` frames) launch film rendered in an **Archival Cut-Paper & Letterpress Ink** aesthetic.

Instead of relying on screen-recording timers, `render_video.py` serves `video/` over an ephemeral `127.0.0.1` HTTP server, drives `stage/index.html` frame-by-frame via Playwright (`window.renderFrame(0..1799)`), and pipes lossless PNGs straight into `ffmpeg` (`libx264`, `-crf 18`, `yuv420p`, `+faststart`, 48 kHz stereo AAC) so typography, equations, and deckled paper edges stay razor-sharp.

## Directory Layout

| Path | Role |
|---|---|
| `STORYBOARD.md` | Creative spec, color palette, 7-scene cut sheet (`S01`–`S07`), and verification checklist |
| `voiceover_script.json` | Exact scene boundaries (`0.0–60.0 s`), captions, narration copy, and delivery notes |
| `stage/index.html` | Self-contained 1080×1080 stage exposing `window.renderFrame(frameIdx)` and `?captions=0\|1` |
| `assets/` | Captured live screenshots of the Polaron WebAssembly playground (`playground_verifier.png`) |
| `build_audio.py` | Procedural acoustic bed + SFX synthesizer (`out/audio_mix.wav`), with VO ducking & optional Gemini SFX |
| `render_video.py` | Headless Chrome Playwright renderer (`--qa-only`, `--poster`, full MP4 pipe, `--mux-only`) |
| `make_qa_sheet.py` | Builds the 4×7 overview sheet and two high-res half-sheets from `out/qa_frames/` |
| `Makefile` | Turnkey build entry points (`qa`, `poster`, `audio`, `render`, `mux`, `clean`) |
| `out/` | Generated build outputs (git-ignored/disposable via `make -C video clean`) |

## Prerequisites

- **Python 3.10+** with `playwright` and `Pillow` (`PIL`)
- **Google Chrome or Chromium** (`/usr/bin/google-chrome` auto-detected, or override with `CHROME_PATH` / `--chrome`)
- **`ffmpeg`** with `libx264` and `aac` encoders

## Quickstart

Run all commands from the repository root with `make -C video <target>` (or omit `-C video` when already inside `video/`).

### 1. Visual QA Contact Sheets (Fast Inspection)

Renders 28 curated keyframes (4 per scene across `S01`–`S07`) into `video/out/qa_frames/f_XXXX.png` and stitches three archival contact sheets with dark-ink timestamp pills:

```bash
make -C video qa
```

Outputs:
- `video/out/qa_contact_sheet.jpg` — full 4×7 overview (`420×420` tiles, JPEG quality 92)
- `video/out/qa_sheet_part1.jpg` — high-res `S01`–`S04` (`540×540` tiles)
- `video/out/qa_sheet_part2.jpg` — high-res `S05`–`S07` (`540×540` tiles)

### 2. Full 60-Second MP4 Render

Synthesizes `video/out/audio_mix.wav` and streams all `1,800` frames into `video/out/polaron_launch_1080x1080.mp4`:

```bash
make -C video render
```

Capture a crisp `1080×1080` PNG poster frame (default frame `275`, or e.g. `1740` for the S07 live workbench lockup):

```bash
make -C video poster
make -C video poster POSTER_FRAME=1740
```

For fast single-scene iteration without rendering all 1,800 frames:

```bash
python3 video/render_video.py --start-frame 150 --end-frame 359 --no-audio --out video/out/s02_preview.mp4
```

### 3. Swap In Your Own Recorded or TTS Voiceover (~1 Second)

Record or synthesize narration against the exact scene windows in `voiceover_script.json`, then rebuild the ducked audio mix and stream-copy the existing video track with zero frame re-encoding:

```bash
make -C video mux VO=my_voice.wav
```

- Output: `video/out/polaron_launch_1080x1080_vo.mp4`
- Because `make -C video` executes inside `video/`, pass either an absolute path (`VO=/path/to/my_voice.wav`) or a path relative to `video/` (e.g., drop the file at `video/out/voiceover.wav` and run `make -C video mux VO=out/voiceover.wav`).

### 4. Optional Gemini Acoustic / SFX Enhancement (`tezi` Environment)

When `GEMINI_API_KEY` is exported (for example, inside the `tezi` environment), enable Gemini-enhanced SFX during audio generation:

```bash
GEMINI_SFX=1 make -C video audio
# Or pass the key inline and run a full render:
GEMINI_API_KEY="$GEMINI_API_KEY" GEMINI_SFX=1 make -C video render
```

### 5. Toggle Burned-In Captions

Editorial captions are enabled by default (`?captions=1`). Pass `CAPTIONS=0` to produce a clean caption-free master (for platforms with native SRT/VTT tracks or custom dubs):

```bash
CAPTIONS=0 make -C video qa
CAPTIONS=0 make -C video render
```

### 6. Clean Build Artifacts

```bash
make -C video clean
```
