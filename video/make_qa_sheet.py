#!/usr/bin/env python3
"""Build archival visual-QA contact sheets from rendered Polaron keyframes.

Reads ``video/out/qa_frames/f_*.png`` and generates:
  - ``video/out/qa_contact_sheet.jpg`` (4x7 full overview at 420x420 tiles, q=92)
  - ``video/out/qa_sheet_part1.jpg``   (S01-S04 high-res detail at 540x540 tiles)
  - ``video/out/qa_sheet_part2.jpg``   (S05-S07 high-res detail at 540x540 tiles)

Each tile is resized with LANCZOS filtering and stamped with a dark-ink
scene/timestamp pill (e.g. ``S01 · 0.0s (f0)``) for rapid visual inspection.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from PIL import Image, ImageDraw, ImageFont

VIDEO_DIR = Path(__file__).resolve().parent
DEFAULT_FRAMES_DIR = VIDEO_DIR / "out" / "qa_frames"
DEFAULT_OUT_DIR = VIDEO_DIR / "out"
DEFAULT_SCRIPT_JSON = VIDEO_DIR / "voiceover_script.json"
DEFAULT_FPS = 30

# Archival Cut-Paper & Letterpress Ink palette (matches STORYBOARD.md)
BG_CANVAS = (239, 233, 220)        # Warm archival mat (#EFE9DC)
BG_HEADER = (27, 26, 24)           # Letterpress ink (#1B1A18)
BG_ROW_BAR = (227, 218, 200)       # Subtle kraft band (#E3DAC8)
TILE_SHADOW = (212, 203, 186)      # Soft physical contact shadow
TILE_BORDER = (43, 41, 38)         # Crisp 1px ink rule
TEXT_CREAM = (250, 247, 240)       # Cream folio (#FAF7F0)
TEXT_MUTED = (201, 190, 168)       # Muted parchment
TEXT_INK = (27, 26, 24)            # Deep letterpress ink
ACCENT_BRASS = (184, 125, 32)      # Polaron brass (#B87D20)
PILL_BG = (27, 26, 24, 232)        # Dark-ink semi-opaque badge
PILL_OUTLINE = (218, 208, 190, 210)

SCENE_ACCENTS: dict[str, tuple[int, int, int]] = {
    "S01": (196, 62, 39),   # Signal vermilion (#C43E27)
    "S02": (184, 125, 32),  # Polaron brass (#B87D20)
    "S03": (30, 78, 140),   # Archival cobalt (#1E4E8C)
    "S04": (30, 78, 140),   # Archival cobalt (#1E4E8C)
    "S05": (23, 105, 90),   # Verdigris seal (#17695A)
    "S06": (196, 62, 39),   # Signal vermilion (#C43E27)
    "S07": (23, 105, 90),   # Verdigris seal (#17695A)
}


@dataclass(frozen=True)
class SceneMeta:
    code: str
    title: str
    start_s: float
    end_s: float
    start_frame: int
    end_frame: int  # exclusive


FALLBACK_SCENES: list[SceneMeta] = [
    SceneMeta("S01", "Hook", 0.0, 5.0, 0, 150),
    SceneMeta("S02", "Reveal", 5.0, 12.0, 150, 360),
    SceneMeta("S03", "Math (MQ)", 12.0, 22.0, 360, 660),
    SceneMeta("S04", "Architecture (VOLEitH)", 22.0, 34.0, 660, 1020),
    SceneMeta("S05", "Lean 4 Proofs", 34.0, 43.0, 1020, 1290),
    SceneMeta("S06", "Hardening & Science", 43.0, 52.0, 1290, 1560),
    SceneMeta("S07", "Live Proof & CTA", 52.0, 60.0, 1560, 1800),
]

FRAME_RE = re.compile(r"f_(\d+)\.png$", re.IGNORECASE)

MONO_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-SemiBold.ttf",
    "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf",
    "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
)

SERIF_FONT_CANDIDATES = (
    "/usr/share/fonts/opentype/ebgaramond/EBGaramond12-Bold.otf",
    "/usr/share/fonts/truetype/liberation/LiberationSerif-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
)


def _load_font(candidates: Sequence[str], size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in candidates:
        if Path(path).is_file():
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def load_scenes(script_path: Path = DEFAULT_SCRIPT_JSON, fps: int = DEFAULT_FPS) -> list[SceneMeta]:
    """Load scene boundaries and titles from voiceover_script.json if available."""
    if not script_path.is_file():
        return list(FALLBACK_SCENES)
    try:
        data = json.loads(script_path.read_text(encoding="utf-8"))
        scenes: list[SceneMeta] = []
        for idx, item in enumerate(data.get("scenes", []), start=1):
            raw_id = str(item.get("id", f"S{idx:02d}"))
            parts = raw_id.split("_", 1)
            code = parts[0] if parts[0].startswith("S") else f"S{idx:02d}"
            title = parts[1].replace("_", " ") if len(parts) > 1 else item.get("banner", code)
            start_s = float(item["start_s"])
            end_s = float(item["end_s"])
            scenes.append(
                SceneMeta(
                    code=code,
                    title=title,
                    start_s=start_s,
                    end_s=end_s,
                    start_frame=round(start_s * fps),
                    end_frame=round(end_s * fps),
                )
            )
        if scenes:
            return scenes
    except (OSError, KeyError, ValueError, json.JSONDecodeError):
        pass
    return list(FALLBACK_SCENES)


def scene_for_frame(frame_idx: int, scenes: Sequence[SceneMeta]) -> SceneMeta:
    for scene in scenes:
        if scene.start_frame <= frame_idx < scene.end_frame:
            return scene
    return scenes[-1]


def discover_frames(frames_dir: Path) -> list[tuple[int, Path]]:
    """Return numerically sorted (frame_idx, path) pairs from frames_dir."""
    if not frames_dir.is_dir():
        return []
    found: list[tuple[int, Path]] = []
    for path in frames_dir.iterdir():
        match = FRAME_RE.search(path.name)
        if match and path.is_file():
            found.append((int(match.group(1)), path))
    found.sort(key=lambda item: item[0])
    return found


def _render_tile(
    frame_idx: int,
    frame_path: Path,
    scene: SceneMeta,
    tile_size: int,
    fps: int,
    pill_font: ImageFont.FreeTypeFont | ImageFont.ImageFont,
) -> Image.Image:
    """Resize a keyframe with LANCZOS and overlay a dark-ink timestamp pill."""
    with Image.open(frame_path) as src:
        tile = src.convert("RGBA").resize((tile_size, tile_size), Image.Resampling.LANCZOS)

    seconds = frame_idx / float(fps)
    label = f"{scene.code} · {seconds:.1f}s (f{frame_idx})"

    overlay = Image.new("RGBA", tile.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)

    bbox = draw.textbbox((0, 0), label, font=pill_font)
    text_w = bbox[2] - bbox[0]
    text_h = bbox[3] - bbox[1]

    pad_x = max(9, tile_size // 42)
    pad_y = max(5, tile_size // 70)
    margin = max(10, tile_size // 42)
    accent_w = max(4, tile_size // 105)
    accent_gap = max(6, tile_size // 65)

    pill_w = accent_w + accent_gap + text_w + pad_x * 2
    pill_h = text_h + pad_y * 2
    x0, y0 = margin, margin
    x1, y1 = x0 + pill_w, y0 + pill_h
    radius = max(5, pill_h // 4)

    draw.rounded_rectangle(
        (x0, y0, x1, y1),
        radius=radius,
        fill=PILL_BG,
        outline=PILL_OUTLINE,
        width=1,
    )

    accent_rgb = SCENE_ACCENTS.get(scene.code, ACCENT_BRASS)
    bar_x0 = x0 + max(5, pad_x // 2)
    bar_y0 = y0 + max(4, pad_y - 1)
    bar_y1 = y1 - max(4, pad_y - 1)
    draw.rounded_rectangle(
        (bar_x0, bar_y0, bar_x0 + accent_w, bar_y1),
        radius=max(1, accent_w // 2),
        fill=(*accent_rgb, 255),
    )

    text_x = bar_x0 + accent_w + accent_gap
    text_y = (y0 + y1) / 2.0
    draw.text((text_x, text_y), label, font=pill_font, fill=(*TEXT_CREAM, 255), anchor="lm")

    composed = Image.alpha_composite(tile, overlay).convert("RGB")
    return composed


def _build_grid_sheet(
    frames: Sequence[tuple[int, Path]],
    scenes: Sequence[SceneMeta],
    out_path: Path,
    *,
    title: str,
    subtitle: str,
    tile_size: int,
    cols: int = 4,
    fps: int = DEFAULT_FPS,
    quality: int = 92,
) -> Path:
    """Stitch frames into an archival contact sheet with optional scene row strips."""
    if not frames:
        raise ValueError(f"No frames supplied for {out_path.name}")

    # Group into scene rows if every scene present has <= cols frames; otherwise pack flat.
    grouped_rows: list[tuple[SceneMeta | None, list[tuple[int, Path]]]] = []
    by_scene: dict[str, list[tuple[int, Path]]] = {}
    scene_order: list[SceneMeta] = []
    for fidx, fpath in frames:
        sc = scene_for_frame(fidx, scenes)
        if sc.code not in by_scene:
            by_scene[sc.code] = []
            scene_order.append(sc)
        by_scene[sc.code].append((fidx, fpath))

    use_scene_rows = all(len(by_scene[sc.code]) <= cols for sc in scene_order)
    if use_scene_rows:
        for sc in scene_order:
            grouped_rows.append((sc, by_scene[sc.code]))
    else:
        for i in range(0, len(frames), cols):
            grouped_rows.append((None, list(frames[i : i + cols])))

    margin_x = 28
    margin_bottom = 28
    gutter_x = max(14, tile_size // 28)
    gutter_y = max(16, tile_size // 26)
    header_h = max(72, tile_size // 6)
    row_strip_h = max(28, tile_size // 16) if use_scene_rows else 0
    row_strip_gap = 8 if use_scene_rows else 0

    sheet_w = margin_x * 2 + cols * tile_size + (cols - 1) * gutter_x
    rows_total_h = len(grouped_rows) * (row_strip_h + row_strip_gap + tile_size) + max(0, len(grouped_rows) - 1) * gutter_y
    sheet_h = header_h + gutter_y + rows_total_h + margin_bottom

    canvas = Image.new("RGB", (sheet_w, sheet_h), BG_CANVAS)
    draw = ImageDraw.Draw(canvas)

    title_font = _load_font(SERIF_FONT_CANDIDATES, max(26, tile_size // 15))
    sub_font = _load_font(MONO_FONT_CANDIDATES, max(12, tile_size // 34))
    strip_font = _load_font(MONO_FONT_CANDIDATES, max(12, tile_size // 34))
    pill_font = _load_font(MONO_FONT_CANDIDATES, max(13, tile_size // 31))

    # Top letterpress header bar
    draw.rectangle((0, 0, sheet_w, header_h), fill=BG_HEADER)
    draw.rectangle((0, header_h - 3, sheet_w, header_h), fill=ACCENT_BRASS)
    draw.text((margin_x, header_h * 0.36), title, font=title_font, fill=TEXT_CREAM, anchor="lm")
    draw.text((margin_x, header_h * 0.74), subtitle, font=sub_font, fill=TEXT_MUTED, anchor="lm")

    badge_right = f"{len(frames)} FRAMES · {tile_size}×{tile_size}px"
    draw.text((sheet_w - margin_x, header_h * 0.52), badge_right, font=sub_font, fill=TEXT_MUTED, anchor="rm")

    y_cursor = header_h + gutter_y
    for scene_meta, row_items in grouped_rows:
        if scene_meta is not None:
            accent_rgb = SCENE_ACCENTS.get(scene_meta.code, ACCENT_BRASS)
            strip_x0 = margin_x
            strip_x1 = sheet_w - margin_x
            strip_y0 = y_cursor
            strip_y1 = y_cursor + row_strip_h
            draw.rectangle((strip_x0, strip_y0, strip_x1, strip_y1), fill=BG_ROW_BAR)
            draw.rectangle((strip_x0, strip_y0, strip_x0 + 5, strip_y1), fill=accent_rgb)
            strip_label = (
                f"{scene_meta.code} · {scene_meta.title.upper()}   "
                f"[{scene_meta.start_s:.1f}–{scene_meta.end_s:.1f}s · f{scene_meta.start_frame}–f{scene_meta.end_frame - 1}]"
            )
            draw.text(
                (strip_x0 + 14, (strip_y0 + strip_y1) / 2.0),
                strip_label,
                font=strip_font,
                fill=TEXT_INK,
                anchor="lm",
            )
            y_cursor = strip_y1 + row_strip_gap

        for col_idx, (frame_idx, frame_path) in enumerate(row_items):
            sc = scene_meta if scene_meta is not None else scene_for_frame(frame_idx, scenes)
            tile = _render_tile(frame_idx, frame_path, sc, tile_size, fps, pill_font)

            x0 = margin_x + col_idx * (tile_size + gutter_x)
            y0 = y_cursor
            # Subtle bottom-right contact shadow matching top-left key light
            draw.rectangle((x0 + 3, y0 + 3, x0 + tile_size + 3, y0 + tile_size + 3), fill=TILE_SHADOW)
            canvas.paste(tile, (x0, y0))
            draw.rectangle((x0, y0, x0 + tile_size - 1, y0 + tile_size - 1), outline=TILE_BORDER, width=1)

        y_cursor += tile_size + gutter_y

    out_path.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_path, format="JPEG", quality=quality, subsampling=0, optimize=True)
    return out_path


def build_qa_sheets(
    frames_dir: Path = DEFAULT_FRAMES_DIR,
    out_dir: Path = DEFAULT_OUT_DIR,
    fps: int = DEFAULT_FPS,
    quality: int = 92,
    script_path: Path = DEFAULT_SCRIPT_JSON,
) -> dict[str, Path]:
    """Generate the full 4x7 overview sheet and two high-res half-sheets."""
    frames = discover_frames(frames_dir)
    if not frames:
        raise FileNotFoundError(
            f"No QA frame PNGs (f_*.png) found in {frames_dir}. "
            "Run 'python3 video/render_video.py --qa-only' first."
        )

    scenes = load_scenes(script_path=script_path, fps=fps)
    outputs: dict[str, Path] = {}

    # 1. Full archival overview sheet (4x7 at 420x420)
    full_path = out_dir / "qa_contact_sheet.jpg"
    _build_grid_sheet(
        frames,
        scenes,
        full_path,
        title="POLARON · 60s Launch Film Visual QA Contact Sheet",
        subtitle="Full Cut Overview · S01–S07 · 1080×1080 @ 30fps · Archival Cut-Paper & Letterpress Ink",
        tile_size=420,
        cols=4,
        fps=fps,
        quality=quality,
    )
    outputs["full"] = full_path

    # 2. High-res Part 1: S01–S04 (540x540)
    part1_codes = {"S01", "S02", "S03", "S04"}
    part1_frames = [(idx, p) for idx, p in frames if scene_for_frame(idx, scenes).code in part1_codes]
    if part1_frames:
        part1_path = out_dir / "qa_sheet_part1.jpg"
        _build_grid_sheet(
            part1_frames,
            scenes,
            part1_path,
            title="POLARON · Visual QA Sheet Part 1 (S01-S04)",
            subtitle="High-Res Inspection · Hook, Reveal, Math (MQ) & VOLE-in-the-Head · 0.0–34.0s",
            tile_size=540,
            cols=4,
            fps=fps,
            quality=quality,
        )
        outputs["part1"] = part1_path

    # 3. High-res Part 2: S05–S07 (540x540)
    part2_codes = {"S05", "S06", "S07"}
    part2_frames = [(idx, p) for idx, p in frames if scene_for_frame(idx, scenes).code in part2_codes]
    if part2_frames:
        part2_path = out_dir / "qa_sheet_part2.jpg"
        _build_grid_sheet(
            part2_frames,
            scenes,
            part2_path,
            title="POLARON · Visual QA Sheet Part 2 (S05-S07)",
            subtitle="High-Res Inspection · Lean 4 Proofs, Hardening & Live Proof CTA · 34.0–60.0s",
            tile_size=540,
            cols=4,
            fps=fps,
            quality=quality,
        )
        outputs["part2"] = part2_path

    return outputs


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stitch rendered Polaron QA keyframes into archival contact sheets."
    )
    parser.add_argument(
        "--frames-dir",
        type=Path,
        default=DEFAULT_FRAMES_DIR,
        help=f"Directory containing f_XXXX.png keyframes (default: {DEFAULT_FRAMES_DIR})",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=f"Output directory for contact sheet JPEGs (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument(
        "--fps",
        type=int,
        default=DEFAULT_FPS,
        help=f"Film frame rate used for timestamp labels (default: {DEFAULT_FPS})",
    )
    parser.add_argument(
        "--quality",
        type=int,
        default=92,
        help="JPEG output quality 1-100 (default: 92)",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        outputs = build_qa_sheets(
            frames_dir=args.frames_dir,
            out_dir=args.out_dir,
            fps=args.fps,
            quality=args.quality,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    for key, path in outputs.items():
        size_kb = path.stat().st_size / 1024.0
        print(f"  [qa-sheet:{key}] {path} ({size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
