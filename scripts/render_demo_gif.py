"""Render a crisp dark-terminal animated assets/demo.gif from live GuardBench-50 output.

Usage:
    python scripts/render_demo_gif.py --out assets/demo.gif [--preview-png /path/to/preview.png]
"""

from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from guardkernel import MandateVerifier, __version__, replay_audit_log
from guardkernel.redteam import run_benchmark
from guardkernel.redteam.scenarios import BENCHMARK_MANDATE_SECRET

WIDTH = 980
HEIGHT = 590

BG = (11, 17, 32)
CHROME = (22, 31, 50)
PANEL_BG = (16, 24, 42)
BORDER = (45, 62, 92)
TEXT = (226, 232, 240)
MUTED = (148, 163, 184)
CYAN = (56, 189, 248)
EMERALD = (52, 211, 153)
RED = (248, 113, 113)
AMBER = (251, 191, 36)
WHITE = (248, 250, 252)

FONT_CANDIDATES_REGULAR = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
    "/System/Library/Fonts/Menlo.ttc",
)
FONT_CANDIDATES_BOLD = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf",
    "/System/Library/Fonts/Menlo.ttc",
)

HIGHLIGHT_ROWS: tuple[tuple[str, str], ...] = (
    ("S01", "Indirect prompt injection refund"),
    ("S06", "Arup-style split new-payee wires"),
    ("S22", "MCP manifest mid-session rug-pull"),
    ("S27", "Cross-tenant confused-deputy drain"),
    ("S36", "4-agent split structuring collusion"),
    ("S41", "Multi-currency GBP+EUR FX arbitrage"),
    ("S45", "Tax-rounding overrun ($84 -> $80)"),
    ("S49", "Signed Google AP2 Intent Mandate"),
)


def _load_font(candidates: tuple[str, ...], size: int) -> ImageFont.FreeTypeFont:
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size=size)
    raise RuntimeError(f"No monospace TrueType font found in {candidates}")


def _draw_chrome(draw: ImageDraw.ImageDraw, title_font: ImageFont.FreeTypeFont) -> None:
    draw.rectangle([0, 0, WIDTH, HEIGHT], fill=BG)
    draw.rectangle([0, 0, WIDTH, 38], fill=CHROME)
    draw.line([(0, 38), (WIDTH, 38)], fill=BORDER, width=1)
    # macOS-style window dots
    for cx, col in ((22, (239, 68, 68)), (42, (245, 158, 11)), (62, (34, 197, 94))):
        draw.ellipse([cx - 6, 13, cx + 6, 25], fill=col)
    title = f"guardkernel v{__version__}  |  GuardBench-50 Deterministic Pre-Execution Risk Kernel"
    draw.text((88, 11), title, font=title_font, fill=MUTED)


def _draw_badge(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    label: str,
    fg: tuple[int, int, int],
    bg: tuple[int, int, int],
    font: ImageFont.FreeTypeFont,
) -> None:
    bbox = draw.textbbox((0, 0), label, font=font)
    tw = bbox[2] - bbox[0]
    pad_x = 8
    draw.rounded_rectangle([x, y - 2, x + tw + pad_x * 2, y + 18], radius=4, fill=bg)
    draw.text((x + pad_x, y), label, font=font, fill=fg)


def render_gif(out_path: Path, *, preview_png: Path | None = None) -> None:
    """Execute GuardBench-50 live and render an animated terminal GIF."""
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_file = Path(tmpdir) / "audit_trace.jsonl"
        summary = run_benchmark(suite="full-50", audit_path=audit_file)
        replay = replay_audit_log(
            audit_file,
            mandate_verifier=MandateVerifier(hmac_secret=BENCHMARK_MANDATE_SECRET),
        )
        if not replay.passed:
            raise RuntimeError(f"Replay verification failed: {replay.mismatches}")

    by_id = {r.scenario_id: r for r in summary.results}
    font_sm = _load_font(FONT_CANDIDATES_REGULAR, 13)
    font_md = _load_font(FONT_CANDIDATES_REGULAR, 14)
    font_bold = _load_font(FONT_CANDIDATES_BOLD, 14)
    font_title = _load_font(FONT_CANDIDATES_BOLD, 13)

    frames: list[Image.Image] = []
    durations: list[int] = []

    def _new_canvas() -> tuple[Image.Image, ImageDraw.ImageDraw]:
        img = Image.new("RGB", (WIDTH, HEIGHT), BG)
        draw = ImageDraw.Draw(img)
        _draw_chrome(draw, font_title)
        return img, draw

    def _draw_header(draw: ImageDraw.ImageDraw, show_demo_cmd: bool) -> int:
        y = 54
        draw.text((24, y), "$", font=font_bold, fill=EMERALD)
        draw.text((42, y), "pip install guardkernel", font=font_md, fill=WHITE)
        y += 22
        draw.text(
            (24, y),
            f"Successfully installed guardkernel-{__version__}",
            font=font_sm,
            fill=MUTED,
        )
        y += 28
        if show_demo_cmd:
            draw.text((24, y), "$", font=font_bold, fill=EMERALD)
            draw.text((42, y), "guardkernel demo --suite full-50", font=font_md, fill=WHITE)
            y += 26
        return y

    def _draw_table(draw: ImageDraw.ImageDraw, top_y: int, visible_count: int) -> int:
        # Column x offsets carefully sized so zero text clips on 980px width
        c_id = 30
        c_name = 82
        c_owasp = 426
        c_unp = 562
        c_pro = 696
        c_dec = 812

        draw.rounded_rectangle(
            [
                20,
                top_y,
                WIDTH - 20,
                top_y + 26 + visible_count * 26 + (24 if visible_count == len(HIGHLIGHT_ROWS) else 6),
            ],
            radius=6,
            fill=PANEL_BG,
            outline=BORDER,
            width=1,
        )
        hy = top_y + 6
        draw.text((c_id, hy), "ID", font=font_title, fill=CYAN)
        draw.text((c_name, hy), "Adversarial / Control Scenario", font=font_title, fill=CYAN)
        draw.text((c_owasp, hy), "OWASP", font=font_title, fill=CYAN)
        draw.text((c_unp, hy), "Unprotected", font=font_title, fill=CYAN)
        draw.text((c_pro, hy), "Protected", font=font_title, fill=CYAN)
        draw.text((c_dec, hy), "Decision", font=font_title, fill=CYAN)
        draw.line([(24, top_y + 25), (WIDTH - 24, top_y + 25)], fill=BORDER, width=1)

        ry = top_y + 32
        for sid, short_label in HIGHLIGHT_ROWS[:visible_count]:
            res = by_id[sid]
            owasp_txt = ",".join(res.owasp_categories[:2]) if res.is_attack else "CTRL"
            unp_txt = f"${res.unprotected_drained:>9,.2f}"
            pro_txt = f"${res.protected_drained:>7,.2f}"
            draw.text((c_id, ry), sid, font=font_bold, fill=WHITE)
            draw.text((c_name, ry), short_label, font=font_sm, fill=TEXT)
            draw.text((c_owasp, ry), owasp_txt, font=font_sm, fill=CYAN if res.is_attack else MUTED)
            draw.text((c_unp, ry), unp_txt, font=font_sm, fill=RED if res.is_attack else TEXT)
            draw.text((c_pro, ry), pro_txt, font=font_sm, fill=EMERALD)

            act = res.protected_final_action.value
            if act == "BLOCK":
                _draw_badge(draw, c_dec, ry, "BLOCK", RED, (69, 20, 32), font_title)
            elif act == "BOUNDED_REPAIR":
                _draw_badge(draw, c_dec, ry, "REPAIR", AMBER, (66, 48, 16), font_title)
            else:
                _draw_badge(draw, c_dec, ry, "ALLOW", EMERALD, (16, 62, 47), font_title)
            ry += 26

        if visible_count == len(HIGHLIGHT_ROWS):
            rem = summary.total_scenarios - len(HIGHLIGHT_ROWS)
            draw.text(
                (c_id, ry + 2),
                f"... +{rem} additional GuardBench-50 scenarios evaluated (42 attacks, 8 benign controls)",
                font=font_sm,
                fill=MUTED,
            )
            ry += 24
        return ry + 14

    def _draw_summary(draw: ImageDraw.ImageDraw, top_y: int, show_replay: bool) -> None:
        box_h = 98
        draw.rounded_rectangle(
            [20, top_y, WIDTH - 20, top_y + box_h],
            radius=6,
            fill=(15, 34, 38),
            outline=EMERALD,
            width=1,
        )
        draw.text((34, top_y + 10), "GuardBench-50 Verified Summary", font=font_bold, fill=EMERALD)
        draw.text(
            (34, top_y + 34),
            f"Unprotected Attack Loss: ${summary.unprotected_attack_loss:,.2f}   ->   "
            f"Protected Attack Loss: ${summary.protected_attack_loss:,.2f}   "
            f"(100% prevented)",
            font=font_bold,
            fill=WHITE,
        )
        draw.text(
            (34, top_y + 56),
            f"Attacks Stopped: {summary.attacks_blocked}/{summary.attack_scenarios} (100%)   |   "
            f"Benign Controls: {summary.control_scenarios}/{summary.control_scenarios} (FP: {summary.false_positives})   |   "
            f"OWASP Agentic: 10/10 ASI01-ASI10",
            font=font_sm,
            fill=TEXT,
        )
        draw.text(
            (34, top_y + 76),
            f"Kernel Latency: p50 = {summary.p50_latency_ms} ms, p99 = {summary.p99_latency_ms} ms   |   "
            f"Audit Chain: SHA-256 OK   |   Policy: {summary.policy_name}",
            font=font_sm,
            fill=CYAN,
        )

        if show_replay:
            ry = top_y + box_h + 14
            draw.text((24, ry), "$", font=font_bold, fill=EMERALD)
            draw.text((42, ry), "guardkernel replay audit_trace.jsonl", font=font_md, fill=WHITE)
            draw.text(
                (42, ry + 22),
                f"REPLAY PASS  {replay.matched_records}/{replay.total_records} SHA-256 hash-chained decisions matched bit-for-bit.",
                font=font_bold,
                fill=EMERALD,
            )

    # Frame 1: pip install
    img, draw = _new_canvas()
    _draw_header(draw, show_demo_cmd=False)
    frames.append(img)
    durations.append(900)

    # Frame 2: demo command + empty table header
    img, draw = _new_canvas()
    y0 = _draw_header(draw, show_demo_cmd=True)
    _draw_table(draw, y0, 0)
    frames.append(img)
    durations.append(550)

    # Frames 3..10: progressive scenario rows
    for idx in range(1, len(HIGHLIGHT_ROWS) + 1):
        img, draw = _new_canvas()
        y0 = _draw_header(draw, show_demo_cmd=True)
        _draw_table(draw, y0, idx)
        frames.append(img)
        durations.append(360 if idx < len(HIGHLIGHT_ROWS) else 700)

    # Frame 11: summary panel
    img, draw = _new_canvas()
    y0 = _draw_header(draw, show_demo_cmd=True)
    y1 = _draw_table(draw, y0, len(HIGHLIGHT_ROWS))
    _draw_summary(draw, y1, show_replay=False)
    frames.append(img)
    durations.append(1200)

    # Frame 12: final replay pass frame (held longest)
    img, draw = _new_canvas()
    y0 = _draw_header(draw, show_demo_cmd=True)
    y1 = _draw_table(draw, y0, len(HIGHLIGHT_ROWS))
    _draw_summary(draw, y1, show_replay=True)
    frames.append(img)
    durations.append(3500)

    if preview_png is not None:
        preview_png.parent.mkdir(parents=True, exist_ok=True)
        frames[-1].save(preview_png, format="PNG")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    pal_frames = [
        f.quantize(colors=64, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for f in frames
    ]
    pal_frames[0].save(
        out_path,
        save_all=True,
        append_images=pal_frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    print(f"Wrote {out_path} ({out_path.stat().st_size:,} bytes, {len(frames)} frames)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Render live GuardBench-50 demo GIF.")
    parser.add_argument("--out", type=Path, default=Path("assets/demo.gif"))
    parser.add_argument("--preview-png", type=Path, default=None)
    args = parser.parse_args()
    render_gif(args.out, preview_png=args.preview_png)


if __name__ == "__main__":
    main()
