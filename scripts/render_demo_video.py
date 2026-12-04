"""Render the real terminal demo transcript into an MP4 walkthrough.

This does not re-enact the demo: it reads ``docs/demo_transcript.txt``, which is
the captured output of ``NO_COLOR=1 ./scripts/demo.sh`` against the live API,
and lays those exact lines out as a terminal screencast.

Usage:
    .venv/bin/python scripts/render_demo_video.py \
        --transcript docs/demo_transcript.txt --output docs/demo.mp4
"""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

import imageio.v2 as imageio
import numpy as np
from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 1280, 720
FPS = 15
PAGE_SECONDS = 5.6
TITLE_SECONDS = 6.0
SUMMARY_SECONDS = 10.0
FADE_SECONDS = 0.35

BG = (13, 17, 23)
PANEL = (13, 17, 23)
TITLEBAR = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (201, 209, 217)
MUTED = (139, 148, 158)
ACCENT = (88, 166, 255)
CYAN = (86, 212, 221)
GREEN = (126, 231, 135)
YELLOW = (227, 179, 65)
ORANGE = (255, 166, 87)
RED = (255, 123, 114)
PURPLE = (210, 168, 255)

MONO_PATH = "/System/Library/Fonts/SFNSMono.ttf"
SANS_PATH = "/System/Library/Fonts/SFNS.ttf"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
SECTION_RE = re.compile(r"^==\s+(.*?)\s+==$")
TOKEN_RE = re.compile(
    r'("(?:\\.|[^"\\])*")(\s*:)?'
    r"|\b(true|false|null)\b"
    r"|(?<![\w\"])(-?\d+(?:\.\d+)?)"
    r"|(<REDACTED: [A-Z_]+>)"
)
WRAP_TOKEN_RE = re.compile(r"<REDACTED: [A-Z_]+>|\S+\s*")


@dataclass
class Page:
    kind: str  # "title" | "terminal" | "summary"
    title: str = ""
    lines: Optional[List[str]] = None
    chapter: int = 0


def load_font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def wrap_line(text: str, font: ImageFont.FreeTypeFont, max_width: float) -> List[str]:
    """Word-aware wrap that preserves JSON indentation and hard-splits long runs."""
    if not text:
        return [""]

    stripped = text.lstrip(" ")
    indent = text[: len(text) - len(stripped)]
    prefix = indent if len(indent) <= 12 else ""

    def split_long(token: str, lead: str) -> List[str]:
        pieces: List[str] = []
        current = lead
        for char in token:
            if current.strip() and font.getlength(current + char) > max_width:
                pieces.append(current.rstrip())
                current = "  " + char
            else:
                current += char
        if current.strip():
            pieces.append(current.rstrip())
        return pieces

    lines: List[str] = []
    current = prefix
    for token in WRAP_TOKEN_RE.findall(stripped):
        if font.getlength(token.rstrip()) > max_width:
            if current.strip():
                lines.append(current.rstrip())
            pieces = split_long(token.strip(), "  ")
            lines.extend(pieces[:-1])
            current = pieces[-1] if pieces else ""
            continue

        candidate = current + token
        if font.getlength(candidate.rstrip()) > max_width and current.strip():
            lines.append(current.rstrip())
            current = "  " + token.lstrip()
        else:
            current = candidate

    if current.strip() or not lines:
        lines.append(current.rstrip())
    return lines


def parse_sections(transcript: str) -> List[Tuple[str, List[str]]]:
    sections: List[Tuple[str, List[str]]] = []
    title = "Environment"
    body: List[str] = []

    for raw in transcript.splitlines():
        line = strip_ansi(raw).rstrip()
        match = SECTION_RE.match(line)
        if match:
            if body and any(item.strip() for item in body):
                sections.append((title, body))
            title = match.group(1)
            body = []
        else:
            body.append(line)

    if body and any(item.strip() for item in body):
        sections.append((title, body))

    cleaned: List[Tuple[str, List[str]]] = []
    for name, lines in sections:
        while lines and not lines[0].strip():
            lines.pop(0)
        while lines and not lines[-1].strip():
            lines.pop()
        if lines:
            cleaned.append((name, lines))
    return cleaned


def build_pages(transcript: str) -> List[Page]:
    sections = parse_sections(transcript)
    # The first section is just environment noise; the title slide covers it.
    if sections and sections[0][0].startswith("Guardian Integration Gateway"):
        sections = sections[1:]

    body_font = load_font(MONO_PATH, 14)
    content_width = WIDTH - 2 * 64 - 28
    max_lines = 27

    pages: List[Page] = [Page(kind="title")]
    chapter = 0
    for name, lines in sections:
        if name.lower().startswith("demo complete"):
            continue
        chapter += 1
        if re.match(r"^\d+\.", name):
            display_name = name
        else:
            display_name = f"{chapter}. {name}"
        wrapped: List[str] = []
        for line in lines:
            wrapped.extend(wrap_line(line, body_font, content_width))

        chunks = [wrapped[i : i + max_lines] for i in range(0, len(wrapped), max_lines)]
        for index, chunk in enumerate(chunks):
            suffix = " (cont.)" if index > 0 else ""
            pages.append(
                Page(
                    kind="terminal",
                    title=f"{display_name}{suffix}",
                    lines=chunk,
                    chapter=chapter,
                )
            )

    pages.append(Page(kind="summary"))
    return pages


def draw_background(draw: ImageDraw.ImageDraw) -> None:
    draw.rectangle([0, 0, WIDTH, HEIGHT], fill=(11, 15, 22))
    # Subtle grid.
    for x in range(0, WIDTH, 40):
        draw.line([(x, 0), (x, HEIGHT)], fill=(16, 21, 30), width=1)
    for y in range(0, HEIGHT, 40):
        draw.line([(0, y), (WIDTH, y)], fill=(16, 21, 30), width=1)


def draw_window(draw: ImageDraw.ImageDraw, page: Page, chapter_count: int) -> Tuple[int, int, int]:
    draw.rounded_rectangle(
        [36, 24, WIDTH - 36, HEIGHT - 34],
        radius=14,
        fill=PANEL,
        outline=BORDER,
        width=1,
    )
    draw.rounded_rectangle(
        [36, 24, WIDTH - 36, 66],
        radius=14,
        fill=TITLEBAR,
        outline=BORDER,
        width=1,
    )
    draw.rectangle([36, 52, WIDTH - 36, 66], fill=TITLEBAR)

    for i, color in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        draw.ellipse([54 + i * 20, 39, 66 + i * 20, 51], fill=color)

    title_font = load_font(MONO_PATH, 12)
    window_title = "guardian-gateway  -  ./scripts/demo.sh"
    title_w = title_font.getlength(window_title)
    draw.text(
        ((WIDTH - title_w) / 2, 38),
        window_title,
        font=title_font,
        fill=MUTED,
    )

    pill_font = load_font(MONO_PATH, 11)
    pill_text = "localhost:8000"
    pill_w = pill_font.getlength(pill_text) + 20
    draw.rounded_rectangle(
        [WIDTH - 72 - pill_w, 34, WIDTH - 60, 56],
        radius=11,
        fill=(20, 32, 24),
        outline=(46, 160, 67),
        width=1,
    )
    draw.text(
        (WIDTH - 72 - pill_w + 10, 38),
        pill_text,
        font=pill_font,
        fill=(126, 231, 135),
    )

    header_font = load_font(MONO_PATH, 15)
    header = f"> {page.title}"
    draw.text((64, 84), header, font=header_font, fill=CYAN)
    draw.line([(64, 110), (WIDTH - 64, 110)], fill=(33, 40, 51), width=1)

    draw.text(
        (64, HEIGHT - 58),
        "Guardian Integration Gateway  -  live API session",
        font=load_font(MONO_PATH, 11),
        fill=MUTED,
    )
    counter = f"{page.chapter}/{chapter_count}"
    draw.text(
        (WIDTH - 64 - load_font(MONO_PATH, 11).getlength(counter), HEIGHT - 58),
        counter,
        font=load_font(MONO_PATH, 11),
        fill=MUTED,
    )
    return 64, 128, WIDTH - 64 - 64


def draw_rich_line(
    draw: ImageDraw.ImageDraw,
    x: float,
    y: float,
    line: str,
    font: ImageFont.FreeTypeFont,
) -> None:
    cursor = x
    position = 0

    def put(text: str, color) -> None:
        nonlocal cursor
        if not text:
            return
        draw.text((cursor, y), text, font=font, fill=color)
        cursor += font.getlength(text)

    for match in TOKEN_RE.finditer(line):
        put(line[position : match.start()], TEXT)
        if match.group(1) is not None:
            if match.group(2):
                put(match.group(1), (121, 192, 255))  # JSON key
                put(match.group(2), TEXT)
            else:
                put(match.group(1), GREEN)  # string value
        elif match.group(3) is not None:
            put(match.group(3), PURPLE)
        elif match.group(4) is not None:
            put(match.group(4), ORANGE)
        elif match.group(5) is not None:
            put(match.group(5), RED)
        position = match.end()
    put(line[position:], TEXT)


def render_terminal(page: Page, chapter_count: int, font: ImageFont.FreeTypeFont) -> Image.Image:
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw_background(draw)
    content_x, content_y, content_width = draw_window(draw, page, chapter_count)

    line_height = 19
    y = content_y
    for line in page.lines or []:
        draw_rich_line(draw, content_x, y, line, font)
        y += line_height

    # Blinking block cursor is drawn per-frame; nothing here.
    return image


def render_title(font_mono_small: ImageFont.FreeTypeFont) -> Image.Image:
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw_background(draw)

    # Accent glow blocks.
    draw.ellipse([-160, -220, 420, 360], fill=(13, 30, 48))
    draw.ellipse([900, 520, 1480, 1100], fill=(16, 28, 40))

    draw.line([(90, 150), (190, 150)], fill=CYAN, width=4)
    draw.text(
        (90, 180),
        "SECURE AI MIDDLEWARE",
        font=load_font(SANS_PATH, 18),
        fill=ACCENT,
    )
    title_font = load_font(SANS_PATH, 62)
    draw.text((88, 218), "The Guardian", font=title_font, fill=(240, 246, 252))
    draw.text((88, 288), "Integration Gateway", font=title_font, fill=(240, 246, 252))

    subtitle = load_font(SANS_PATH, 21)
    draw.text(
        (90, 380),
        "PII redaction, encrypted auditing and a circuit breaker in front of an AI provider.",
        font=subtitle,
        fill=(174, 186, 200),
    )

    chips = [
        ("Email / card / SSN redaction", GREEN),
        ("Fernet + hash-chained audit log", CYAN),
        ("3 failures -> instant fallback", ORANGE),
        ("FastAPI + Docker Compose", PURPLE),
    ]
    chip_font = load_font(SANS_PATH, 16)
    chip_y = 436
    for index, (label, color) in enumerate(chips):
        y = chip_y + index * 38
        draw.rounded_rectangle(
            [90, y, 90 + chip_font.getlength(label) + 34, y + 28],
            radius=14,
            fill=(20, 26, 36),
            outline=color,
            width=1,
        )
        draw.ellipse([102, y + 10, 110, y + 18], fill=color)
        draw.text((120, y + 5), label, font=chip_font, fill=(220, 228, 236))

    draw.text(
        (90, 636),
        "Local end-to-end demo  -  terminal output captured from the running API",
        font=font_mono_small,
        fill=MUTED,
    )
    draw.text(
        (WIDTH - 90 - font_mono_small.getlength("HTTP API  -  127.0.0.1:8000"), 636),
        "HTTP API  -  127.0.0.1:8000",
        font=font_mono_small,
        fill=MUTED,
    )
    return image


def render_summary(font_mono_small: ImageFont.FreeTypeFont) -> Image.Image:
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw_background(draw)

    draw.line([(90, 84), (190, 84)], fill=GREEN, width=4)
    draw.text((90, 108), "WHAT WAS DEMONSTRATED", font=load_font(SANS_PATH, 16), fill=GREEN)
    draw.text(
        (88, 142),
        "Security decisions, not just features",
        font=load_font(SANS_PATH, 40),
        fill=(240, 246, 252),
    )

    bullets = [
        ("Sanitise before egress", "Emails, 13-19 digit cards and 9-digit SSNs removed before the AI call.", GREEN),
        ("Unicode-evasion hardening", "NFKC normalisation, digit mapping and zero-width stripping.", CYAN),
        ("Encryption at rest", "Original message stored as Fernet ciphertext; only redacted text is plaintext.", ACCENT),
        ("Tamper-evident audit", "SHA-256 hash chain over every entry, verifiable via /admin/audit/verify.", PURPLE),
        ("Circuit breaker", "3 consecutive failures open the circuit; next call returns in ~6 ms, not 2 s.", ORANGE),
        ("Defence in depth", "Admin token, rate limiting, body cap, security headers, PII-free logs.", RED),
    ]

    bullet_font = load_font(SANS_PATH, 17)
    text_font = load_font(SANS_PATH, 14)
    y = 220
    for headline, detail, color in bullets:
        draw.ellipse([92, y + 6, 104, y + 18], fill=color)
        draw.text((122, y), headline, font=bullet_font, fill=(226, 232, 240))
        draw.text((122, y + 24), detail, font=text_font, fill=(150, 162, 178))
        y += 62

    draw.line([(90, 610), (WIDTH - 90, 610)], fill=(33, 40, 51), width=1)
    draw.text(
        (90, 630),
        "34 automated tests  -  Docker + docker compose  -  FastAPI / Python",
        font=font_mono_small,
        fill=MUTED,
    )
    draw.text(
        (WIDTH - 90 - font_mono_small.getlength("github.com/AdryanG15/guardian-gateway"), 630),
        "github.com/AdryanG15/guardian-gateway",
        font=font_mono_small,
        fill=MUTED,
    )
    return image


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--transcript", default="docs/demo_transcript.txt")
    parser.add_argument("--output", default="docs/demo.mp4")
    args = parser.parse_args()

    transcript = Path(args.transcript).read_text(encoding="utf-8")
    pages = build_pages(transcript)
    chapter_count = max(page.chapter for page in pages)

    mono_small = load_font(MONO_PATH, 12)
    body_font = load_font(MONO_PATH, 14)

    rendered: List[Image.Image] = []
    durations: List[float] = []
    for page in pages:
        if page.kind == "title":
            rendered.append(render_title(mono_small))
            durations.append(TITLE_SECONDS)
        elif page.kind == "summary":
            rendered.append(render_summary(mono_small))
            durations.append(SUMMARY_SECONDS)
        else:
            rendered.append(render_terminal(page, chapter_count, body_font))
            durations.append(PAGE_SECONDS)

    total_frames = sum(int(duration * FPS) for duration in durations)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    writer = imageio.get_writer(
        str(output),
        fps=FPS,
        codec="libx264",
        quality=7,
        macro_block_size=1,
        ffmpeg_params=["-pix_fmt", "yuv420p", "-movflags", "+faststart"],
    )

    frame_index = 0
    try:
        for page_index, (image, duration) in enumerate(zip(rendered, durations)):  # noqa: B905
            frames = int(duration * FPS)
            for local in range(frames):
                frame = image.copy()
                draw = ImageDraw.Draw(frame)

                # Blinking cursor on terminal pages.
                if pages[page_index].kind == "terminal":
                    blink_on = (frame_index // (FPS // 2)) % 2 == 0
                    if blink_on:
                        last_y = 128 + 19 * len(pages[page_index].lines or [])
                        draw.rectangle(
                            [64, min(last_y + 2, HEIGHT - 80), 72, min(last_y + 16, HEIGHT - 66)],
                            fill=CYAN,
                        )

                progress = frame_index / max(1, total_frames - 1)
                draw.rectangle([0, HEIGHT - 6, WIDTH, HEIGHT], fill=(16, 21, 30))
                draw.rectangle(
                    [0, HEIGHT - 6, int(WIDTH * progress), HEIGHT],
                    fill=(88, 166, 255),
                )

                # Cross-fade from the previous page.
                elapsed = local / FPS
                if page_index > 0 and elapsed < FADE_SECONDS:
                    alpha = elapsed / FADE_SECONDS
                    frame = Image.blend(rendered[page_index - 1], frame, alpha)

                writer.append_data(np.asarray(frame))
                frame_index += 1
    finally:
        writer.close()

    size_mb = output.stat().st_size / (1024 * 1024)
    duration = total_frames / FPS
    print(f"Wrote {output} ({size_mb:.2f} MB, {duration:.1f}s, {total_frames} frames)")


if __name__ == "__main__":
    main()
