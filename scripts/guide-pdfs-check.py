#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""guide-pdfs-check.py [--same-text-as OLD.pdf] GUIDE.html GUIDE.pdf: is this PDF fit to hand out?

guide-pdfs.sh runs it on each guide it prints. It fails (exit status 1, one line for each fault) when

- the PDF is not exactly one US Letter page;
- a command of the source is not whole in the PDF's text: each line of a <pre> block must be a line of its own there, in
  order, and each <code> inside a sentence must be unbroken;
- a font is smaller than 9 pt, as printed: Chrome shrinks a page whose content is too wide, so the size in the
  stylesheet proves nothing;
- with --same-text-as, OLD.pdf is missing or its words differ from this PDF's.

It writes the PDF's text beside the PDF, as GUIDE.txt.
"""

import argparse
import html.parser
import math
import pathlib
import re
import subprocess
import sys
import zlib

LETTER = (612.0, 792.0)  # points
MIN_FONT_PT = 9


class Commands(html.parser.HTMLParser):
    """Collects the text of every <pre> block (blocks) and of every <code> outside one (inline)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self.inline = [], []
        self.pre = self.code = None

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.pre = ""
        elif tag == "code" and self.pre is None:
            self.code = ""

    def handle_data(self, data):
        if self.pre is not None:
            self.pre += data
        elif self.code is not None:
            self.code += data

    def handle_endtag(self, tag):
        if tag == "pre":
            self.blocks.append(self.pre)
            self.pre = None
        elif tag == "code" and self.code is not None:
            self.inline.append(self.code)
            self.code = None


def tool(*argv):
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def page_faults(pdf):
    info = tool("pdfinfo", str(pdf))
    pages = int(re.search(r"^Pages:\s+(\d+)", info, re.M).group(1))
    size = re.search(r"^Page size:\s+([\d.]+) x ([\d.]+) pts", info, re.M)
    width, height = float(size.group(1)), float(size.group(2))
    if pages != 1:
        yield f"{pages} pages, not one"
    if abs(width - LETTER[0]) > 1 or abs(height - LETTER[1]) > 1:
        yield f"the page is {width} x {height} pt, not US Letter (612 x 792)"


def one_spaced(line):
    """line without the spaces around it and with one space for each run of them, as pdftotext writes it."""
    return " ".join(line.split())


def block_in(block, lines):
    """Whether block's lines stand in lines, one after the other, each as a whole line."""
    want = [one_spaced(line) for line in block.strip("\n").split("\n")]
    return any(lines[i : i + len(want)] == want for i in range(len(lines) - len(want) + 1))


def command_faults(source, text):
    found = Commands()
    found.feed(source)
    if not found.blocks:
        yield "the source has no command block: nothing was checked"
    lines = [one_spaced(line) for line in text.split("\n") if line.strip()]
    for block in found.blocks:
        if not block_in(block, lines):
            yield f"a command is not whole in the PDF: {block!r}"
    for code in found.inline:
        if not any(code in line for line in lines):
            yield f"a command inside a sentence is broken in the PDF: {code!r}"


def streams(data):
    """The PDF's compressed streams, each with the dictionary before it."""
    for start in re.finditer(rb"(?<!end)stream\r?\n", data):
        try:
            content = zlib.decompressobj().decompress(data[start.end() :])
        except zlib.error:
            continue  # not compressed: Chrome compresses every page
        yield data[: start.start()].rpartition(b" obj")[2], content


def times(m, n):
    """The matrix that does m and then n; the four numbers that turn and scale, without the two that move."""
    return (m[0] * n[0] + m[1] * n[2], m[0] * n[1] + m[1] * n[3], m[2] * n[0] + m[3] * n[2], m[2] * n[1] + m[3] * n[3])


def text_sizes(content):
    """The height in points of each piece of text a page's content draws: font size, text matrix and page matrix."""
    page, saved, text, font, numbers = (1, 0, 0, 1), [], (1, 0, 0, 1), 0, []
    content = re.sub(rb"\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>", b" ", content, flags=re.S)  # the text itself
    for name, number, operator in re.findall(rb"(/[^\s/<>\[\]()]+)|([-+]?\d*\.?\d+)|([A-Za-z*'\"]+)", content):
        if number:
            numbers.append(float(number))
            continue
        if name:
            continue
        if operator == b"q":
            saved.append(page)
        elif operator == b"Q":
            page = saved.pop()
        elif operator == b"cm":
            page = times(numbers[-6:-2], page)
        elif operator == b"BT":
            text = (1, 0, 0, 1)
        elif operator == b"Tm":
            text = numbers[-6:-2]
        elif operator == b"Tf":
            font = numbers[-1]
        elif operator in (b"Tj", b"TJ", b"'", b'"'):
            _, _, c, d = times(text, page)
            yield abs(font) * math.hypot(c, d)
        numbers = []


def font_faults(pdf):
    sizes = []
    for dictionary, content in streams(pdf.read_bytes()):
        if not re.search(rb"^BT$", content, re.M):
            continue
        if b"/Form" in dictionary:
            yield "a part of the page is drawn as a group (opacity, a filter), so the size of its text is not known"
            continue
        sizes += text_sizes(content)
    if not sizes:
        yield "no font size could be read: nothing was checked"
    elif min(sizes) < MIN_FONT_PT - 0.01:  # Chrome writes 9 pt as 8.9999996
        yield f"text of {min(sizes):.2f} pt; the smallest allowed is {MIN_FONT_PT} pt"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--same-text-as", type=pathlib.Path)
    parser.add_argument("source", type=pathlib.Path)
    parser.add_argument("pdf", type=pathlib.Path)
    args = parser.parse_args()

    # -raw keeps the order the page was written in, so the two columns at its foot are read one after the other.
    text = tool("pdftotext", "-raw", str(args.pdf), "-")
    args.pdf.with_suffix(".txt").write_text(text)
    faults = [*page_faults(args.pdf), *command_faults(args.source.read_text(), text), *font_faults(args.pdf)]
    if args.same_text_as:
        if not args.same_text_as.is_file():
            faults.append(f"{args.same_text_as} is missing: run scripts/guide-pdfs.sh")
        elif tool("pdftotext", "-raw", str(args.same_text_as), "-").split() != text.split():
            faults.append(f"{args.same_text_as} is behind its source: run scripts/guide-pdfs.sh")
    for fault in faults:
        print(f"guide-pdfs: {args.source.stem}: {fault}", file=sys.stderr)
    if not faults:
        print(f"guide-pdfs: {args.source.stem}: one page, every command whole, no text under {MIN_FONT_PT} pt")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
