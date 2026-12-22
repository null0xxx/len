"""Track the cursor moves, cell writes and clears used by Ratatui's PTY tests."""

import os
import re
import time
import unicodedata

ansi = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
# Ratatui skips unchanged cells, so removing ANSI codes loses parts of labels.


def init_screen(rows, cols):
    global cells, row, col, pending_bytes
    cells = [[" "] * cols for _ in range(rows)]
    row = col = 0
    pending_bytes = b""



def draw(data):
    global row, col, pending_bytes
    data = pending_bytes + data
    i = 0
    while i < len(data):
        if data[i] == 27:
            match = ansi.match(data, i)
            if not match:
                break
            seq = match[0]
            if seq.endswith((b"H", b"f")):
                pos = [int(n or 1)-1 for n in seq[2:-1].split(b";")]
                row, col = (pos+[0])[:2]
            elif seq == b"\x1b[2J":
                for line in cells:
                    line[:] = [" "] * len(line)
            i = match.end()
        else:
            size = 1 if data[i] < 128 else 2 if data[i] < 224 else 3 if data[i] < 240 else 4
            if i + size > len(data):
                break
            ch = data[i:i+size].decode()
            i += size
            if ch >= " " and not unicodedata.combining(ch):
                if row < len(cells) and col < len(cells[row]):
                    cells[row][col] = ch
                col += 2 if unicodedata.east_asian_width(ch) in ("W","F") else 1
    pending_bytes = data[i:]


def screen():
    return "\n".join("".join(line).rstrip() for line in cells)


def consent(master, key=b"y"):
    """Press a consent key as a person would, after reading and apart from the last press."""
    time.sleep(0.8)
    os.write(master, key)
