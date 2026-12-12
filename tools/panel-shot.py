#!/usr/bin/env python3
"""Captura um frame do `ghost panel` num pty dimensionado e reconstrói o
grid final (emulando os movimentos de cursor do ratatui).

Uso: tools/panel-shot.py [segundos] [linhas] [colunas] [teclas] [flags...] > panel.txt
"""
import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time

secs = max(1, int(sys.argv[1])) if len(sys.argv) > 1 else 8
ROWS = int(sys.argv[2]) if len(sys.argv) > 2 else 34
COLS = int(sys.argv[3]) if len(sys.argv) > 3 else 132
keys = sys.argv[4] if len(sys.argv) > 4 else ""
extra = sys.argv[5:]
ghost = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "target", "release", "ghost"))

if not os.path.isfile(ghost):
    sys.stderr.write(f"erro: binário não encontrado em {ghost} (rode `cargo build --release`)\n")
    sys.exit(1)

master_fd, slave_fd = pty.openpty()
# Define o tamanho da janela ANTES de iniciar o processo filho (sem race)
fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

env = os.environ.copy()
env["GHOST_PANEL_ONCE"] = str(secs)
env["TERM"] = "xterm-256color"

proc = subprocess.Popen(
    [ghost, "panel", *extra],
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    env=env,
    close_fds=True,
)
os.close(slave_fd)

raw = bytearray()
sent = False
start = time.time()
key_at = start + max(0.5, secs - 2.0)
hard_deadline = start + secs + 5.0

try:
    while time.time() < hard_deadline:
        if keys and not sent and time.time() >= key_at:
            for k in keys:
                os.write(master_fd, k.encode("utf-8"))
            sent = True
        rlist, _, _ = select.select([master_fd], [], [], 0.1)
        if rlist:
            try:
                chunk = os.read(master_fd, 65536)
                if not chunk:
                    break
                raw.extend(chunk)
            except OSError:
                break
        elif proc.poll() is not None:
            break
finally:
    os.close(master_fd)
    if proc.poll() is None:
        proc.terminate()
    proc.wait()

text = raw.decode("utf-8", "replace")

CSI_RE = re.compile(r"\x1b\[([?>=]?)([0-9;]*)([A-Za-z])")
OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")

grid = [[" "] * COLS for _ in range(ROWS)]
r = c = 0
i = 0
n = len(text)
while i < n:
    ch = text[i]
    if ch == "\x1b":
        m = CSI_RE.match(text, i)
        if m:
            priv, params, cmd = m.groups()
            p = [int(x) if x else 0 for x in params.split(";")] if params else []
            if not priv:
                if cmd in "Hf":
                    r = (p[0] - 1 if p and p[0] else 0)
                    c = (p[1] - 1 if len(p) > 1 and p[1] else 0)
                elif cmd == "A":
                    r = max(0, r - (p[0] if p else 1))
                elif cmd == "B":
                    r = min(ROWS - 1, r + (p[0] if p else 1))
                elif cmd == "C":
                    c = min(COLS - 1, c + (p[0] if p else 1))
                elif cmd == "D":
                    c = max(0, c - (p[0] if p else 1))
                elif cmd == "J" and (not p or p[0] in (0, 2)):
                    for rr in range(ROWS):
                        if (p and p[0] == 2) or rr >= r:
                            for cc in range(COLS):
                                grid[rr][cc] = " "
                elif cmd == "K":
                    for cc in range(c, COLS):
                        grid[r][cc] = " "
            i = m.end()
            continue
        m_osc = OSC_RE.match(text, i)
        if m_osc:
            i = m_osc.end()
            continue
        i += 2 if i + 1 < n else 1
        continue
    if ch == "\r":
        c = 0
    elif ch == "\n":
        r = min(ROWS - 1, r + 1)
    elif ch >= " ":
        if 0 <= r < ROWS and 0 <= c < COLS:
            grid[r][c] = ch
        c = min(COLS - 1, c + 1)
    i += 1

lines = ["".join(row).rstrip() for row in grid]
while lines and not lines[-1]:
    lines.pop()
for line in lines:
    print(line)
