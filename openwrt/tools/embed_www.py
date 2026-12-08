#!/usr/bin/env python3
"""embed_www.py — встраивает www/index.html в src/www.h (C-строка)."""
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parent.parent
src = root / "www" / "index.html"
dst = root / "src" / "www.h"

data = src.read_bytes()
out = []
out.append("/* www.h — сгенерировано tools/embed_www.py из www/index.html. */\n")
out.append("#ifndef WS_WWW_H\n#define WS_WWW_H\n\n")
out.append("static const char WS_WWW_INDEX[] =\n")

line = '    "'
col = 0
for b in data:
    if b == 0x22:      # "
        esc = '\\"'
    elif b == 0x5C:    # \
        esc = '\\\\'
    elif b == 0x0A:
        esc = '\\n'
    elif b == 0x09:
        esc = '\\t'
    elif b == 0x0D:
        esc = '\\r'
    elif 0x20 <= b < 0x7F:
        esc = chr(b)
    else:
        esc = '\\%03o' % b
    if col + len(esc) > 110:
        out.append(line + '"\n')
        line = '    "'
        col = 0
    line += esc
    col += len(esc)
out.append(line + '";\n\n')
out.append("#endif\n")

dst.write_text("".join(out))
print(f"embed: {src.name} ({len(data)} байт) → {dst}")
