#!/usr/bin/env python3
"""Espiral Debian en braille a partir del logo oficial (DA-14, 01 §2.3).

Uso: python3 -I tools/swirl/make-swirl.py tools/swirl/openlogo-nd.svg 7 > src/ui/swirl.txt

Un tercer argumento opcional es la relación alto/ancho de una celda del terminal (por omisión,
CELL): con ella cada punto braille cubre lo mismo de la imagen que mide en pantalla.

Solo biblioteca estándar: interpreta los trazados (M L H V C S Z, absolutos y relativos), los
aplana en segmentos, los rellena con la regla nonzero de SVG (la predeterminada; el logo no
declara otra ni usa transformaciones) con sobremuestreo, y convierte cada bloque de 2x4 puntos en
un carácter braille (U+2800). La salida es determinista y lleva la nota de licencia del derivado
(tools/swirl/README.md).
"""
import re
import sys
import xml.etree.ElementTree as ET

SVG_NS = "{http://www.w3.org/2000/svg}"
NUMBER = r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?"
TOKEN = re.compile(rf"([MmLlHhVvCcSsZz])|({NUMBER})")
STEPS = 16  # segmentos por curva de Bézier
SUPERSAMPLE = 4  # muestras por punto braille en cada eje
# Alto de una celda del terminal en anchos de celda: el de las fuentes monoespaciadas habituales
# con su interlineado (9x20, 8x18, 10x22 píxeles). Con 2, la espiral salía estirada en vertical.
CELL = 2.25


def tokens(d):
    pos = 0
    for m in TOKEN.finditer(d):
        if d[pos:m.start()].strip(" ,\t\r\n"):
            raise ValueError(f"trazado no reconocido cerca de {d[pos:m.start()]!r}")
        pos = m.end()
        yield m.group(1) or float(m.group(2))
    if d[pos:].strip(" ,\t\r\n"):
        raise ValueError(f"resto no reconocido: {d[pos:]!r}")


def bezier(p0, p1, p2, p3):
    for i in range(1, STEPS + 1):
        t = i / STEPS
        u = 1 - t
        yield (u**3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t**3 * p3[0],
               u**3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t**3 * p3[1])


def subpaths(d):
    """Polígonos cerrados (listas de puntos) de un atributo d."""
    toks = list(tokens(d))
    i = 0
    cmd = None
    cur = (0.0, 0.0)
    start = cur
    last_ctrl = None
    poly = []
    out = []

    def nums(n):
        nonlocal i
        vals = toks[i:i + n]
        if len(vals) != n or any(isinstance(v, str) for v in vals):
            raise ValueError(f"faltan números para {cmd} en la posición {i}")
        i += n
        return vals

    while i < len(toks):
        if isinstance(toks[i], str):
            cmd = toks[i]
            i += 1
        elif cmd is None:
            raise ValueError("número sin comando")
        rel = cmd.islower()
        c = cmd.upper()
        base = cur if rel else (0.0, 0.0)
        if c == "Z":
            if poly:
                out.append(poly)
            poly = []
            cur = start
            last_ctrl = None
            cmd = None
            continue
        if c == "M":
            x, y = nums(2)
            if poly:
                out.append(poly)
            cur = (base[0] + x, base[1] + y)
            start = cur
            poly = [cur]
            cmd = "l" if rel else "L"  # pares siguientes: lineto implícito
            last_ctrl = None
        elif c == "L":
            x, y = nums(2)
            cur = (base[0] + x, base[1] + y)
            poly.append(cur)
            last_ctrl = None
        elif c == "H":
            (x,) = nums(1)
            cur = ((cur[0] if rel else 0.0) + x, cur[1])
            poly.append(cur)
            last_ctrl = None
        elif c == "V":
            (y,) = nums(1)
            cur = (cur[0], (cur[1] if rel else 0.0) + y)
            poly.append(cur)
            last_ctrl = None
        elif c in "CS":
            if c == "C":
                x1, y1, x2, y2, x, y = nums(6)
                c1 = (base[0] + x1, base[1] + y1)
            else:
                x2, y2, x, y = nums(4)
                c1 = (2 * cur[0] - last_ctrl[0], 2 * cur[1] - last_ctrl[1]) if last_ctrl else cur
            c2 = (base[0] + x2, base[1] + y2)
            end = (base[0] + x, base[1] + y)
            poly.extend(bezier(cur, c1, c2, end))
            cur = end
            last_ctrl = c2
        else:
            raise ValueError(f"comando no soportado: {cmd}")
    if poly:
        out.append(poly)
    return out


def winding(polys, px, py):
    """Número de vueltas (regla nonzero) del punto respecto a los polígonos."""
    w = 0
    for poly in polys:
        n = len(poly)
        for k in range(n):
            (x0, y0), (x1, y1) = poly[k], poly[(k + 1) % n]
            if y0 <= py < y1 or y1 <= py < y0:
                x = x0 + (py - y0) * (x1 - x0) / (y1 - y0)
                if x > px:
                    w += 1 if y1 > y0 else -1
    return w


HEADER = """\
# Debian swirl: braille rendering of the Debian Open Use Logo (openlogo-nd.svg),
# Copyright (c) 1999 Software in the Public Interest, Inc., https://www.debian.org/logos/
# This modified version (converted to braille text by tools/swirl/make-swirl.py) is licensed
# under CC BY-SA 3.0 Unported: https://creativecommons.org/licenses/by-sa/3.0/
# Debian is a registered trademark of Software in the Public Interest, Inc.
"""


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit("uso: make-swirl.py SVG FILAS [ALTO/ANCHO DE LA CELDA]")
    svg, rows = sys.argv[1], int(sys.argv[2])
    cell = float(sys.argv[3]) if len(sys.argv) == 4 else CELL
    root = ET.parse(svg).getroot()
    vb = [float(v) for v in root.get("viewBox").split()]
    polys = []
    for path in root.iter(SVG_NS + "path"):
        polys.extend(subpaths(path.get("d")))
    # Puntos braille: 4 por fila de caracteres y 2 por columna. Una celda mide `cell` anchos de
    # alto, así que un punto mide 1/2 de ancho y cell/4 de alto: la escala horizontal es la
    # vertical por cell/2, y la imagen conserva su proporción en pantalla.
    dots_h = rows * 4
    scale_y = dots_h / vb[3]
    scale_x = scale_y * cell / 2
    dots_w = round(vb[2] * scale_x)
    cols = (dots_w + 1) // 2
    on = [[False] * (cols * 2) for _ in range(dots_h)]
    s = SUPERSAMPLE
    for dy in range(dots_h):
        for dx in range(dots_w):
            hits = 0
            for sy in range(s):
                for sx in range(s):
                    px = vb[0] + (dx + (sx + 0.5) / s) / scale_x
                    py = vb[1] + (dy + (sy + 0.5) / s) / scale_y
                    hits += winding(polys, px, py) != 0
            on[dy][dx] = hits * 2 >= s * s
    bits = [(0, 0, 0x01), (0, 1, 0x02), (0, 2, 0x04), (1, 0, 0x08),
            (1, 1, 0x10), (1, 2, 0x20), (0, 3, 0x40), (1, 3, 0x80)]
    sys.stdout.write(HEADER)
    for r in range(rows):
        line = ""
        for c in range(cols):
            code = 0
            for x, y, bit in bits:
                if on[r * 4 + y][c * 2 + x]:
                    code |= bit
            line += chr(0x2800 + code)
        print(line)


if __name__ == "__main__":
    main()
