"""Utilidades compartidas: lectura tolerante de archivos, parseo gnmap, CSV y HTML."""
import csv
import datetime
import html
import json
import os
import re
import sys

D = os.path.join
RED, GRN, YEL, RST = "\033[1;31m", "\033[1;32m", "\033[1;33m", "\033[0m"
if not sys.stdout.isatty():
    RED = GRN = YEL = RST = ""

DEFAULT_MARK = "enum-trace-7f3a"


def rd(p):
    """Contenido del archivo o "" si no existe / no se puede leer."""
    try:
        with open(p, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def rl(p):
    """Lineas no vacias (sin espacios en los extremos)."""
    return [line.strip() for line in rd(p).splitlines() if line.strip()]


def gnmap_ports(p):
    """[(puerto, proto, servicio, version)] abiertos y SO estimado de un .gnmap."""
    res, os_ = [], ""
    for line in rl(p):
        m = re.search(r"Ports: ([^\t]*)", line)
        if m:
            for e in m.group(1).split(", "):
                f = e.split("/")
                if len(f) >= 7 and f[1] == "open":
                    res.append((f[0], f[2], f[4], f[6].replace("|", "/")))
        m = re.search(r"OS: ([^\t]*)", line)
        if m:
            os_ = m.group(1)
    return res, os_


def esc(x):
    return html.escape(str(x))


def write_csv(p, cols, rows):
    with open(p, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(cols)
        for r in rows:
            w.writerow([r.get(c, "") for c in cols])


def write_json(p, data):
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)


def write_text(p, text):
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)


CSS = """<style>body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:20px}
table{border-collapse:collapse;width:100%}th{background:#1f3864;color:#fff;padding:6px;text-align:left}
td{border:1px solid #ccc;padding:5px;vertical-align:top}tr.nok td{background:#f8d7da;color:#842029;font-weight:bold}
.si{color:#0f5132;font-weight:bold}.no{color:#b02a37;font-weight:bold}small{color:#555}</style>"""


def write_html(p, title, cols, rows, out, cls=lambda r: "", fmt=lambda c, v: esc(v), extra=""):
    h = [f"<html><head><meta charset='utf-8'><title>{esc(title)}</title>{CSS}</head><body>",
         f"<h2>{esc(title)}</h2><p><small>Generado: {datetime.datetime.now():%Y-%m-%d %H:%M} | {esc(out)}</small></p>{extra}<table><tr>"]
    h += [f"<th>{esc(c)}</th>" for c in cols] + ["</tr>"]
    for r in rows:
        h.append(f"<tr class='{cls(r)}'>" + "".join(f"<td>{fmt(c, r.get(c, ''))}</td>" for c in cols) + "</tr>")
    h.append("</table></body></html>")
    write_text(p, "\n".join(h))
