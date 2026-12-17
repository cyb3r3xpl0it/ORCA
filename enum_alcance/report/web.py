"""Matriz Web_discovery: una fila por servicio web detectado."""
import html
import json
import re

from common import D, DEFAULT_MARK, esc, rd, rl, write_csv, write_html, write_json

COLS = ["URL", "IP", "Puerto", "Esquema", "Código", "Título", "Server", "X-Powered-By", "Location",
        "Tecnologías (whatweb)", "# Dirs (gobuster)", "Dirs encontrados", "# URLs (katana)",
        "Headers faltantes", "TRACE", "Allow (OPTIONS)", "Cookies"]


def _header(hdr, name):
    m = re.search(rf"(?im)^{name}:\s*(.+?)\s*$", hdr)
    return m.group(1) if m else ""


def _title(body):
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
    return re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:120] if m else ""


def _whatweb(d):
    ww = rl(D(d, "whatweb.txt"))
    ww = ww[0] if ww else ""
    ww = re.sub(r"^\S+\s+\[[^\]]*\]\s*", "", ww)
    return re.sub(r"(Country|IP)\[[^\]]*\],?\s*", "", ww).strip(", ")


def _dirs(d):
    found = []
    for line in rl(D(d, "gobuster.txt")):
        m = re.match(r"(\S+)\s+\(Status:\s*(\d+)\)", line)
        if m:
            found.append(f"{m.group(1)} ({m.group(2)})")
    return found


def _missing_headers(d):
    missing = []

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "missing" and isinstance(v, list):
                    missing.extend(v)
                else:
                    walk(v)

    try:
        walk(json.loads(rd(D(d, "shcheck.json")) or "{}"))
    except ValueError:
        pass
    if not missing:
        missing = re.findall(r"Missing security header:\s*(\S+)", rd(D(d, "shcheck.txt")))
    return missing


def _trace(d, mark):
    tr = rd(D(d, "trace.txt"))
    if not tr:
        return ""
    st = re.search(r"(?m)^HTTP/\S+\s+(\d+)", tr)
    return ("REFLEJADO" if mark in tr else "No refleja") + (f" ({st.group(1)})" if st else "")


def _cookies(hdr):
    ck = []
    for c in re.findall(r"(?im)^set-cookie:\s*(.+)$", hdr):
        flags = []
        low = c.lower()
        if "secure" not in low:
            flags.append("sin Secure")
        if "httponly" not in low:
            flags.append("sin HttpOnly")
        if "samesite" not in low:
            flags.append("sin SameSite")
        if flags:
            ck.append(f"{c.split('=')[0]}: {', '.join(flags)}")
    return ck


def web_rows(out, mark=DEFAULT_MARK):
    rows = []
    for line in rl(D(out, "04_web", "urls.csv")):
        f = line.split(";")
        if len(f) < 5:
            continue
        ip, port, sch, url, code0 = f[:5]
        d = D(out, "04_web", f"{ip}_{port}_{sch}")
        hdr = rd(D(d, "headers.txt"))
        st = re.search(r"(?m)^HTTP/\S+\s+(\d+)", hdr)
        gl = _dirs(d)
        allow = re.search(r"(?im)^allow:\s*(.+?)\s*$", rd(D(d, "options.txt")))
        rows.append({"URL": url, "IP": ip, "Puerto": port, "Esquema": sch,
                     "Código": st.group(1) if st else code0, "Título": _title(rd(D(d, "body.html"))),
                     "Server": _header(hdr, "server"), "X-Powered-By": _header(hdr, "x-powered-by"),
                     "Location": _header(hdr, "location"),
                     "Tecnologías (whatweb)": _whatweb(d), "# Dirs (gobuster)": len(gl),
                     "Dirs encontrados": " | ".join(gl[:40]) + (" | ..." if len(gl) > 40 else ""),
                     "# URLs (katana)": len(set(rl(D(d, "katana.txt")))),
                     "Headers faltantes": ", ".join(_missing_headers(d)),
                     "TRACE": _trace(d, mark), "Allow (OPTIONS)": allow.group(1) if allow else "",
                     "Cookies": " | ".join(_cookies(hdr)),
                     "Carpeta": d})
    return rows


def _fmt(c, v):
    if c in ("Dirs encontrados", "Cookies"):
        return "<br>".join(esc(x) for x in str(v).split(" | ") if x)
    if c == "URL":
        return f"<a href='{esc(v)}'>{esc(v)}</a>"
    if c == "TRACE" and str(v).startswith("REFLEJADO"):
        return f"<span class='no'>{esc(v)}</span>"
    return esc(v)


def matriz_web(out, mark=DEFAULT_MARK):
    rows = web_rows(out, mark)
    base = D(out, "04_web", "Web_discovery")
    write_csv(base + ".csv", COLS, rows)
    write_html(base + ".html", "Web_discovery", COLS, rows, out, fmt=_fmt,
               extra=f"<p>Servicios web identificados: <b>{len(rows)}</b></p>")
    write_json(D(out, "06_resumen", "inventario_web.json"), rows)
    print(f"Web_discovery: {len(rows)} servicios web -> {base}.csv / .html")
