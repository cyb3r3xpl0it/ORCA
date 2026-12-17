"""Informe HTML unico (reporte.html) que enlaza toda la evidencia."""
import datetime
import json
import os

from common import CSS, D, esc, rd, rl, write_text

EVIDENCIA = ["02_puertos/{ip}", "03_servicios/{ip}", "03_servicios/{ip}/tls", "03_servicios/{ip}/otros",
             "03_servicios/{ip}/brute", "03_servicios/{ip}/vuln", "05_nuclei/{ip}"]


def build_index(out, mark=None):
    ips = rl(D(out, "00_alcance", "ips.txt"))
    noalc = set(rl(D(out, "01_descubrimiento", "no_alcanzables.txt")))
    try:
        hosts = json.loads(rd(D(out, "06_resumen", "inventario_hosts.json")) or "[]")
    except ValueError:
        hosts = []
    hd = {h["IP"]: h for h in hosts}

    def linkif(rel):
        if os.path.exists(D(out, *rel.split("/"))):
            return f"<a href='{esc(rel)}'>{esc(rel)}</a>"
        return f"<span style='color:#999'>{esc(rel)} (n/d)</span>"

    rows = []
    for ip in ips:
        h = hd.get(ip, {})
        cls = "nok" if ip in noalc else ""
        ev = []
        for tpl in EVIDENCIA:
            rel = tpl.format(ip=ip)
            if os.path.isdir(D(out, *rel.split("/"))):
                ev.append(f"<a href='{esc(rel)}'>{esc(rel.split('/')[-1] or rel)}</a>")
        rows.append(f"<tr class='{cls}'><td>{esc(ip)}</td><td>{esc(h.get('Alcanzado', ''))}</td>"
                    f"<td>{esc(h.get('Puertos TCP', ''))}</td><td>{esc(h.get('Puertos UDP', ''))}</td>"
                    f"<td>{' | '.join(ev)}</td></tr>")
    resumen_txt = rd(D(out, "06_resumen", "resumen.txt"))
    hall = rd(D(out, "06_resumen", "hallazgos_candidatos.txt"))
    creds = rd(D(out, "06_resumen", "credenciales_encontradas.txt"))
    html_doc = f"""<html><head><meta charset='utf-8'><title>Informe de enumeracion</title>{CSS}
<style>pre{{background:#f6f8fa;border:1px solid #ddd;padding:10px;overflow:auto;max-height:420px}}
h2{{border-bottom:2px solid #1f3864;padding-bottom:4px}}a{{color:#1f3864}}</style></head><body>
<h1>Informe de enumeracion</h1>
<p><small>Generado: {datetime.datetime.now():%Y-%m-%d %H:%M}</small></p>
<h2>Matrices</h2><ul>
<li>{linkif('01_descubrimiento/matriz_descubrimiento.html')}</li>
<li>{linkif('04_web/Web_discovery.html')}</li></ul>
<h2>Resumen</h2><pre>{esc(resumen_txt)}</pre>
<h2>Credenciales encontradas</h2><pre>{esc(creds) if creds.strip() else '(ninguna)'}</pre>
<h2>Hallazgos candidatos</h2><pre>{esc(hall)}</pre>
<h2>Evidencia por host</h2>
<table><tr><th>IP</th><th>Alcance</th><th>Puertos TCP</th><th>Puertos UDP</th><th>Carpetas de evidencia</th></tr>
{''.join(rows)}</table>
</body></html>"""
    write_text(D(out, "reporte.html"), html_doc)
    print(f"Informe HTML: {D(out, 'reporte.html')}")
