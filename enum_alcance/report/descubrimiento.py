"""Matriz de descubrimiento: alcance, puertos y servicios por IP."""
import os
import re

from common import D, GRN, RED, RST, YEL, esc, gnmap_ports, rl, write_csv, write_html, write_json

COLS = ["IP", "Ping ICMP", "TCP sweep", "Detalle TCP sweep", "Alcanzado", "# TCP", "Puertos TCP",
        "# UDP", "Puertos UDP", "Servicios y versiones", "SO estimado"]


def _sweep_detail(out):
    det = {}
    for line in rl(D(out, "01_descubrimiento", "sweep", "sweep.gnmap")):
        m = re.match(r"Host: (\S+).*?Ports: ([^\t]*)", line)
        if m:
            det[m.group(1)] = " ".join(f"{e.split('/')[0]}:{e.split('/')[1]}" for e in m.group(2).split(", "))
    return det


def _alcance(p, s):
    if p and s:
        return "Sí (ping y TCP sweep)"
    if p:
        return "Sí (solo ping)"
    if s:
        return "Sí (solo TCP sweep)"
    return "NO ALCANZADO"


def host_rows(out):
    ips = rl(D(out, "00_alcance", "ips.txt"))
    ping = set(rl(D(out, "01_descubrimiento", "ping_up.txt")))
    sweep = set(rl(D(out, "01_descubrimiento", "sweep_up.txt")))
    det = _sweep_detail(out)
    rows = []
    for ip in ips:
        p, s = ip in ping, ip in sweep
        scanned = os.path.isdir(D(out, "02_puertos", ip))
        tcp = rl(D(out, "02_puertos", ip, "puertos_tcp.txt"))
        udp = rl(D(out, "02_puertos", ip, "puertos_udp.txt"))
        st, os_ = gnmap_ports(D(out, "03_servicios", ip, "nmap_tcp_svc.gnmap"))
        su, _ = gnmap_ports(D(out, "03_servicios", ip, "nmap_udp_svc.gnmap"))
        svcs = " | ".join(f"{po}/{pr} {sv} {ve}".strip() for po, pr, sv, ve in st + su)
        rows.append({"IP": ip, "Ping ICMP": "Sí" if p else "No", "TCP sweep": "Sí" if s else "No",
                     "Detalle TCP sweep": det.get(ip, ""), "Alcanzado": _alcance(p, s),
                     "Puertos TCP": ",".join(tcp) if scanned else "N/A",
                     "Puertos UDP": ",".join(udp) if scanned else "N/A",
                     "# TCP": len(tcp), "# UDP": len(udp),
                     "Servicios y versiones": svcs, "SO estimado": os_})
    return rows, ips, ping, sweep


def _fmt(c, v):
    if c in ("Ping ICMP", "TCP sweep"):
        return f"<span class='{'si' if v == 'Sí' else 'no'}'>{esc(v)}</span>"
    if c == "Servicios y versiones":
        return "<br>".join(esc(x) for x in str(v).split(" | "))
    return esc(v)


def matriz_descubrimiento(out, mark=None):
    rows, ips, ping, sweep = host_rows(out)
    base = D(out, "01_descubrimiento", "matriz_descubrimiento")
    write_csv(base + ".csv", COLS, rows)
    na = [r for r in rows if r["Alcanzado"] == "NO ALCANZADO"]
    extra = (f"<p>Total IPs: <b>{len(rows)}</b> | Ping: <b>{len(ping & set(ips))}</b> | TCP sweep: <b>{len(sweep & set(ips))}</b>"
             f" | No alcanzadas: <b style='color:#b02a37'>{len(na)}</b></p>")
    write_html(base + ".html", "Matriz de descubrimiento", COLS, rows, out,
               cls=lambda r: "nok" if r["Alcanzado"] == "NO ALCANZADO" else "", fmt=_fmt, extra=extra)
    write_json(D(out, "06_resumen", "inventario_hosts.json"), rows)
    # consola
    print(f"\n{'IP':<18}{'PING':<6}{'SWEEP':<7}{'TCP':>5}{'UDP':>5}  ALCANCE")
    print("-" * 64)
    for r in rows:
        c = RED if r["Alcanzado"] == "NO ALCANZADO" else (YEL if r["Ping ICMP"] == "No" else GRN)
        print(f"{c}{r['IP']:<18}{r['Ping ICMP']:<6}{r['TCP sweep']:<7}{r['# TCP']:>5}{r['# UDP']:>5}  {r['Alcanzado']}{RST}")
    print(f"\nMatriz: {base}.csv / .html")
