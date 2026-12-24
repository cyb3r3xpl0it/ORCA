"""Resumen general y hallazgos candidatos (requieren validacion manual)."""
import datetime
import json
import os
import re

from common import D, DEFAULT_MARK, gnmap_ports, rd, rl, write_text
from web import web_rows


class Hallazgos:
    def __init__(self):
        self.cat = {}

    def add(self, cat, txt):
        self.cat.setdefault(cat, []).append(txt)


def port_blocks(p):
    """Salida NSE de un .nmap agrupada por 'puerto/proto' abierto."""
    blocks, cur = {}, None
    for line in rd(p).splitlines():
        m = re.match(r"^(\d+)/(tcp|udp)\s+open", line)
        if m:
            cur = f"{m.group(1)}/{m.group(2)}"
            blocks[cur] = []
            continue
        if re.match(r"^\S", line) and not line.startswith("|"):
            cur = None
        if cur:
            blocks[cur].append(line)
    return {k: "\n".join(v) for k, v in blocks.items()}


def _nse(h, ip, sd):
    bl = port_blocks(D(sd, "nmap_tcp_svc.nmap"))
    bl.update(port_blocks(D(sd, "nmap_udp_svc.nmap")))
    full = rd(D(sd, "nmap_tcp_svc.nmap")) + rd(D(sd, "nmap_udp_svc.nmap"))
    st, _ = gnmap_ports(D(sd, "nmap_tcp_svc.gnmap"))
    for po, _pr, sv, ve in st:
        if sv in ("ftp", "telnet") or sv.startswith("vnc"):
            h.add("Servicios con protocolo en claro", f"{ip}:{po} {sv} {ve}")
    for k, b in bl.items():
        if "ssh2-enum-algos" in b:
            weak = sorted(set(re.findall(
                r"(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1"
                r"|\S+-cbc|arcfour\S*|hmac-md5\S*|hmac-sha1\S*|3des\S*)", b)))
            if weak:
                h.add("SSH: algoritmos débiles", f"{ip}:{k} -> {', '.join(weak)}")
        if "sshv1" in b and "Server supports SSHv1" in b:
            h.add("SSH: soporta SSHv1", f"{ip}:{k}")
        if "rdp-enum-encryption" in b:
            if re.search(r"(Native RDP|SSL):\s*SUCCESS", b):
                h.add("RDP: NLA no forzado", f"{ip}:{k}")
            if re.search(r"(40|56)-bit RC4:\s*SUCCESS", b):
                h.add("RDP: cifrado débil", f"{ip}:{k}")
        if "rdp-ntlm-info" in b:
            info = re.findall(r"(DNS_Domain_Name|DNS_Computer_Name|Product_Version):\s*(\S+)", b)
            if info:
                h.add("RDP: información NTLM expuesta (dominio/host/versión)",
                      f"{ip}:{k} -> " + ", ".join(f"{n}={v}" for n, v in info))
        if "Anonymous FTP login allowed" in b:
            h.add("FTP anónimo permitido", f"{ip}:{k}")
        if "Recursion appears to be enabled" in b:
            h.add("DNS: recursión abierta", f"{ip}:{k}")
        if re.search(r"ssl-heartbleed.*?VULNERABLE", b, re.S):
            h.add("TLS: Heartbleed", f"{ip}:{k}")
        if re.search(r"ssl-ccs-injection.*?VULNERABLE", b, re.S):
            h.add("TLS: CCS injection", f"{ip}:{k}")
        if re.search(r"ssl-poodle.*?VULNERABLE", b, re.S):
            h.add("TLS: POODLE", f"{ip}:{k}")
        if re.search(r"http-trace.*?TRACE is enabled", b, re.S):
            h.add("HTTP: TRACE habilitado (nmap)", f"{ip}:{k}")
        if ("mongodb-databases" in b and re.search(r"name = ", b)
                and not re.search(r"requires authentication|not authorized|unauthorized", b, re.I)):
            dbs = re.findall(r"name = (\S+)", b)
            h.add("MongoDB sin autenticación", f"{ip}:{k} -> bases: {', '.join(dbs[:15])}")
        if "mysql-empty-password" in b:
            for u in re.findall(r"(\S+) account has empty password", b):
                h.add("MySQL: cuenta sin contraseña", f"{ip}:{k} -> {u}")
        if "ms-sql-empty-password" in b:
            for u in re.findall(r"(\S+):<empty> => Login Success", b):
                h.add("MSSQL: cuenta sin contraseña", f"{ip}:{k} -> {u}")
    if re.search(r"Message signing enabled but not required|message_signing: disabled", full):
        h.add("SMB: firma no requerida", ip)
    if "SMBv1" in full or "NT LM 0.12" in full:
        h.add("SMB: SMBv1 habilitado", ip)
    if re.search(r"smb-vuln-ms17-010.*?VULNERABLE", full, re.S):
        h.add("SMB: MS17-010", ip)


def _extras(h, ip, sd):
    if "Anonymous login successful" in rd(D(sd, "smb_null_shares.txt")):
        h.add("SMB: sesión nula", ip)
    for line in rl(D(sd, "snmp_onesixtyone.txt")):
        if "[" in line:
            h.add("SNMP: comunidad por defecto", line)
    for f in sorted(os.listdir(sd)):
        if f.startswith("ssh-audit_"):
            fails = sorted(set(re.findall(r"\(\w+\)\s+(\S+)\s+--\s+\[fail\]", rd(D(sd, f)))))
            if fails:
                h.add("SSH: algoritmos débiles (ssh-audit)", f"{ip}:{f[10:-4]} -> {', '.join(fails)}")


def _http_resp(text):
    """(codigo, cuerpo) de la ultima respuesta en una salida de curl -i; (None, "") si no hay."""
    st = list(re.finditer(r"(?m)^HTTP/[\d.]+ (\d{3})", text))
    if not st:
        return None, ""
    # desde la linea de estado: la primera linea en blanco separa cabeceras y cuerpo
    parts = re.split(r"\r?\n\r?\n", text[st[-1].start():], maxsplit=1)
    return int(st[-1].group(1)), (parts[1] if len(parts) > 1 else "").strip()


def _json(body):
    try:
        return json.loads(body)
    except ValueError:
        return None


def _noauth(h, ip, sd):
    """Servicios que responden sin credenciales (fase 3c: otros/)."""
    od = D(sd, "otros")
    if not os.path.isdir(od):
        return
    # --- pruebas HTTP de modules/03e_sin_auth.sh ---
    for f in sorted(os.listdir(od)):
        m = re.match(r"noauth_([a-z]+)_(\d+)\.txt$", f)
        if not m:
            continue
        svc, port = m.groups()
        ep = f"{ip}:{port}"
        text = rd(D(od, f))
        code, body = _http_resp(text)
        data = _json(body) if code == 200 else None
        if svc == "elasticsearch" and isinstance(data, dict) and "cluster_name" in data:
            ver = data.get("version", {}).get("number", "?")
            icode, ibody = _http_resp(rd(D(od, f"noauth_elasticsearch_{port}_indices.txt")))
            idx = len(ibody.splitlines()) if icode == 200 else "?"
            h.add("Elasticsearch sin autenticación", f"{ep} -> versión {ver}, {idx} índice(s)")
        elif svc == "docker" and isinstance(data, dict) and "ApiVersion" in data:
            h.add("Docker API sin autenticación (control del host)", f"{ep} -> Docker {data.get('Version', '?')}")
        elif svc == "kubelet" and isinstance(data, dict) and "items" in data:
            h.add("Kubelet: acceso anónimo (permite ejecutar en pods)",
                  f"{ep} -> {len(data.get('items') or [])} pod(s) visibles")
        elif svc == "kubernetes" and isinstance(data, dict) and data.get("kind") == "NamespaceList":
            names = [i.get("metadata", {}).get("name", "?") for i in data.get("items") or []]
            h.add("API de Kubernetes: lectura anónima", f"{ep} -> namespaces: {', '.join(names[:15])}")
        elif svc == "etcd" and isinstance(data, dict) and "header" in data and "error" not in data:
            h.add("etcd: lectura de claves sin autenticación", f"{ep} -> {data.get('count', 0)} clave(s)")
        elif svc == "couchdb" and isinstance(data, list):
            h.add("CouchDB: bases accesibles sin autenticación", f"{ep} -> {', '.join(map(str, data[:15]))}")
        elif svc == "consul" and isinstance(data, dict) and data:
            h.add("Consul: catálogo accesible sin token", f"{ep} -> servicios: {', '.join(list(data)[:15])}")
        elif svc == "memcached" and re.search(r"(?m)^STAT version", text):
            h.add("Memcached sin autenticación", ep)
    # --- WinRM (modules/03g_acceso_remoto.sh): 401 con los metodos aceptados ---
    for f in sorted(os.listdir(od)):
        m = re.match(r"winrm_(\d+)\.txt$", f)
        if not m:
            continue
        text = rd(D(od, f))
        code, _ = _http_resp(text)
        methods = sorted(set(re.findall(r"(?mi)^WWW-Authenticate:\s*([A-Za-z-]+)", text)))
        if code == 401 and methods:
            h.add("WinRM expuesto (administración remota)", f"{ip}:{m.group(1)} -> {', '.join(methods)}")
            if m.group(1) == "5985" and "Basic" in methods:
                h.add("WinRM: autenticación Basic sobre HTTP (credenciales en claro)", f"{ip}:5985")
    # --- pruebas de modules/03c_otros.sh que ya dejaban evidencia ---
    if re.search(r"(?m)^redis_version:", rd(D(od, "redis.txt"))):
        h.add("Redis sin autenticación", f"{ip}:6379")
    mods = [ln.split()[0] for ln in rl(D(od, "rsync_modules.txt"))
            if not re.match(r"(@|rsync[: ]|.*error)", ln, re.I)]
    if mods:
        h.add("rsync: módulos expuestos", f"{ip}:873 -> {', '.join(mods)}")
    exports = [ln for ln in rl(D(od, "nfs_showmount.txt")) if ln.startswith("/")]
    if exports:
        h.add("NFS: exports visibles", f"{ip} -> {' | '.join(exports)}")
    if "== " in rd(D(od, "nfs_montaje.txt")):
        h.add("NFS: export montable sin autenticación", f"{ip} (ver otros/nfs_montaje.txt)")
    ne = re.search(r"(?m)^# numEntries: (\d+)", rd(D(od, "ldap_anon.txt")))
    if ne and int(ne.group(1)) > 0:
        h.add("LDAP: lectura anónima del directorio", f"{ip} -> {ne.group(1)} entrada(s)")
    _ad(h, ip, od)
    _politica(h, ip, od)


MIN_LONGITUD = 8  # por debajo se reporta la longitud minima de contrasena


def _politica(h, ip, od):
    """Politica de contrasenas del dominio leida por sesion nula (rpcclient, enum4linux, nxc/cme)."""
    fuentes = ["rpcclient_null.txt", "enum4linux-ng.txt", "enum4linux.txt", "nxc_smb.txt", "crackmapexec_smb.txt"]
    t = "\n".join(rd(D(od, f)) for f in fuentes)
    if not t.strip():
        return
    lon = re.search(r"(?i)min(?:imum)?[ _]password[ _]length:\s*(\d+)", t)
    if lon and int(lon.group(1)) < MIN_LONGITUD:
        h.add("AD: longitud mínima de contraseña baja", f"{ip} -> {lon.group(1)} caracteres (recomendado >= {MIN_LONGITUD})")
    if re.search(r"(?i)lockout threshold:\s*(?:none|0)\b", t):
        h.add("AD: sin bloqueo de cuenta por intentos fallidos", f"{ip} -> umbral de bloqueo: ninguno")
    props = re.search(r"(?i)password_properties:\s*0x([0-9a-f]+)", t)
    if (re.search(r"(?i)domain password complex:\s*0\b|DOMAIN_PASSWORD_COMPLEX:\s*false", t)
            or (props and not int(props.group(1), 16) & 1)):
        h.add("AD: complejidad de contraseña desactivada", ip)


def _ad(h, ip, od):
    """Active Directory / Kerberos (fase 3c: otros/ad_*)."""
    users = sorted(set(re.findall(r"(?mi)VALID USERNAME:\s*(\S+?)(?:@\S+)?\s*$", rd(D(od, "ad_kerbrute.txt")))))
    if users:
        h.add("AD: usuarios válidos por Kerberos (kerbrute)",
              f"{ip} -> {len(users)}: {', '.join(users[:20])}" + (" ..." if len(users) > 20 else ""))
    roast = sorted(set(re.findall(r"\$krb5asrep\$\d+\$([^@:]+)@", rd(D(od, "ad_asrep_hashes.txt")))))
    if roast:
        h.add("AD: cuentas AS-REP roasteables (sin preauth, hash crackeable)",
              f"{ip} -> {', '.join(roast[:20])}" + (" ..." if len(roast) > 20 else ""))


def _tls(h, ip, sd, now):
    td = D(sd, "tls")
    if not os.path.isdir(td):
        return
    for f in sorted(os.listdir(td)):
        if not f.startswith("sslscan_"):
            continue
        t = rd(D(td, f))
        ep = f"{ip}:{f[8:-4]}"
        pr = re.findall(r"(?m)^(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+enabled", t)
        if pr:
            h.add("TLS: protocolos obsoletos", f"{ep} -> {', '.join(pr)}")
        wc = sorted(set(m[1] for m in re.findall(r"(?m)^(Accepted|Preferred)\s+\S+\s+\d+\s+bits\s+(\S+)", t)
                        if re.search(r"RC4|DES|NULL|EXP|anon|MD5", m[1])))
        if wc:
            h.add("TLS: cifrados débiles", f"{ep} -> {', '.join(wc)}")
        na = re.search(r"Not valid after:\s+(.+?GMT)", t)
        if na:
            try:
                dt = datetime.datetime.strptime(re.sub(r"\s+", " ", na.group(1)), "%b %d %H:%M:%S %Y GMT")
                if dt < now:
                    h.add("TLS: certificado expirado", f"{ep} -> {na.group(1)}")
            except ValueError:
                pass
        su = re.search(r"(?m)^Subject:\s+(.+)$", t)
        iu = re.search(r"(?m)^Issuer:\s+(.+)$", t)
        if su and iu and su.group(1).strip() == iu.group(1).strip():
            h.add("TLS: certificado autofirmado", f"{ep} -> {su.group(1).strip()}")
        if re.search(r"sha1WithRSA|md5WithRSA", t):
            h.add("TLS: firma de certificado débil", ep)
        kb = re.search(r"RSA Key Strength:\s+(\d+)", t)
        if kb and int(kb.group(1)) < 2048:
            h.add("TLS: llave RSA < 2048", f"{ep} -> {kb.group(1)}")


def _web(h, web):
    hm = {}
    for w in web:
        if w["TRACE"].startswith("REFLEJADO"):
            h.add("HTTP: TRACE refleja la petición", w["URL"])
        if re.search(r"\b(PUT|DELETE|PROPFIND|MOVE|COPY)\b", w["Allow (OPTIONS)"]):
            h.add("HTTP: métodos riesgosos en Allow", f"{w['URL']} -> {w['Allow (OPTIONS)']}")
        if re.search(r"\d", w["Server"] + w["X-Powered-By"]):
            h.add("HTTP: divulgación de versión", f"{w['URL']} -> {w['Server']} {w['X-Powered-By']}".strip())
        if w["Cookies"]:
            h.add("HTTP: cookies sin atributos de seguridad", f"{w['URL']} -> {w['Cookies']}")
        if w["Esquema"] == "http":
            h.add("Servicios con protocolo en claro", f"{w['URL']} (HTTP sin TLS)")
        for hd in [x.strip() for x in w["Headers faltantes"].split(",") if x.strip()]:
            hm.setdefault(hd, []).append(w["URL"])
    for hd, us in sorted(hm.items()):
        h.add("HTTP: encabezados de seguridad ausentes", f"{hd}: {len(us)} URL(s) -> {', '.join(us)}")
    for w in web:
        _apis(h, w["URL"], D(w["Carpeta"], "api"))


def _api_ruta(f):
    """doc_v3_api-docs.txt -> /v3/api-docs (aproximado: '_' vuelve a '/')."""
    return "/" + re.sub(r"^(doc|graphql)_", "", f)[:-4].replace("_", "/")


def _apis(h, url, ad):
    """Documentacion OpenAPI/Swagger y GraphQL (modules/04d_web_apis.sh)."""
    if not os.path.isdir(ad):
        return
    base = url.rstrip("/")
    for f in sorted(os.listdir(ad)):
        code, body = _http_resp(rd(D(ad, f)))
        if code is None or not 200 <= code < 300:
            continue
        ruta = base + _api_ruta(f)
        data = _json(body)
        if f.startswith("doc_"):
            if isinstance(data, dict) and ("swagger" in data or "openapi" in data) and isinstance(data.get("paths"), dict):
                ver = data.get("openapi") or data.get("swagger")
                h.add("API: documentación OpenAPI/Swagger expuesta",
                      f"{ruta} -> versión {ver}, {len(data['paths'])} ruta(s)")
            elif re.search(r"(?m)^(openapi|swagger):\s*['\"]?\d", body) and re.search(r"(?m)^paths:", body):
                n = len(re.findall(r"(?m)^  /\S*:\s*$", body))
                h.add("API: documentación OpenAPI/Swagger expuesta", f"{ruta} -> YAML, {n} ruta(s)")
            elif re.search(r"swagger-ui|SwaggerUIBundle", body):
                h.add("API: interfaz Swagger UI expuesta", ruta)
        elif f.startswith("graphql_") and isinstance(data, dict):
            types = ((data.get("data") or {}).get("__schema") or {}).get("types")
            if isinstance(types, list) and types:
                h.add("GraphQL: introspección habilitada", f"{ruta} -> {len(types)} tipo(s) en el esquema")
            elif "errors" in data or "data" in data:
                h.add("GraphQL: endpoint detectado (introspección deshabilitada)", ruta)


def _nuclei(h, out, ips):
    sev = {}
    for ip in ips:
        try:
            data = json.loads(rd(D(out, "05_nuclei", ip, "nuclei.json")) or "[]")
        except ValueError:
            data = []
        for r in data:
            s = r.get("info", {}).get("severity", "unknown")
            sev[s] = sev.get(s, 0) + 1
            if s != "info":
                h.add(f"nuclei [{s}]", f"{r.get('matched-at', r.get('host', ''))} -> {r.get('template-id', '')} ({r.get('info', {}).get('name', '')})")
    return sev


def _subdominios(out):
    """Linea del resumen sobre 00_alcance/subdominios_candidatos.txt (solo existe con -P)."""
    p = D(out, "00_alcance", "subdominios_candidatos.txt")
    if not os.path.isfile(p):
        return []
    filas = [ln.split("\t") for ln in rl(p) if not ln.startswith("#")]
    fuera = sum(1 for f in filas if len(f) > 2 and f[2].startswith("FUERA"))
    return [f"Subdominios candidatos (fuentes públicas, -P): {len(filas)}, FUERA del alcance: {fuera}"
            " -> 00_alcance/subdominios_candidatos.txt (NO escaneados: requieren autorización)"]


def resumen(out, mark=DEFAULT_MARK):
    ips = rl(D(out, "00_alcance", "ips.txt"))
    noalc = rl(D(out, "01_descubrimiento", "no_alcanzables.txt"))
    h = Hallazgos()
    # fechas de certificados en UTC sin zona, como las entrega sslscan
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    for ip in ips:
        sd = D(out, "03_servicios", ip)
        if not os.path.isdir(sd):
            continue
        _nse(h, ip, sd)
        _extras(h, ip, sd)
        _noauth(h, ip, sd)
        _tls(h, ip, sd, now)
    web = web_rows(out, mark)
    _web(h, web)
    sev = _nuclei(h, out, ips)

    L = [f"RESUMEN DE ENUMERACION  {datetime.datetime.now():%Y-%m-%d %H:%M}", "=" * 70,
         f"IPs en alcance: {len(ips)}", f"No alcanzadas (ni ping ni TCP sweep): {len(noalc)}"]
    L += [f"   - {x}" for x in noalc]
    L += _subdominios(out)
    L += [f"Servicios web: {len(web)}", "nuclei por severidad: " + ", ".join(f"{k}={v}" for k, v in sorted(sev.items())), ""]
    order = sorted(h.cat, key=lambda k: (not k.startswith("nuclei [critical"), not k.startswith("nuclei [high"), k))
    C = ["HALLAZGOS CANDIDATOS (requieren validación manual antes de reportar)", "=" * 70]
    for k in order:
        C.append(f"\n## {k} ({len(h.cat[k])})")
        C += [f"   - {x}" for x in h.cat[k]]
    write_text(D(out, "06_resumen", "resumen.txt"), "\n".join(L) + "\n")
    write_text(D(out, "06_resumen", "hallazgos_candidatos.txt"), "\n".join(C) + "\n")
    print("\n".join(L))
    print(f"Categorías de hallazgos candidatos: {len(h.cat)} -> {D(out, '06_resumen', 'hallazgos_candidatos.txt')}")
