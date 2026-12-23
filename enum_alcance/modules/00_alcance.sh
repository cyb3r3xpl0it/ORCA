# shellcheck shell=bash
# =============================== FASE 0: ALCANCE ============================
# Expande CIDR/rangos a IPs, guarda datos del equipo origen y la configuracion.

_is_ipv4() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }

# _expand_scope <alcance_original> <carpeta_00_alcance> <destino_ips>
# Expande CIDR/rangos y resuelve hostnames. Un hostname cuya IP NO esta dentro de
# las IPs/CIDR/rangos declarados queda FUERA (riesgo de escanear a un tercero:
# CDN, nube, hosting compartido) salvo que se use -H. Si el alcance solo tiene
# hostnames no hay rangos contra los que validar: se incluyen y se avisa.
# Deja: hostnames.txt (host -> IPs), hostnames_no_resueltos.txt, hostnames_fuera_rango.txt
_expand_scope() {
  local src=$1 d=$2 dst=$3 e ip ips
  local direct="$d/ips_declaradas.txt" res="$d/.ips_hostnames.tmp"
  local -a declared=() hosts=()
  while read -r e; do
    if [[ $e == */* || ( $e == *-* && $e =~ ^[0-9.-]+$ ) ]]; then
      mapfile -t -O "${#declared[@]}" declared < <(nmap -n -sL "$e" -oG - 2>/dev/null | awk '/^Host:/{print $2}')
    elif _is_ipv4 "$e"; then
      declared+=("$e")
    else
      hosts+=("${e,,}")
    fi
  done < <(sed 's/#.*//; s/[[:space:]]//g; /^$/d' "$src")
  printf '%s\n' "${declared[@]}" | awk 'NF && !s[$0]++' > "$direct"

  : > "$d/hostnames.txt"; : > "$d/hostnames_no_resueltos.txt"; : > "$d/hostnames_fuera_rango.txt"; : > "$res"
  for e in $(printf '%s\n' "${hosts[@]}" | awk 'NF && !s[$0]++'); do
    ips=$(getent ahostsv4 "$e" 2>/dev/null | awk '{print $1}' | sort -uV | paste -sd' ')
    if [[ -z $ips ]]; then
      echo "$e" >> "$d/hostnames_no_resueltos.txt"; warn "Alcance: $e no resuelve (se omite)"; continue
    fi
    echo "$e -> $ips" >> "$d/hostnames.txt"
    for ip in $ips; do
      if [[ ! -s $direct ]] || grep -qxF "$ip" "$direct"; then
        echo "$ip" >> "$res"
      else
        echo "$e -> $ip" >> "$d/hostnames_fuera_rango.txt"
        (( HOST_OUTSIDE_OK )) && echo "$ip" >> "$res"
      fi
    done
  done

  if [[ -s $d/hostnames_fuera_rango.txt ]]; then
    if (( HOST_OUTSIDE_OK )); then
      warn "Alcance: hostnames con IPs FUERA de los rangos declarados se INCLUYEN por -H:"
    else
      err "Alcance: hostnames con IPs FUERA de los rangos declarados se EXCLUYEN (usa -H si estan autorizadas):"
    fi
    sed 's/^/      /' "$d/hostnames_fuera_rango.txt"
  fi
  if (( ${#hosts[@]} )) && [[ ! -s $direct && -s $res ]]; then
    warn "Alcance solo con hostnames: sus IPs no se pueden validar contra rangos. Revisa 00_alcance/hostnames.txt"
  fi
  cat "$direct" "$res" | awk 'NF && !s[$0]++' > "$dst"
  rm -f "$res"
}

_write_structure_doc() {
  cat > "$OUT/ESTRUCTURA.txt" <<'TXT'
Estructura de la carpeta de resultados (lista para empaquetar y enviar):

  reporte.html            Informe HTML unico: abrelo para navegar TODA la evidencia.
  bitacora.txt            Inicio y fin de cada prueba (timestamp, rc, duracion, salida, comando).
  enum.log                Log de avance en pantalla.
  comandos.log            Cada comando ejecutado con su hora.
  errores.log             Salida de error (stderr) de las herramientas.
  00_alcance/             Alcance original, IPs expandidas (ips.txt), hostnames.txt
                          (host -> IPs), hostnames_fuera_rango.txt, origen y config.
  01_descubrimiento/      Ping, TCP sweep, no_alcanzables y matriz_descubrimiento.(csv|html)
  02_puertos/<ip>/        Puertos TCP/UDP (masscan/rustscan/naabu/nmap).
  03_servicios/<ip>/      nmap -sV/-sC/NSE, tls/, otros/ (SMB,LDAP,SNMP,DNS,NFS,Oracle/TNS,
                          AD/Kerberos, servicios sin autenticacion...),
                          brute/ (hydra/medusa), vuln/ (nmap vuln + searchsploit).
  04_web/<host_port>/     headers, body, gobuster, ffuf, katana, shcheck, whatweb,
                          wafw00f, captura/, credenciales.txt. Web_discovery.(csv|html).
  05_nuclei/<ip>/         Resultados de nuclei (txt/json) por IP.
  06_resumen/             resumen.txt, hallazgos_candidatos.txt, credenciales_encontradas.txt,
                          inventarios json y copia de las matrices.
  Source_code/            Recursos JS/HTML/XML descargados (host_puerto_ruta.txt).
TXT
}

phase_alcance() {
  is_done _global alcance && { ok "Alcance ya preparado ($(wc -l < "$IPS") IPs)"; return; }
  local d="$OUT/00_alcance"
  _expand_scope "$d/alcance_original.txt" "$d" "$IPS"
  [[ -s $IPS ]] || die "El alcance quedo vacio."
  (( DO_PASSIVE )) && alcance_subdominios "$d" "$IPS"
  { echo "Fecha: $(date '+%F %T %Z')"; echo "Equipo: $(hostname)"; echo
    ip -br -4 addr 2>/dev/null; echo; ip route 2>/dev/null; } > "$d/origen.txt"
  { echo "rate=$RATE jobs=$JOBS webjobs=$WEBJOBS udp_top=$UDP_TOP no_udp=$NO_UDP scan_all=$SCAN_ALL iface=$IFACE hosts_fuera_rango=$HOST_OUTSIDE_OK subdominios_pasivos=$DO_PASSIVE"
    echo "wordlist=$WORDLIST"; echo "nse_tcp=$NSE_TCP"; echo "nse_udp=$NSE_UDP"; } > "$d/config.txt"
  _write_structure_doc
  ok "Alcance: $(wc -l < "$IPS") IPs -> $IPS"
  mark_done _global alcance
}
