# shellcheck shell=bash
# ======================= FASE 3: SERVICIOS Y VERSIONES ======================
# nmap -sV -O + NSE por servicio (3) y pruebas extra TLS/SSH/SMB/SNMP (3b).

ip_services() {
  local ip=$1 p="$OUT/02_puertos/$1" d="$OUT/03_servicios/$1" tcp udp
  is_done "ip_$ip" servicios && return
  mkdir -p "$d"
  tcp=$(paste -sd, "$p/puertos_tcp.txt" 2>/dev/null); udp=$(paste -sd, "$p/puertos_udp.txt" 2>/dev/null)
  if [[ -n $tcp ]]; then
    log "[$ip] servicios/versiones TCP + NSE ($tcp)"
    xrun - timeout -k 30 "$T_SVC" nmap -n -Pn -sS -sV -O --osscan-guess --script "$NSE_TCP" --script-timeout 3m \
         --host-timeout "$HT_SVC" -T4 -p "$tcp" "${NMAP_IF[@]}" -oA "$d/nmap_tcp_svc" "$ip"
  fi
  if [[ -n $udp ]] && (( ! NO_UDP )); then
    log "[$ip] servicios/versiones UDP + NSE ($udp)"
    xrun - timeout -k 30 "$T_SVC" nmap -n -Pn -sU -sV --script "$NSE_UDP" --script-timeout 2m \
         --host-timeout "$HT_UDP" -T4 -p "$udp" "${NMAP_IF[@]}" -oA "$d/nmap_udp_svc" "$ip"
  fi
  ok "[$ip] servicios: $(svc_ports "$d/nmap_tcp_svc.gnmap" '.' | wc -l) TCP identificados"
  mark_done "ip_$ip" servicios
}

# ------------------------------ FASE 3b: extras ------------------------------
tls_probe() {  # ip port dir
  local raw
  raw=$(timeout 8 openssl s_client -connect "$1:$2" </dev/null 2>/dev/null)
  if grep -q 'BEGIN CERTIFICATE' <<<"$raw"; then
    { printf '%s\n' "$raw" | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null
      printf '%s\n' "$raw" | openssl x509 -noout -ext subjectAltName 2>/dev/null
      grep -E '^(New|    Protocol|    Cipher)' <<<"$raw"; } > "$3/cert_$2.txt"
    touch "$3/.tls_$2"
  fi
}

_extras_tls() {  # ip puertos_tcp dir_tls
  local ip=$1 tcp=$2 d=$3 port f
  rm -f "$d"/.tls_*
  while read -r port; do
    [[ -z $port ]] && continue
    pool_wait 20; tls_probe "$ip" "$port" "$d" &
  done < "$tcp"
  wait
  for f in "$d"/.tls_*; do [[ -e $f ]] && printf '%s\n' "${f##*.tls_}"; done | sort -n > "$d/puertos_tls.txt"
  while read -r port; do
    [[ -z $port ]] && continue
    have sslscan && xrunb "$d/sslscan_$port.txt" timeout "$T_SSL" sslscan --no-colour --show-certificate "$ip:$port"
    (( DO_TESTSSL )) && xrun - timeout 900 "$TESTSSL" --quiet --color 0 --warnings off --logfile "$d/testssl_$port.log" "$ip:$port"
  done < "$d/puertos_tls.txt"
}

_extras_ssh() {  # ip puertos_tcp dir
  local ip=$1 tcp=$2 d=$3 port
  have ssh-audit || return 0
  for port in $( { svc_ports "$d/nmap_tcp_svc.gnmap" 'ssh'; grep -x 22 "$tcp"; } | sort -nu ); do
    xrunb "$d/ssh-audit_$port.txt" timeout 120 ssh-audit -n -p "$port" "$ip"
  done
}

_extras_smb_null() {  # ip puertos_tcp dir
  local ip=$1 tcp=$2 d=$3
  has_port "$tcp" '445|139' || return 0
  have smbclient && xrunb "$d/smb_null_shares.txt" timeout 60 smbclient -N -L "//$ip/"
  have nxc && xrunb "$d/nxc_smb_null.txt" timeout 120 nxc smb "$ip" -u '' -p '' --shares
}

_extras_snmp() {  # ip puertos_udp dir
  local ip=$1 udp=$2 d=$3 c
  has_port "$udp" 161 && have onesixtyone || return 0
  printf '%s\n' "${SNMP_COMMUNITIES[@]}" > "$d/.snmp_comm.txt"
  xrunb "$d/snmp_onesixtyone.txt" timeout 60 onesixtyone -c "$d/.snmp_comm.txt" "$ip"
  have snmpwalk || return 0
  for c in $(grep -oP '\[\K[^\]]+' "$d/snmp_onesixtyone.txt" | sort -u); do
    xrunb "$d/snmpwalk_system_$c.txt" timeout 60 snmpwalk -v2c -c "$c" -t 2 -r 1 "$ip" 1.3.6.1.2.1.1
  done
}

ip_extras() {
  local ip=$1 p="$OUT/02_puertos/$1" d="$OUT/03_servicios/$1"
  is_done "ip_$ip" extras && return
  mkdir -p "$d/tls"
  _extras_tls      "$ip" "$p/puertos_tcp.txt" "$d/tls"
  _extras_ssh      "$ip" "$p/puertos_tcp.txt" "$d"
  _extras_smb_null "$ip" "$p/puertos_tcp.txt" "$d"
  _extras_snmp     "$ip" "$p/puertos_udp.txt" "$d"
  ok "[$ip] pruebas por servicio: TLS en [$(paste -sd, "$d/tls/puertos_tls.txt")]"
  mark_done "ip_$ip" extras
}
