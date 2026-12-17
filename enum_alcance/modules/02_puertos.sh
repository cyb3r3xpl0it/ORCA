# shellcheck shell=bash
# ============================ FASE 2: PUERTOS ===============================
# TCP con motor rapido (rustscan/naabu/masscan) y respaldo nmap -p-; UDP con
# masscan + nmap --top-ports.

_ports_tcp_fast() {  # ip dir
  local ip=$1 d=$2
  case $TCPFAST in
    rustscan)
      xrunb "$d/rustscan.txt" timeout 600 rustscan -a "$ip" -r 1-65535 --ulimit 5000 --tries 1 --no-config -g
      grep -oE '\[[0-9,]+\]' "$d/rustscan.txt" 2>/dev/null | tr -d '[]' | tr ',' '\n' \
        | grep -E '^[0-9]+$' | sort -n -u > "$d/puertos_tcp.txt" ;;
    naabu)
      xrun - timeout 600 naabu -host "$ip" -p - -rate "$PRATE" -silent -o "$d/naabu.txt"
      sed 's/.*://' "$d/naabu.txt" 2>/dev/null | grep -E '^[0-9]+$' | sort -n -u > "$d/puertos_tcp.txt" ;;
    masscan)
      xrun - timeout -k 20 "$T_MASS" masscan "$ip" -p1-65535 --rate "$PRATE" --wait 3 "${MASSCAN_IF[@]}" -oL "$d/masscan.txt"
      awk '$1=="open" && $2=="tcp"{print $3}' "$d/masscan.txt" 2>/dev/null | sort -n -u > "$d/puertos_tcp.txt" ;;
  esac
  # Respaldo nmap -p- si no hubo motor rapido o salio vacio
  if [[ $TCPFAST == nmap || ! -s $d/puertos_tcp.txt ]]; then
    xrun - nmap -n -Pn -sS -p- --open --min-rate "$PRATE" --max-retries 2 --host-timeout "$HT_PORTS" -T4 \
         "${NMAP_IF[@]}" -oA "$d/nmap_tcp_allports" "$ip"
    gnmap_open "$d/nmap_tcp_allports.gnmap" tcp | sort -n -u > "$d/puertos_tcp.txt"
  fi
}

_ports_udp() {  # ip dir
  local ip=$1 d=$2
  if have masscan; then
    xrun - timeout -k 20 "$T_MASS" masscan "$ip" -pU:1-65535 --rate "$PRATE" --wait 3 "${MASSCAN_IF[@]}" -oL "$d/masscan_udp.txt"
    awk '$1=="open" && $2=="udp"{print $3}' "$d/masscan_udp.txt" 2>/dev/null | sort -n -u > "$d/puertos_udp.txt"
  fi
  xrun - nmap -n -Pn -sU --top-ports "$UDP_TOP" --open --min-rate "$PRATE" --max-retries 1 --host-timeout "$HT_UDP" \
       "${ICMPRL[@]}" "${NMAP_IF[@]}" -oA "$d/nmap_udp_top" "$ip"
  { cat "$d/puertos_udp.txt"; gnmap_open "$d/nmap_udp_top.gnmap" udp; } | sort -n -u > "$d/puertos_udp.tmp" \
    && mv "$d/puertos_udp.tmp" "$d/puertos_udp.txt"
}

ip_ports() {
  local ip=$1 d="$OUT/02_puertos/$1" nt nu
  is_done "ip_$ip" puertos && return
  mkdir -p "$d"
  log "[$ip] descubrimiento de puertos ($TCPFAST, $PRATE pps)"
  : > "$d/puertos_tcp.txt"; : > "$d/puertos_udp.txt"
  _ports_tcp_fast "$ip" "$d"
  (( NO_UDP )) || _ports_udp "$ip" "$d"
  nt=$(wc -l < "$d/puertos_tcp.txt"); nu=$(wc -l < "$d/puertos_udp.txt")
  (( nt > 300 )) && warn "[$ip] $nt puertos TCP abiertos: posible firewall/proxy que responde a todo. Revisar."
  ok "[$ip] TCP=$nt [$(paste -sd, "$d/puertos_tcp.txt" | cut -c1-70)] UDP=$nu [$(paste -sd, "$d/puertos_udp.txt" | cut -c1-40)]"
  mark_done "ip_$ip" puertos
}
