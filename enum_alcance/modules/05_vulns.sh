# shellcheck shell=bash
# ========================= FASE 5: VULNERABILIDADES ==========================
# 5  nuclei por IP, solo contra los puertos encontrados en esa IP
# 5b nmap --script vuln + searchsploit sobre las versiones detectadas

ip_nuclei() {
  local ip=$1 d="$OUT/05_nuclei/$1" w="$OUT/04_web/_deteccion/$1.csv" p="$OUT/02_puertos/$1" nf=(-ni)
  is_done "ip_$ip" nuclei && return
  if (( NO_NUCLEI )); then mark_done "ip_$ip" nuclei; return; fi
  have nuclei || return
  mkdir -p "$d"
  # URLs web detectadas + host:puerto de los puertos TCP que no son web
  { [[ -f $w ]] && cut -d';' -f4 "$w"
    comm -23 <(sort -u "$p/puertos_tcp.txt") <([[ -f $w ]] && cut -d';' -f2 "$w" | sort -u) | sed "s/^/$ip:/"
  } | sed '/^$/d' > "$d/targets.txt"
  if [[ ! -s $d/targets.txt ]]; then mark_done "ip_$ip" nuclei; return; fi
  (( INTERACTSH )) && nf=()
  log "[$ip] nuclei sobre $(wc -l < "$d/targets.txt") objetivo(s)"
  xrun - timeout -k 30 "$T_NUCLEI" nuclei -l "$d/targets.txt" -duc -nc -silent "${nf[@]}" -rl "$NUC_RL" -c 25 -bs 25 \
       -timeout 8 -retries 1 -etags dos -o "$d/nuclei.txt" -je "$d/nuclei.json"
  ok "[$ip] nuclei: $(cuenta_lineas . "$d/nuclei.txt") resultados"
  mark_done "ip_$ip" nuclei
}

ip_vuln() {
  local ip=$1 p="$OUT/02_puertos/$1" sd="$OUT/03_servicios/$1" d="$OUT/03_servicios/$1/vuln" tcp
  is_done "ip_$ip" vuln && return
  if (( NO_VULN )); then mark_done "ip_$ip" vuln; return; fi
  tcp=$(paste -sd, "$p/puertos_tcp.txt" 2>/dev/null)
  if [[ -z $tcp ]]; then mark_done "ip_$ip" vuln; return; fi
  mkdir -p "$d"
  # stdout/stderr a .log; el reporte de nmap va a nmap_vuln.txt (antes ambos pisaban el mismo archivo)
  run_step "[$ip] nmap --script vuln" "$d/nmap_vuln.log" \
    timeout -k 30 "$T_SVC" nmap -n -Pn -sV --script vuln --script-timeout 3m --host-timeout "$HT_VULN" -T4 \
      -p "$tcp" "${NMAP_IF[@]}" -oN "$d/nmap_vuln.txt" "$ip"
  if have searchsploit && [[ -f $sd/nmap_tcp_svc.xml ]]; then
    run_step "[$ip] searchsploit" "$d/searchsploit.txt" timeout 120 searchsploit --nmap "$sd/nmap_tcp_svc.xml"
  fi
  ok "[$ip] vuln: nmap vuln + searchsploit"
  mark_done "ip_$ip" vuln
}
