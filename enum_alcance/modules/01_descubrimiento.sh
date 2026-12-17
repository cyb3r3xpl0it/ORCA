# shellcheck shell=bash
# =========================== FASE 1: DESCUBRIMIENTO =========================
# Ping ICMP + TCP sweep; aviso inmediato en rojo de las IPs no alcanzadas.

phase_ping() {
  is_done _global ping && { ok "Ping ya realizado: $(wc -l < "$D1/ping_up.txt") responden"; return; }
  mkdir -p "$D1/ping"
  log "Fase 1a: descubrimiento por ping ICMP echo ($(wc -l < "$IPS") IPs)"
  xrun - nmap -n -sn -PE --disable-arp-ping --min-rate "$RATE" --max-retries 2 --host-timeout 60s \
       "${NMAP_IF[@]}" -iL "$IPS" -oA "$D1/ping/ping"
  awk '/Status: Up/{print $2}' "$D1/ping/ping.gnmap" 2>/dev/null | sort -V -u > "$D1/ping_up.txt"
  grep -vxF -f "$D1/ping_up.txt" "$IPS" > "$D1/ping_down.txt" || true
  ok "Ping: responden $(wc -l < "$D1/ping_up.txt"), no responden $(wc -l < "$D1/ping_down.txt")"
  mark_done _global ping
}

phase_sweep() {
  is_done _global sweep && { ok "TCP sweep ya realizado: $(wc -l < "$D1/sweep_up.txt") responden"; return; }
  mkdir -p "$D1/sweep"
  log "Fase 1b: TCP sweep a $SWEEP_PORTS (open o closed = alcanzable)"
  xrun - nmap -n -Pn -sS -p "$SWEEP_PORTS" --reason --min-rate "$RATE" --max-retries 2 --host-timeout 90s -T4 \
       "${NMAP_IF[@]}" -iL "$IPS" -oA "$D1/sweep/sweep"
  grep -E '/(open|closed)/' "$D1/sweep/sweep.gnmap" 2>/dev/null | awk '{print $2}' | sort -V -u > "$D1/sweep_up.txt"
  grep -vxF -f "$D1/sweep_up.txt" "$IPS" > "$D1/sweep_down.txt" || true
  ok "TCP sweep: responden $(wc -l < "$D1/sweep_up.txt"), sin respuesta $(wc -l < "$D1/sweep_down.txt")"
  mark_done _global sweep
}

report_unreachable() {
  local n ip
  sort -u "$D1/ping_up.txt" "$D1/sweep_up.txt" | sort -V > "$D1/alcanzados.txt"
  grep -vxF -f "$D1/alcanzados.txt" "$IPS" > "$D1/no_alcanzables.txt" || true
  grep -vxF -f "$D1/ping_up.txt" "$D1/sweep_up.txt" > "$D1/solo_tcp_sweep.txt" || true
  n=$(wc -l < "$D1/no_alcanzables.txt")
  echo
  if (( n > 0 )); then
    printf '\a'
    echo "${R}######################################################################${N}"
    echo "${R}#  ATENCION: $n IP(s) NO ALCANZADAS (sin ping ni respuesta TCP sweep)${N}"
    echo "${R}#  Reportar falta de alcance / validar enrutamiento o firewall:${N}"
    while read -r ip; do echo "${R}#     - $ip${N}"; done < "$D1/no_alcanzables.txt"
    echo "${R}######################################################################${N}"
    _l "NO ALCANZADAS: $(paste -sd' ' "$D1/no_alcanzables.txt")"
  else
    ok "Todas las IPs del alcance respondieron por ping o TCP sweep."
  fi
  if [[ -s $D1/solo_tcp_sweep.txt ]]; then
    warn "Sin ICMP pero alcanzadas por TCP sweep: $(paste -sd' ' "$D1/solo_tcp_sweep.txt")"
  fi
  echo
}
