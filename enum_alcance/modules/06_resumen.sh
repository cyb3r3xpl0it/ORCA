# shellcheck shell=bash
# ========================= FASE 6: REPORTES Y AVANCE =========================

# report <desc|web|resumen|index>   genera matrices/resumen/informe (report/*.py)
report() {
  python3 "$ROOT/report/report.py" "$1" "$OUT" "$TRACE_MARK" \
    || warn "fallo generando reporte '$1' (continua)"
}

show_progress() {
  local ip f st line tot done_n=0 port s
  echo; echo "${C}Avance por IP${N}"
  printf '%-18s %-5s %-6s %-8s %-10s %-7s %-6s %-5s %-7s\n' IP PING SWEEP PUERTOS SERVICIOS EXTRAS OTROS WEB NUCLEI
  while read -r ip; do
    line=$(printf '%-18s %-5s %-6s' "$ip" \
      "$(grep -qx "$ip" "$D1/ping_up.txt" 2>/dev/null && echo Si || echo No)" \
      "$(grep -qx "$ip" "$D1/sweep_up.txt" 2>/dev/null && echo Si || echo No)")
    for f in puertos:8 servicios:10 extras:7 otros:6 webdetect:5 nuclei:7; do
      is_done "ip_$ip" "${f%%:*}" && st="OK" || st="--"
      line+=$(printf " %-${f##*:}s" "$st")
    done
    if grep -qx "$ip" "$D1/no_alcanzables.txt" 2>/dev/null; then echo "${R}$line${N}"; else echo "$line"; fi
  done < "$IPS"
  if [[ -s $OUT/04_web/urls.csv ]]; then
    tot=$(wc -l < "$OUT/04_web/urls.csv")
    while IFS=';' read -r ip port s _; do
      is_done "web_${ip}_${port}_${s}" gobuster && is_done "web_${ip}_${port}_${s}" katana && done_n=$((done_n + 1))
    done < "$OUT/04_web/urls.csv"
    echo "URLs web completas: $done_n / $tot"
  fi
  echo
}
