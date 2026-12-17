#!/usr/bin/env bash
# =============================================================================
#  enum_alcance.sh  v2.0 (modular)
#  Enumeracion automatizada de los activos del alcance (caja negra / red).
#
#  Estructura:
#    lib/       configuracion, CLI, ejecucion/estado, deteccion de herramientas
#    modules/   una fase por archivo (00_alcance ... 06_resumen)
#    report/    generacion de matrices, resumen e informe HTML (Python)
#
#  Fases:
#    0  Alcance (expansion de CIDR/rangos, datos del equipo origen)
#    1  Descubrimiento: ping ICMP y TCP sweep -> aviso en rojo de NO alcanzadas
#    2  Puertos TCP/UDP (rustscan/naabu/masscan + nmap)
#    3  Servicios y versiones (nmap -sV -O + NSE); 3b TLS/SSH/SMB/SNMP;
#       3c otros servicios; 3d credenciales por defecto en servicios
#       -> Matriz de descubrimiento (CSV + HTML)
#    4  Web: deteccion, httpx, fuzzing, crawler, cabeceras, capturas,
#       Source_code y credenciales por defecto -> Matriz Web_discovery
#    5  nuclei por IP; 5b nmap --script vuln + searchsploit
#    6  Resumen, hallazgos candidatos e informe reporte.html
#
#  Tolerancia a fallos: cada prueba corre aislada; si una falla (timeout o
#  herramienta ausente) se avisa y el resto continua. Por eso NO se usa set -e.
#  La estructura de salida y las marcas de .state son las de la v1, por lo que
#  -m continuar retoma tambien escaneos iniciados con la version anterior.
#
#  Uso:
#    sudo ./enum_alcance.sh -t alcance.txt -o recon_salida            (menu)
#    sudo ./enum_alcance.sh -t alcance.txt -o recon_salida -m nuevo
#    sudo ./enum_alcance.sh -o recon_salida -m continuar
# =============================================================================
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")" && pwd)
readonly ROOT

for _f in "$ROOT"/lib/*.sh "$ROOT"/modules/*.sh; do
  # shellcheck source=/dev/null
  source "$_f" || { printf 'No se pudo cargar %s\n' "$_f" >&2; exit 1; }
done
unset _f

phase_web() {
  local ip
  log "Fase 4: deteccion de servicios web"
  run_pool ip_webdetect "$JOBS" "${SCAN_IPS[@]}"
  for ip in "${SCAN_IPS[@]}"; do cat "$OUT/04_web/_deteccion/$ip.csv" 2>/dev/null; done > "$OUT/04_web/urls.csv"
  mapfile -t URLS < "$OUT/04_web/urls.csv"
  web_httpx "$OUT/04_web/urls.csv"
  log "Fase 4b: pruebas web sobre ${#URLS[@]} URL(s) (gobuster, ffuf, katana, shcheck, whatweb, wafw00f, captura, Source_code, credenciales$( (( DO_NIKTO )) && printf ', nikto'))"
  (( ${#URLS[@]} )) && run_pool url_tests "$WEBJOBS" "${URLS[@]}"
  report web
  cp -f "$OUT"/04_web/Web_discovery.* "$OUT/06_resumen/" 2>/dev/null
}

run_phases() {
  echo "${C}Salida: $OUT | modo: $MODE | tasa: $RATE pps ($PRATE por IP, $JOBS en paralelo)${N}"
  phase_alcance
  [[ $MODE == continuar ]] && is_done _global sweep && show_progress
  phase_ping
  phase_sweep
  report_unreachable

  if (( SCAN_ALL )); then mapfile -t SCAN_IPS < "$IPS"; else mapfile -t SCAN_IPS < "$D1/alcanzados.txt"; fi
  (( ${#SCAN_IPS[@]} )) || die "No hay IPs alcanzables para continuar (usa -A para forzar)."
  log "IPs a enumerar: ${#SCAN_IPS[@]}"
  (( NO_CREDS )) || cred_warn
  prepare_shared_lists

  log "Fase 2: puertos TCP/UDP"
  run_pool ip_ports "$JOBS" "${SCAN_IPS[@]}"
  log "Fase 3: servicios, versiones y NSE"
  run_pool ip_services "$JOBS" "${SCAN_IPS[@]}"
  log "Fase 3b: pruebas por servicio (TLS, SSH, SMB, SNMP)"
  run_pool ip_extras "$JOBS" "${SCAN_IPS[@]}"
  log "Fase 3c: otros servicios (SMB/AD, IKE, SMTP, NFS, LDAP, Redis, rsync, DNS, finger, Oracle)"
  run_pool ip_otros "$JOBS" "${SCAN_IPS[@]}"
  if [[ -n $BRUTE ]] && (( ! NO_CREDS && ! NO_BRUTE )); then
    log "Fase 3d: fuerza de credenciales por defecto en servicios ($BRUTE)"
    run_pool ip_brute "$JOBS" "${SCAN_IPS[@]}"
  fi

  log "Matriz de descubrimiento"
  report desc
  cp -f "$D1"/matriz_descubrimiento.* "$OUT/06_resumen/" 2>/dev/null

  phase_web

  log "Fase 5: nuclei por IP (solo puertos encontrados)"
  run_pool ip_nuclei "$JOBS" "${SCAN_IPS[@]}"
  if (( ! NO_VULN )); then
    log "Fase 5b: vulnerabilidades (nmap --script vuln + searchsploit)"
    run_pool ip_vuln "$JOBS" "${SCAN_IPS[@]}"
  fi

  log "Fase 6: resumen e informe"
  report resumen
  report index
  bita "$(date '+%F %T') | ===== FIN DE LA SESION ====="
  show_progress
  ok "Enumeracion terminada. Evidencia en: $OUT"
  ok "Informe:  reporte.html  (abre este para navegar toda la evidencia)"
  ok "Matrices: 01_descubrimiento/matriz_descubrimiento.html | 04_web/Web_discovery.html"
  ok "Bitacora: bitacora.txt (inicio/fin de cada prueba) | Carpeta lista para empaquetar: $OUT"
}

main() {
  parse_args "$@"
  trap on_int INT TERM
  check_prereqs
  select_mode
  prepare_output
  tools_init
  run_phases
}

main "$@"
