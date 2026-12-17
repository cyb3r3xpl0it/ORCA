# shellcheck shell=bash
# ===== FASE 3d: credenciales por defecto en servicios (hydra | medusa) =======

# puerto -> modulo de cada herramienta
declare -gA BRUTE_HYDRA=( [22]=ssh [21]=ftp [23]=telnet [3389]=rdp [445]=smb [139]=smb
                          [5900]=vnc [3306]=mysql [1433]=mssql [5432]=postgres )
declare -gA BRUTE_MEDUSA=( [22]=ssh [21]=ftp [23]=telnet [3389]=rdp [445]=smbnt [139]=smbnt
                           [5900]=vnc [3306]=mysql [1433]=mssql [5432]=postgres )

ip_brute() {
  local ip=$1 tcp="$OUT/02_puertos/$1/puertos_tcp.txt" d="$OUT/03_servicios/$1/brute"
  local combos="$STATE/creds_combos.txt" port svc any=0
  is_done "ip_$ip" brute && return
  if (( NO_CREDS || NO_BRUTE )) || [[ -z $BRUTE || ! -s $tcp ]]; then mark_done "ip_$ip" brute; return; fi
  mkdir -p "$d"
  for port in $(grep -E '^[0-9]+$' "$tcp"); do
    if [[ $BRUTE == hydra ]]; then svc=${BRUTE_HYDRA[$port]:-}; else svc=${BRUTE_MEDUSA[$port]:-}; fi
    [[ -z $svc ]] && continue
    pool_wait 4
    if [[ $BRUTE == hydra ]]; then
      run_step "[$ip:$port] hydra $svc" "$d/hydra_${svc}_$port.txt" \
        timeout 360 hydra -C "$combos" -s "$port" -t 4 -f -I -o "$d/hydra_${svc}_$port.hits" "$svc://$ip" &
    else
      run_step "[$ip:$port] medusa $svc" "$d/medusa_${svc}_$port.txt" \
        timeout 360 medusa -h "$ip" -n "$port" -C "$combos" -M "$svc" -t 4 -F &
    fi
    any=1
  done
  wait
  # recolectar aciertos
  { grep -hiE '^\[[0-9]+\]\[[a-z]+\] host:' "$d"/hydra_*.hits 2>/dev/null
    grep -hiE 'ACCOUNT FOUND' "$d"/medusa_*.txt 2>/dev/null
  } | sed "s#^#$ip | servicio | #" >> "$OUT/06_resumen/credenciales_encontradas.txt"
  (( any )) && ok "[$ip] fuerza de credenciales en servicios -> brute/"
  mark_done "ip_$ip" brute
}
