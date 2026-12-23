# shellcheck shell=bash
# ===== FASE 0b: subdominios por fuentes pasivas (solo con -P) ===============
# Consulta certificados publicos (crt.sh) y, si esta instalado, subfinder, para
# los dominios de -D y los hostnames del alcance.
#
# OJO: los dominios del cliente se envian a servicios de TERCEROS; por eso solo
# se ejecuta con -P.
# NUNCA amplia el alcance: deja 00_alcance/subdominios_candidatos.txt con cada
# nombre, sus IPs y si caen dentro o FUERA de lo declarado, para pedir
# autorizacion al cliente antes de escanear ninguno.

# _crtsh <dominio>   nombres de los certificados (uno por linea, sin filtrar)
_crtsh() {
  _cmdlog "curl https://crt.sh/?q=%.$1&output=json"
  curl -s --max-time 60 -A "$UA" "https://crt.sh/?q=%25.$1&output=json" 2>>"$ERRLOG" \
    | grep -oP '"name_value":"\K[^"]+' | sed 's/\\n/\n/g'
}

# _solo_del_dominio <dominio>   filtra stdin: minusculas, sin "*.", solo <x>.dominio
_solo_del_dominio() {
  tr -d '\r' | awk -v dm="${1,,}" '{
    n = tolower($0); sub(/^\*\./, "", n)
    if (n ~ /^[a-z0-9.-]+$/ && (n == dm || substr(n, length(n) - length(dm)) == "." dm)) print n
  }'
}

# alcance_subdominios <dir_00_alcance> <archivo_ips_en_alcance>
alcance_subdominios() {
  local d=$1 ips_file=$2 dom n ips ip st fuera=0
  local out="$d/subdominios_candidatos.txt" raw="$d/.subdominios.tmp"
  local -a doms=()
  [[ -n $VHOST_DOMAIN ]] && doms+=("${VHOST_DOMAIN,,}")
  [[ -f $d/hostnames.txt ]] && mapfile -t -O "${#doms[@]}" doms < <(awk 'NF {print tolower($1)}' "$d/hostnames.txt")
  if (( ! ${#doms[@]} )); then
    warn "Subdominios (-P): no hay dominios (usa -D o pon hostnames en el alcance)"; return 0
  fi
  mapfile -t doms < <(printf '%s\n' "${doms[@]}" | sort -u)
  warn "Subdominios (-P): se envian a fuentes publicas (crt.sh$(have subfinder && echo ', subfinder')): ${doms[*]}"
  : > "$raw"
  for dom in "${doms[@]}"; do
    _crtsh "$dom" | _solo_del_dominio "$dom" >> "$raw"
    if have subfinder; then
      xrun "$d/subfinder_$dom.txt" timeout 300 subfinder -d "$dom" -silent
      _solo_del_dominio "$dom" < "$d/subfinder_$dom.txt" >> "$raw"
    fi
  done
  # Fuera los que ya estan en el alcance como dominio/hostname
  sort -u "$raw" | { grep -vxFf <(printf '%s\n' "${doms[@]}") || true; } > "$raw.u"  # 0 candidatos no es error
  n=$(wc -l < "$raw.u")
  (( n > SUB_MAX )) && warn "Subdominios: $n candidatos, se resuelven solo los primeros $SUB_MAX"
  printf '# nombre\tIPs\testado\n' > "$out"
  while read -r dom; do
    ips=$(getent ahostsv4 "$dom" 2>/dev/null | awk '{print $1}' | sort -uV | paste -sd' ')
    if [[ -z $ips ]]; then
      st="no resuelve"
    else
      st="FUERA del alcance"
      for ip in $ips; do grep -qxF "$ip" "$ips_file" 2>/dev/null && { st="IP ya en alcance"; break; }; done
      [[ $st == FUERA* ]] && fuera=$((fuera + 1))
    fi
    printf '%s\t%s\t%s\n' "$dom" "${ips:--}" "$st" >> "$out"
  done < <(head -n "$SUB_MAX" "$raw.u")
  rm -f "$raw" "$raw.u"
  ok "Subdominios (-P): $n candidato(s), $fuera FUERA del alcance -> $out (NO se escanean: pide autorizacion)"
}
