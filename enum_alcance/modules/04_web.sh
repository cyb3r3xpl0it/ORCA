# shellcheck shell=bash
# ================================ FASE 4: WEB ================================
# Deteccion http/https en todos los puertos TCP abiertos, sondeo masivo con
# httpx y pruebas por URL. Cada prueba por URL tiene su propia marca de estado.

# ------------------------------ Deteccion -----------------------------------
web_probe() {  # ip port tmpdir
  local s code
  for s in https http; do
    code=$(curl -sk -m 8 --connect-timeout 5 -A "$UA" -o /dev/null -w '%{http_code}' "$s://$1:$2/" 2>/dev/null)
    if [[ -n $code && $code != 000 ]]; then echo "$1;$2;$s;$s://$1:$2/;$code" > "$3/$2"; return; fi
  done
}

ip_webdetect() {
  local ip=$1 p="$OUT/02_puertos/$1" wd="$OUT/04_web/_deteccion" tmp port
  is_done "ip_$ip" webdetect && return
  tmp=$(mktemp -d)
  while read -r port; do
    [[ -z $port ]] && continue
    pool_wait 20; web_probe "$ip" "$port" "$tmp" &
  done < "$p/puertos_tcp.txt"
  wait
  cat "$tmp"/* 2>/dev/null | sort -t';' -k2,2n > "$wd/$ip.csv"; rm -rf "$tmp"
  ok "[$ip] servicios web: $(wc -l < "$wd/$ip.csv") [$(cut -d';' -f2,3 "$wd/$ip.csv" | tr ';' '/' | paste -sd,)]"
  mark_done "ip_$ip" webdetect
}

# Sondeo web masivo (solo httpx de ProjectDiscovery)
web_httpx() {  # urls.csv
  local csv=$1 n t0 rc
  [[ -n $HTTPX && -s $csv ]] || return 0
  n=$(wc -l < "$csv")
  log "httpx: sondeo web masivo ($n URL) con $HTTPX"
  t0=$(date +%s); bita_ini "$OUT/04_web/httpx.txt" "$HTTPX (sondeo masivo $n URL)"
  cut -d';' -f4 "$csv" | timeout 300 "$HTTPX" -silent -sc -title -tech-detect -server -ip \
    -json -o "$OUT/04_web/httpx.jsonl" > "$OUT/04_web/httpx.txt" 2>>"$ERRLOG"
  rc=$?; (( rc )) && warn "httpx fallo rc=$rc (continua)"
  bita_fin "$OUT/04_web/httpx.txt" "$rc" "$(( $(date +%s) - t0 ))" "$HTTPX"
}

# --------------------------- Pruebas por URL --------------------------------
# Revision propia de encabezados de seguridad cuando no hay shcheck.
# Escribe "Missing security header: X", formato que lee la matriz Web_discovery.
headers_builtin() {  # headers.txt salida.txt
  local hdr=$1 out=$2 h
  : > "$out"
  [[ -f $hdr ]] || return 0
  for h in Strict-Transport-Security Content-Security-Policy X-Frame-Options \
           X-Content-Type-Options Referrer-Policy Permissions-Policy X-XSS-Protection; do
    if grep -qiE "^$h:" "$hdr"; then echo "Header present: $h"
    else echo "Missing security header: $h"; fi
  done >> "$out"
}

web_base() {  # url dir
  local url=$1 d=$2
  xrun - curl -sk -m 15 -A "$UA" -D "$d/headers.txt" -o "$d/body.html" "$url"
  xrun "$d/options.txt" curl -sk -m 10 -i -A "$UA" -X OPTIONS "$url"
  xrun "$d/trace.txt" curl -sk -m 10 -i -A "$UA" -X TRACE -H "X-Trace-Probe: $TRACE_MARK" "$url"
  xrun "$d/robots.txt" curl -sk -m 10 -A "$UA" "${url%/}/robots.txt"
}

web_shcheck() {  # url dir
  local url=$1 d=$2
  if (( ${#SHCHECK_CMD[@]} )); then
    xrunb "$d/shcheck.txt" timeout 120 "${SHCHECK_CMD[@]}" -d -g -i -x -k --colours=none "$url"
    xrun  "$d/shcheck.json" timeout 120 "${SHCHECK_CMD[@]}" -d -g -j "$url"
    # si shcheck fallo, respaldo propio para no quedar sin dato
    [[ -s $d/shcheck.txt ]] || headers_builtin "$d/headers.txt" "$d/shcheck.txt"
  else
    headers_builtin "$d/headers.txt" "$d/shcheck.txt"
  fi
}

web_whatweb() {  # url dir
  xrun - timeout -k 10 "$T_WHATWEB" whatweb -a 3 --color=never --no-errors -U "$UA" \
       --log-brief="$2/whatweb.txt" --log-json="$2/whatweb.json" "$1"
}

web_crawl() {  # url dir   (la salida se llama katana.txt sea cual sea el crawler)
  local url=$1 d=$2
  case $CRAWLER in
    katana)    xrun - timeout -k 10 "$T_KATANA" katana -u "$url" -d 3 -jc -kf all -silent -nc -c 10 -p 5 -timeout 10 -o "$d/katana.txt" ;;
    hakrawler) echo "$url" | timeout "$T_KATANA" hakrawler -d 3 -u > "$d/katana.txt" 2>>"$ERRLOG" ;;
    gau)       timeout "$T_KATANA" gau --threads 5 "$(printf '%s' "$url" | sed -E 's#^[a-z]+://([^/]+).*#\1#')" > "$d/katana.txt" 2>>"$ERRLOG" ;;
    gospider)  timeout "$T_KATANA" gospider -s "$url" -d 3 -q > "$d/katana.txt" 2>>"$ERRLOG" ;;
  esac
}

# gobuster a prueba de comodines: si gobuster se queja de que un codigo/longitud
# coincide para rutas inexistentes, extrae ESE valor de su propio mensaje y
# relanza con --exclude-length / -b hasta que deje de quejarse (max 5 intentos).
gobuster_run() {  # url wordlist out log seedlen
  local url=$1 wl=$2 out=$3 lg=$4 excl=${5:-} bcodes="404" tries=0 args newlen newcode
  while (( tries < 5 )); do
    tries=$((tries + 1))
    args=(dir -u "$url" -w "$wl" -k -q --no-error -t "$GOBUSTER_THREADS" --timeout 10s -a "$UA" -o "$out" -b "$bcodes")
    (( GOB_EXCL )) && [[ -n $excl ]] && args+=(--exclude-length "$excl")
    xrunb "$lg" timeout -k 10 "$T_GOBUSTER" gobuster "${args[@]}"
    grep -qiE 'matches the provided options|wildcard|non existing urls|to continue please exclude' "$lg" || break
    newlen=$(grep -oiE 'Length: *[0-9]+' "$lg" | grep -oE '[0-9]+' | sort -un | paste -sd,)
    newcode=$(grep -oiE '=> *[0-9]{3}' "$lg" | grep -oE '[0-9]{3}' | sort -un | paste -sd,)
    if (( GOB_EXCL )) && [[ -n $newlen && ,$excl, != *,$newlen,* ]]; then
      excl=$(printf '%s\n%s\n' "$excl" "$newlen" | tr ',' '\n' | grep -E '^[0-9]+$' | sort -un | paste -sd,)
      printf '[retry %s] --exclude-length %s (comodin detectado por gobuster)\n' "$tries" "$excl" >> "$lg"
    elif [[ -n $newcode && ,$bcodes, != *,$newcode,* ]]; then
      bcodes=$(printf '%s\n%s\n' "$bcodes" "$newcode" | tr ',' '\n' | grep -E '^[0-9]+$' | sort -un | paste -sd,)
      printf '[retry %s] -b %s (comodin por codigo detectado por gobuster)\n' "$tries" "$bcodes" >> "$lg"
    else
      break   # no hay nada nuevo que ajustar
    fi
  done
}

# Fuzzing de directorios con el DIRTOOL disponible. Todas las variantes dejan
# gobuster.txt con formato "<ruta> (Status: NNN)" para la matriz y otras pruebas.
web_dirfuzz() {  # url dir
  local url=$1 d=$2 rnd wc wl gseed=""
  case $DIRTOOL in
    gobuster)
      # pre-sondeo de una ruta aleatoria para detectar soft-404
      rnd="/$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
      read -r wc wl < <(curl -sk -m 10 -A "$UA" -o /dev/null -w '%{http_code} %{size_download}\n' "${url%/}$rnd")
      if (( GOB_EXCL )) && [[ -n ${wc:-} && $wc != 404 && $wc != 000 ]]; then
        gseed=$wl; echo "Comodin pre-sondeo: $wc len $wl" > "$d/gobuster_comodin.txt"
      fi
      gobuster_run "$url" "$WORDLIST" "$d/gobuster.txt" "$d/gobuster.log" "$gseed"
      ;;
    feroxbuster)
      xrunb "$d/ferox.txt" timeout -k 10 "$T_GOBUSTER" feroxbuster -u "$url" -w "$WORDLIST" -k --silent \
            -t "$GOBUSTER_THREADS" -A -o "$d/ferox_raw.txt"
      grep -oE 'https?://\S+' "$d/ferox_raw.txt" 2>/dev/null | sort -u | awk '{print $1" (Status: 200)"}' > "$d/gobuster.txt"
      ;;
    dirb)
      xrunb "$d/dirb.txt" timeout -k 10 "$T_GOBUSTER" dirb "$url" "$WORDLIST" -S -r
      grep -oE '\+ \S+ \(CODE:[0-9]+' "$d/dirb.txt" 2>/dev/null \
        | sed -E 's#\+ (\S+) \(CODE:([0-9]+)#\1 (Status: \2)#' > "$d/gobuster.txt"
      ;;
    ffuf)
      xrun - timeout -k 10 "$T_FFUF" ffuf -u "${url%/}/FUZZ" -w "$WORDLIST" -t "$GOBUSTER_THREADS" \
            -maxtime "$FFUF_MT" -timeout "$FFUF_REQ_TO" "${FFUF_NI[@]}" -H "User-Agent: $UA" -mc all -fc 404 -of csv -o "$d/ffuf.csv" -s
      awk -F, 'NR>1{gsub(/"/,"",$1); gsub(/"/,"",$5); print "/"$1" (Status: "$5")"}' "$d/ffuf.csv" 2>/dev/null > "$d/gobuster.txt"
      ;;
  esac
}

web_ffuf() {  # url dir   vhosts (Host:) y descubrimiento de parametros
  local url=$1 d=$2
  # timeout -k: ffuf atrapa SIGTERM y espera a sus hilos; si alguno queda bloqueado
  # en una peticion no termina nunca. -k lo mata con SIGKILL pasado ese margen.
  if [[ -n $VHOST_DOMAIN && -n $VHOST_WL ]]; then
    log "[web] ffuf vhosts *.$VHOST_DOMAIN en $url (max ${T_FFUF_VHOST}s)"
    run_step "ffuf vhosts $url" "$d/ffuf_vhost.log" timeout -k 10 "$T_FFUF_VHOST" \
      ffuf -u "$url" -H "Host: FUZZ.$VHOST_DOMAIN" -w "$VHOST_WL" -t 40 -maxtime "$FFUF_VHOST_MT" \
           -timeout "$FFUF_REQ_TO" "${FFUF_NI[@]}" -mc all -fc 404 -ac -of csv -o "$d/ffuf_vhost.csv" -s
  fi
  run_step "ffuf params $url" "$d/ffuf_params.log" timeout -k 10 "$T_FFUF_PARAMS" \
    ffuf -u "${url%/}/?FUZZ=test" -w "$STATE/params.txt" -t 30 -maxtime "$FFUF_PARAMS_MT" \
         -timeout "$FFUF_REQ_TO" "${FFUF_NI[@]}" -mc 200,204,301,302,307,401,403,405,500 -ac -of csv -o "$d/ffuf_params.csv" -s
}

web_nikto() {  # url dir
  xrun - timeout -k 10 "$T_NIKTO" nikto -h "$1" -ask no -nointeractive -maxtime 18m -o "$2/nikto.txt" -Format txt
}

web_wafw00f() {  # url dir
  run_step "wafw00f $1" "$2/wafw00f.txt" timeout 120 wafw00f -a "$1"
}

web_screenshot() {  # url dir   (espera de carga + pausa para evitar capturas a medias)
  local url=$1 d="$2/captura"
  mkdir -p "$d"
  if [[ $SHOT == gowitness ]]; then
    if (( GOWITNESS_NEW )); then
      run_step "gowitness $url" "$d/gowitness.log" timeout 120 \
        gowitness scan single -u "$url" --screenshot-path "$d" --write-none --delay "$SHOT_DELAY" --timeout "$SHOT_LOAD_TO"
    else
      run_step "gowitness $url" "$d/gowitness.log" timeout 120 \
        gowitness single --disable-db -P "$d" --delay "$SHOT_DELAY" "$url"
    fi
  else
    run_step "eyewitness $url" "$d/eyewitness.log" timeout 150 \
      eyewitness --single "$url" -d "$d/ew" --no-prompt --timeout "$SHOT_LOAD_TO" --delay "$SHOT_DELAY" --max-retries 2
  fi
}

# web_step <clave_estado> <paso> <condicion 0|1> <funcion> args...
# Ejecuta la prueba solo si esta habilitada y no estaba hecha; luego la marca.
web_step() {
  local k=$1 step=$2 enabled=$3; shift 3
  (( enabled )) || return 0
  is_done "$k" "$step" && return 0
  "$@"
  mark_done "$k" "$step"
}

# cuenta_lineas <regex> <archivo>   0 si el archivo no existe
cuenta_lineas() { local n=0; [[ -f $2 ]] && n=$(grep -c -- "$1" "$2"); printf '%s' "${n:-0}"; }

# El orden importa: source y creds usan katana.txt/gobuster.txt; creds usa whatweb.txt.
url_tests() {  # "ip;port;scheme;url;code"
  local ip port s url code id d k
  local f_ww=0 f_crawl=0 f_dir=0 f_ffuf=0 f_waf=0 f_shot=0 f_nikto=0 f_creds=0
  IFS=';' read -r ip port s url code <<<"$1"
  id="${ip}_${port}_${s}"; d="$OUT/04_web/$id"; k="web_$id"
  mkdir -p "$d"
  have whatweb                       && f_ww=1
  [[ -n $CRAWLER ]]                  && f_crawl=1
  [[ -n $DIRTOOL && -n $WORDLIST ]]  && f_dir=1
  have ffuf                          && f_ffuf=1
  have wafw00f                       && f_waf=1
  [[ -n $SHOT ]]                     && f_shot=1
  (( DO_NIKTO ))                     && f_nikto=1
  (( NO_CREDS ))                     || f_creds=1
  web_step "$k" base     1          web_base       "$url" "$d"
  web_step "$k" shcheck  1          web_shcheck    "$url" "$d"
  web_step "$k" whatweb  "$f_ww"    web_whatweb    "$url" "$d"
  web_step "$k" katana   "$f_crawl" web_crawl      "$url" "$d"
  web_step "$k" gobuster "$f_dir"   web_dirfuzz    "$url" "$d"
  web_step "$k" ffuf     "$f_ffuf"  web_ffuf       "$url" "$d"
  web_step "$k" nikto    "$f_nikto" web_nikto      "$url" "$d"
  web_step "$k" source   1          dl_sources     "$ip" "$port" "$s" "$url" "$d"
  web_step "$k" apis     1          web_apis       "$url" "$d"
  web_step "$k" creds    "$f_creds" cred_test      "$ip" "$port" "$s" "$url" "$d"
  web_step "$k" wafw00f  "$f_waf"   web_wafw00f    "$url" "$d"
  web_step "$k" shot     "$f_shot"  web_screenshot "$url" "$d"
  ok "[web] $url  dirs=$(cuenta_lineas '(Status:' "$d/gobuster.txt") katana=$(cuenta_lineas '' "$d/katana.txt")"
}
