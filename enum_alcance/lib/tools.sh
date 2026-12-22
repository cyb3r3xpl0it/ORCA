# shellcheck shell=bash
# -----------------------------------------------------------------------------
#  tools.sh - deteccion de herramientas y eleccion de alternativas, para que
#  el script funcione con lo que haya instalado en el equipo.
# -----------------------------------------------------------------------------
# shellcheck disable=SC2034  # variables consumidas por los modulos

_detect_optional() {
  local t
  for t in "${OPTIONAL_TOOLS[@]}"; do
    have "$t" || warn "No encontrado: $t (se omite esa prueba)"
  done
}

# Captura de pantalla web: gowitness (detecta sintaxis nueva vs antigua) o eyewitness
_detect_screenshot() {
  SHOT=""; GOWITNESS_NEW=0
  if have gowitness; then
    SHOT=gowitness
    gowitness scan --help >/dev/null 2>&1 && GOWITNESS_NEW=1
  elif have eyewitness; then SHOT=eyewitness
  else warn "No encontrado gowitness ni eyewitness (se omiten capturas web)"; fi
}

# Resolucion de la wordlist (soporta .gz, SecLists y dirb)
_resolve_wordlist() {
  local c dst
  if [[ ! -f $WORDLIST ]]; then
    local candidates=("$WORDLIST"
      /usr/share/wordlists/dirbuster/directory-list-1.0.txt
      /usr/share/seclists/Discovery/Web-Content/directory-list-1.0.txt
      /usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-1.0.txt
      /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt
      /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt
      /usr/share/seclists/Discovery/Web-Content/common.txt
      /usr/share/wordlists/dirb/common.txt)
    WORDLIST=""
    for c in "${candidates[@]}"; do
      [[ -f $c ]] && { WORDLIST=$c; break; }
      if [[ -f $c.gz ]]; then
        dst="$STATE/$(basename "${c%.gz}")"
        [[ -s $dst ]] || gunzip -c "$c.gz" > "$dst" 2>/dev/null
        [[ -s $dst ]] && { WORDLIST=$dst; break; }
      fi
    done
  fi
  if [[ -n $WORDLIST ]]; then ok "Wordlist: $WORDLIST"; else warn "Sin wordlist de directorios (se omite fuzzing de rutas)"; fi
}

# shcheck: ruta primaria, venv de pipx, PATH o modulo de python.
# Se ejecuta directo si es ejecutable (respeta el venv), si no con python3.
_resolve_shcheck() {
  local c mod=0
  if [[ ! -f $SHCHECK ]]; then
    SHCHECK=""
    for c in /root/.local/bin/shcheck.py "$HOME/.local/bin/shcheck.py" \
             /root/.local/pipx/venvs/shcheck/bin/shcheck.py "$HOME/.local/pipx/venvs/shcheck/bin/shcheck.py" \
             /opt/shcheck/shcheck.py /usr/share/shcheck/shcheck.py /usr/local/bin/shcheck.py; do
      [[ -f $c ]] && { SHCHECK=$c; break; }
    done
    [[ -z $SHCHECK ]] && have shcheck.py && SHCHECK=$(command -v shcheck.py)
    [[ -z $SHCHECK ]] && have shcheck && SHCHECK=$(command -v shcheck)
    [[ -z $SHCHECK ]] && python3 -c 'import shcheck' >/dev/null 2>&1 && mod=1
  fi
  SHCHECK_CMD=()
  if   [[ -n $SHCHECK && -x $SHCHECK ]]; then SHCHECK_CMD=("$SHCHECK")
  elif [[ -n $SHCHECK ]];               then SHCHECK_CMD=(python3 "$SHCHECK")
  elif (( mod ));                       then SHCHECK_CMD=(python3 -m shcheck)
  fi
  if (( ${#SHCHECK_CMD[@]} )); then ok "shcheck: ${SHCHECK_CMD[*]}"
  else warn "shcheck no disponible (se usara revision propia de encabezados)"; fi
}

# Fuzzer de directorios y crawler con respaldo
_detect_web_tools() {
  DIRTOOL=""; GOB_EXCL=0
  if   have gobuster;    then DIRTOOL=gobuster; gobuster dir --help 2>&1 | grep -q 'exclude-length' && GOB_EXCL=1
  elif have feroxbuster; then DIRTOOL=feroxbuster
  elif have dirb;        then DIRTOOL=dirb
  elif have ffuf;        then DIRTOOL=ffuf
  else warn "Sin fuzzer de directorios (gobuster/feroxbuster/dirb/ffuf)"; fi
  [[ -n $DIRTOOL ]] && ok "Fuzzing de directorios: $DIRTOOL"

  # ffuf v2 tiene consola interactiva (lee de la terminal); se desactiva si la version lo admite
  FFUF_NI=()
  have ffuf && ffuf -h 2>&1 | grep -q -- '-noninteractive' && FFUF_NI=(-noninteractive)

  CRAWLER=""
  if   have katana;    then CRAWLER=katana
  elif have hakrawler; then CRAWLER=hakrawler
  elif have gau;       then CRAWLER=gau
  elif have gospider;  then CRAWLER=gospider
  else warn "Sin crawler (katana/hakrawler/gau/gospider)"; fi
  [[ -n $CRAWLER ]] && ok "Crawler: $CRAWLER"

  # Wordlist de vhosts/subdominios (para ffuf con -D)
  local c
  VHOST_WL=""
  for c in /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
           /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
           /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
           /usr/share/dnsrecon/subdomains-top1mil.txt; do
    [[ -f $c ]] && { VHOST_WL=$c; break; }
  done

  (( DO_NIKTO )) && ! have nikto && { warn "nikto no encontrado"; DO_NIKTO=0; }
  TESTSSL=""
  if (( DO_TESTSSL )); then
    if have testssl; then TESTSSL=testssl; elif have testssl.sh; then TESTSSL=testssl.sh
    else warn "testssl no encontrado"; DO_TESTSSL=0; fi
  fi
}

# Motor rapido de puertos TCP y httpx de ProjectDiscovery
_detect_port_engines() {
  TCPFAST=nmap
  if   have rustscan; then TCPFAST=rustscan
  elif have naabu;    then TCPFAST=naabu
  elif have masscan;  then TCPFAST=masscan; fi

  # httpx: usar SOLO el de ProjectDiscovery (el httpx de Python NO acepta -silent/-sc).
  # En Kali el binario de PD suele llamarse httpx-toolkit.
  local h
  HTTPX=""
  for h in httpx-toolkit httpx-pd httpx \
           "$HOME/.local/bin/httpx" /root/.local/bin/httpx \
           "$HOME/go/bin/httpx" /root/go/bin/httpx /usr/local/bin/httpx; do
    if [[ $h == */* ]]; then [[ -x $h ]] || continue; else have "$h" || continue; fi
    if "$h" -version >/dev/null 2>&1; then HTTPX=$h; break; fi   # -version solo lo acepta el de PD
  done
  [[ -z $HTTPX ]] && have httpx && warn "httpx presente no es el de ProjectDiscovery (se omite el sondeo masivo)"
  ok "Motor de puertos TCP: $TCPFAST$( [[ -n $HTTPX ]] && printf ' | web: %s' "$HTTPX")"
}

# Herramientas de servicios: SMB y fuerza de credenciales
_detect_service_tools() {
  SMBENUM=""
  if   have enum4linux-ng; then SMBENUM=enum4linux-ng
  elif have enum4linux;    then SMBENUM=enum4linux; fi

  SMBTOOL=""
  if   have crackmapexec; then SMBTOOL=crackmapexec
  elif have nxc;          then SMBTOOL=nxc; fi

  KERBRUTE=""
  have kerbrute && KERBRUTE=kerbrute
  GETNPUSERS=""
  for _g in impacket-GetNPUsers GetNPUsers.py GetNPUsers; do
    have "$_g" && { GETNPUSERS=$_g; break; }
  done
  unset _g

  BRUTE=""
  if   have hydra;  then BRUTE=hydra
  elif have medusa; then BRUTE=medusa; fi
  if [[ -n $BRUTE ]] && (( ! NO_CREDS && ! NO_BRUTE )); then ok "Fuerza de credenciales en servicios: $BRUTE"; fi
}

# Tasa por IP, interfaz, opciones de nmap y scripts NSE disponibles
_compute_scan_options() {
  PRATE=$(( RATE / JOBS )); (( PRATE < 500 )) && PRATE=500
  NMAP_IF=(); MASSCAN_IF=()
  [[ -n $IFACE ]] && { NMAP_IF=(-e "$IFACE"); MASSCAN_IF=(-e "$IFACE"); }
  ICMPRL=()
  if (( ! NO_UDP )) && nmap --defeat-icmp-ratelimit -sU -p 9 -n -Pn 127.0.0.1 -oG /dev/null >/dev/null 2>&1; then
    ICMPRL=(--defeat-icmp-ratelimit)
  fi
  NSE_TCP=$(filter_nse "$NSE_TCP_WANTED")
  NSE_UDP=$(filter_nse "$NSE_UDP_WANTED")
}

tools_init() {
  _detect_optional
  _detect_screenshot
  _resolve_wordlist
  _resolve_shcheck
  _detect_web_tools
  _detect_port_engines
  _detect_service_tools
  _compute_scan_options
}
