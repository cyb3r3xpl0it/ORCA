#!/usr/bin/env bash
# =============================================================================
#  instalar_herramientas.sh - instala y verifica las herramientas que usa
#  enum_alcance.sh. Pensado para Kali/Debian/Ubuntu (apt).
#
#  Para cada herramienta:
#    1. si el comando ya existe, no hace nada;
#    2. si apt tiene candidato para alguno de sus paquetes, lo instala;
#    3. si no, intenta la alternativa: pipx (paquetes de PyPI) o, solo con -g,
#       go install (herramientas en Go, p. ej. de ProjectDiscovery);
#    4. al final muestra un informe OK/FALTA y sale con 1 si falta alguna
#       herramienta OBLIGATORIA.
#  No se usa set -e a proposito: un paquete que falle no debe frenar el resto.
#
#  Uso:
#    sudo ./instalar_herramientas.sh            instala todo lo que falte
#    ./instalar_herramientas.sh -c              solo comprueba (no instala, sin root)
#    sudo ./instalar_herramientas.sh -m         solo las obligatorias
#    sudo ./instalar_herramientas.sh -g         permite go install como alternativa
# =============================================================================
set -uo pipefail

CHECK_ONLY=0; MINIMAL=0; USE_GO=0
LOGFILE="/tmp/instalar_herramientas_$(date +%Y%m%d_%H%M%S).log"
export DEBIAN_FRONTEND=noninteractive
# Las herramientas de pipx/go quedan en /usr/local/bin para que root (sudo) las vea
export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin GOBIN=/usr/local/bin

if [[ -t 1 ]]; then R=$'\e[1;31m'; G=$'\e[1;32m'; Y=$'\e[1;33m'; B=$'\e[1;34m'; N=$'\e[0m'
else R=""; G=""; Y=""; B=""; N=""; fi
log()  { printf '%s[*]%s %s\n' "$B" "$N" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s[!]%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# -----------------------------------------------------------------------------
#  Catalogo:  nivel|comando(s)|paquetes apt (en orden de preferencia)|alternativa
#    nivel:  R = obligatoria   O = opcional (enum_alcance omite esa prueba si falta)
#    comando(s): basta con que exista UNO (separados por espacio)
#    alternativa: pipx:<paquete PyPI> | go:<modulo>@<version> | vacio
#  Las herramientas con alternativas dentro de enum_alcance (rustscan/naabu/
#  masscan, gobuster/feroxbuster/dirb/ffuf...) se listan todas: se instala lo
#  que exista en el repositorio.
# -----------------------------------------------------------------------------
CATALOGO=(
  # --- obligatorias ---
  "R|nmap|nmap|"
  "R|curl|curl|"
  "R|python3|python3|"
  "R|openssl|openssl|"
  "R|timeout|coreutils|"
  "R|awk|gawk mawk|"
  "R|grep|grep|"
  "R|sed|sed|"
  "R|ip|iproute2|"
  "R|gunzip|gzip|"
  # --- puertos ---
  "O|masscan|masscan|"
  "O|rustscan|rustscan|"
  "O|naabu|naabu|go:github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  # --- web ---
  "O|gobuster|gobuster|go:github.com/OJ/gobuster/v3@latest"
  "O|ffuf|ffuf|go:github.com/ffuf/ffuf/v2@latest"
  "O|feroxbuster|feroxbuster|"
  "O|dirb|dirb|"
  "O|katana|katana|go:github.com/projectdiscovery/katana/cmd/katana@latest"
  "O|hakrawler|hakrawler|go:github.com/hakluke/hakrawler@latest"
  "O|whatweb|whatweb|"
  "O|httpx-toolkit httpx-pd|httpx-toolkit|go:github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "O|nuclei|nuclei|go:github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "O|nikto|nikto|"
  "O|subfinder|subfinder|go:github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "O|wafw00f|wafw00f|pipx:wafw00f"
  "O|gowitness eyewitness|gowitness eyewitness|go:github.com/sensepost/gowitness@latest"
  "O|shcheck.py shcheck|shcheck|pipx:shcheck"
  # --- TLS / SSH ---
  "O|sslscan|sslscan|"
  "O|testssl testssl.sh|testssl.sh|"
  "O|ssh-audit|ssh-audit|pipx:ssh-audit"
  # --- SMB / AD / LDAP ---
  "O|smbclient|smbclient|"
  "O|rpcclient|samba-common-bin|"
  "O|enum4linux-ng enum4linux|enum4linux-ng enum4linux|"
  "O|smbmap|smbmap|"
  "O|nxc crackmapexec|netexec crackmapexec|"
  "O|ldapsearch|ldap-utils|"
  "O|ldapdomaindump|python3-ldapdomaindump|pipx:ldapdomaindump"
  "O|kerbrute|kerbrute|go:github.com/ropnop/kerbrute@latest"
  "O|impacket-GetNPUsers GetNPUsers.py|python3-impacket impacket-scripts|pipx:impacket"
  # --- otros servicios ---
  "O|onesixtyone|onesixtyone|"
  "O|snmpwalk|snmp|"
  "O|snmp-check|snmpcheck|"
  "O|ike-scan|ike-scan|"
  "O|smtp-user-enum|smtp-user-enum|"
  "O|redis-cli|redis-tools|"
  "O|rsync|rsync|"
  "O|showmount|nfs-common|"
  "O|finger|finger|"
  "O|nc|netcat-openbsd netcat-traditional|"
  "O|dig|bind9-dnsutils dnsutils|"
  "O|dnsrecon|dnsrecon|"
  "O|dnsenum|dnsenum|"
  "O|fierce|fierce|"
  "O|odat|odat|"
  "O|tnscmd10g|tnscmd10g|"
  # --- credenciales y vulnerabilidades ---
  "O|hydra|hydra|"
  "O|medusa|medusa|"
  "O|searchsploit|exploitdb|"
)

# Wordlists: nivel|archivo esperado (basta uno)|paquetes apt
WORDLISTS=(
  "O|/usr/share/wordlists/dirbuster/directory-list-1.0.txt /usr/share/dirbuster/wordlists/directory-list-1.0.txt /usr/share/seclists/Discovery/Web-Content/directory-list-1.0.txt /usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/wordlists/dirb/common.txt|dirbuster seclists dirb"
  "O|/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt|seclists"
)

usage() {
  sed -n '3,/^# =====/{s/^# \{0,1\}//;p}' "$0" | sed '$d'
  exit "${1:-1}"
}

while getopts "cmgh" opt; do
  case $opt in
    c) CHECK_ONLY=1 ;;  m) MINIMAL=1 ;;  g) USE_GO=1 ;;
    h) usage 0 ;;       *) usage 1 ;;
  esac
done

# ------------------------------ Utilidades -----------------------------------
any_cmd()   { local c; for c in $1; do have "$c" && return 0; done; return 1; }
any_file()  { local f; for f in $1; do [[ -f $f ]] && return 0; done; return 1; }
# Primer paquete de la lista con candidato en apt (o nada)
apt_pick() {
  local p cand
  for p in $1; do
    cand=$(apt-cache policy "$p" 2>/dev/null | awk '/Candidate:/{print $2}')
    [[ -n $cand && $cand != "(none)" ]] && { printf '%s' "$p"; return 0; }
  done
  return 1
}
apt_install() {  # paquetes...
  log "apt-get install $*"
  apt-get install -y --no-install-recommends "$@" >>"$LOGFILE" 2>&1
}
pipx_install() {
  have pipx || { apt_pick pipx >/dev/null && apt_install pipx; } || return 1
  log "pipx install $1"
  pipx install "$1" >>"$LOGFILE" 2>&1
}
go_install() {
  have go || { apt_pick golang-go >/dev/null && apt_install golang-go; } || return 1
  # naabu necesita las cabeceras de libpcap
  [[ $1 == *naabu* ]] && apt_pick libpcap-dev >/dev/null && apt_install libpcap-dev
  log "go install $1"
  go install "$1" >>"$LOGFILE" 2>&1
}
should_process() { [[ $1 == R ]] || (( ! MINIMAL )); }

# ------------------------------ Instalacion ----------------------------------
install_missing() {
  local entry lvl cmds pkgs alt pick
  local apt_batch=() pending=()

  log "Actualizando indices de apt (log: $LOGFILE)"
  apt-get update >>"$LOGFILE" 2>&1 || warn "apt-get update fallo; se sigue con los indices actuales"

  # 1) Reunir paquetes apt de lo que falta
  for entry in "${CATALOGO[@]}"; do
    IFS='|' read -r lvl cmds pkgs alt <<<"$entry"
    should_process "$lvl" || continue
    any_cmd "$cmds" && continue
    if pick=$(apt_pick "$pkgs"); then apt_batch+=("$pick"); else pending+=("$entry"); fi
  done
  for entry in "${WORDLISTS[@]}"; do
    IFS='|' read -r lvl cmds pkgs <<<"$entry"
    should_process "$lvl" || continue
    any_file "$cmds" && continue
    for pick in $pkgs; do apt_pick "$pick" >/dev/null && apt_batch+=("$pick"); done
  done
  mapfile -t apt_batch < <(printf '%s\n' "${apt_batch[@]}" | sed '/^$/d' | sort -u)

  # 2) Instalar en bloque; si el bloque falla, uno a uno para aislar el que rompe
  if (( ${#apt_batch[@]} )); then
    if ! apt_install "${apt_batch[@]}"; then
      warn "La instalacion en bloque fallo; se reintenta paquete a paquete"
      for pick in "${apt_batch[@]}"; do apt_install "$pick" || warn "No se pudo instalar $pick (ver $LOGFILE)"; done
    fi
  else
    ok "No hay paquetes apt pendientes"
  fi

  # 3) Alternativas para lo que no esta en apt
  for entry in "${pending[@]}"; do
    IFS='|' read -r lvl cmds pkgs alt <<<"$entry"
    any_cmd "$cmds" && continue
    case $alt in
      pipx:*) pipx_install "${alt#pipx:}" || warn "pipx no pudo instalar ${alt#pipx:}" ;;
      go:*)
        if (( USE_GO )); then go_install "${alt#go:}" || warn "go install fallo: ${alt#go:}"
        else warn "${cmds%% *}: no esta en apt; usa -g para instalarlo con go install"; fi ;;
      *) warn "${cmds%% *}: sin paquete apt ni alternativa automatica (instalar a mano)" ;;
    esac
  done

  # 4) Plantillas de nuclei (enum_alcance lo ejecuta con -duc, sin actualizar)
  if have nuclei; then
    log "Actualizando plantillas de nuclei"
    nuclei -update-templates >>"$LOGFILE" 2>&1 || warn "No se pudieron actualizar las plantillas de nuclei"
  fi
}

# ------------------------------- Informe -------------------------------------
report() {
  local entry lvl cmds pkgs alt found c miss_r=0 miss_o=0
  echo
  printf '%-8s %-6s %-26s %s\n' ESTADO NIVEL HERRAMIENTA "RUTA / PAQUETES"
  printf '%s\n' "------------------------------------------------------------------------------"
  for entry in "${CATALOGO[@]}"; do
    IFS='|' read -r lvl cmds pkgs alt <<<"$entry"
    should_process "$lvl" || continue
    found=""
    for c in $cmds; do have "$c" && { found=$(command -v "$c"); break; }; done
    if [[ -n $found ]]; then
      printf '%s%-8s%s %-6s %-26s %s\n' "$G" OK "$N" "$lvl" "${cmds// /|}" "$found"
    else
      printf '%s%-8s%s %-6s %-26s %s\n' "$R" FALTA "$N" "$lvl" "${cmds// /|}" "apt: $pkgs${alt:+ | $alt}"
      [[ $lvl == R ]] && miss_r=$((miss_r + 1)) || miss_o=$((miss_o + 1))
    fi
  done
  for entry in "${WORDLISTS[@]}"; do
    IFS='|' read -r lvl cmds pkgs <<<"$entry"
    should_process "$lvl" || continue
    found=""
    for c in $cmds; do [[ -f $c ]] && { found=$c; break; }; done
    if [[ -n $found ]]; then
      printf '%s%-8s%s %-6s %-26s %s\n' "$G" OK "$N" "$lvl" wordlist "$found"
    else
      printf '%s%-8s%s %-6s %-26s %s\n' "$R" FALTA "$N" "$lvl" wordlist "apt: $pkgs (${cmds%% *})"
      miss_o=$((miss_o + 1))
    fi
  done
  echo
  if (( miss_r )); then
    printf '%sFaltan %d herramienta(s) OBLIGATORIA(s): enum_alcance.sh no arrancara.%s\n' "$R" "$miss_r" "$N"
  else
    ok "Todas las obligatorias estan instaladas."
  fi
  (( miss_o )) && warn "$miss_o opcional(es) ausente(s): enum_alcance.sh omitira esas pruebas."
  (( miss_r == 0 ))
}

# -------------------------------- Principal ----------------------------------

if (( ! CHECK_ONLY )); then
  have apt-get || die "Este instalador requiere apt (Kali/Debian/Ubuntu); usa -c para solo comprobar."
  [[ $EUID -eq 0 ]] || die "Ejecuta como root (sudo) para instalar, o usa -c para solo comprobar."
  grep -qi kali /etc/os-release 2>/dev/null \
    || warn "No es Kali: varias herramientas (nuclei, enum4linux-ng, odat...) no estan en este repositorio."
  install_missing
fi
report
