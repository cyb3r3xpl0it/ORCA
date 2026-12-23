#!/usr/bin/env bats
# Tests de modules/03g_acceso_remoto.sh (WinRM) y modules/00b_subdominios.sh.
# curl, getent y subfinder se sustituyen por funciones: no sale trafico ni se
# consulta DNS ni crt.sh.
#
# Ejecutar desde la raiz del repo:  bats enum_alcance/tests

bats_require_minimum_version 1.5.0

setup() {
  local base="$BATS_TEST_DIRNAME/.."
  # shellcheck source=../lib/ui.sh
  source "$base/lib/ui.sh"
  # shellcheck source=../lib/exec.sh
  source "$base/lib/exec.sh"
  # shellcheck source=../lib/nmap.sh
  source "$base/lib/nmap.sh"
  # shellcheck source=../lib/config.sh
  source "$base/lib/config.sh"
  OTROS_ETAPA1=()
  # shellcheck source=../modules/03g_acceso_remoto.sh
  source "$base/modules/03g_acceso_remoto.sh"
  # shellcheck source=../modules/00b_subdominios.sh
  source "$base/modules/00b_subdominios.sh"
  OUT="$BATS_TEST_TMPDIR"
  D="$BATS_TEST_TMPDIR/d"; mkdir -p "$D"
  TCP="$BATS_TEST_TMPDIR/puertos_tcp.txt"
  CALLS="$BATS_TEST_TMPDIR/calls.log"; : > "$CALLS"
  IPSF="$BATS_TEST_TMPDIR/ips.txt"; printf '10.0.0.5\n10.0.0.6\n' > "$IPSF"
  VHOST_DOMAIN=""
}

# El timeout real no veria las funciones simuladas
timeout() { shift; "$@"; }

curl() {
  local url=${!#}
  printf 'curl %s\n' "$*" >> "$CALLS"
  case $url in
    *crt.sh*)
      # name_value con varios nombres separados por \n (como el JSON real)
      printf '[{"name_value":"www.corp.test\\n*.corp.test"},{"name_value":"dev.corp.test"},'
      printf '{"name_value":"VPN.Corp.Test"},{"name_value":"otra-empresa.test"},{"name_value":"evilcorp.test"}]' ;;
    *) printf 'HTTP/1.1 401 \r\nWWW-Authenticate: Negotiate\r\n\r\n' ;;
  esac
}

# DNS simulado: www -> en alcance, dev -> fuera, vpn -> en alcance, resto no resuelve
getent() {
  case $2 in
    www.corp.test) echo "10.0.0.5        STREAM www.corp.test" ;;
    dev.corp.test) echo "203.0.113.9     STREAM dev.corp.test" ;;
    vpn.corp.test) echo "10.0.0.6        STREAM vpn.corp.test" ;;
    api.corp.test) echo "198.51.100.4    STREAM api.corp.test" ;;
    *) return 2 ;;
  esac
}

puertos() { printf '%s\n' "$@" > "$TCP"; }
estado() { awk -F'\t' -v n="$1" '$1 == n {print $3}' "$D/subdominios_candidatos.txt"; }

# ----------------------------------- WinRM -----------------------------------

@test "winrm: sin 5985/5986 no lanza nada y devuelve 1" {
  puertos 22 3389
  run otros_winrm 10.0.0.5 "$TCP" "" "$D"
  [[ $status -eq 1 ]]
  [[ ! -s $CALLS ]]
}

@test "winrm: POST vacio a /wsman por http en 5985 y https en 5986, sin credenciales" {
  puertos 5985 5986
  otros_winrm 10.0.0.5 "$TCP" "" "$D"; wait
  grep -q -- "-X POST .*--data  http://10.0.0.5:5985/wsman$" "$CALLS"
  grep -q 'https://10.0.0.5:5986/wsman$' "$CALLS"
  run ! grep -qE -- ' (-u|--user|--negotiate|--ntlm|--basic) ' "$CALLS"
  grep -q '^WWW-Authenticate: Negotiate' "$D/winrm_5985.txt"
}

@test "winrm: se registra en la etapa 1" {
  [[ " ${OTROS_ETAPA1[*]} " == *" otros_winrm "* ]]
}

# -------------------------------- Subdominios --------------------------------

@test "subdominios: sin dominios avisa y no consulta nada" {
  run alcance_subdominios "$D" "$IPSF"
  [[ $status -eq 0 ]]
  [[ $output == *"no hay dominios"* ]]
  [[ ! -s $CALLS && ! -e $D/subdominios_candidatos.txt ]]
}

@test "subdominios: filtra por dominio, normaliza y clasifica cada nombre" {
  VHOST_DOMAIN=corp.test
  alcance_subdominios "$D" "$IPSF"
  grep -q 'crt.sh/?q=%25.corp.test&output=json' "$CALLS"
  [[ $(estado www.corp.test) == "IP ya en alcance" ]]
  [[ $(estado vpn.corp.test) == "IP ya en alcance" ]]   # VPN.Corp.Test en minusculas
  [[ $(estado dev.corp.test) == "FUERA del alcance" ]]
  run ! grep -qE 'otra-empresa|evilcorp|^\*|^corp\.test' "$D/subdominios_candidatos.txt"
  [[ ! -e $D/.subdominios.tmp && ! -e $D/.subdominios.tmp.u ]]
}

@test "subdominios: NUNCA modifica las IPs del alcance" {
  VHOST_DOMAIN=corp.test
  local antes; antes=$(cat "$IPSF")
  alcance_subdominios "$D" "$IPSF"
  [[ $(cat "$IPSF") == "$antes" ]]
  run ! grep -qx 203.0.113.9 "$IPSF"
}

@test "subdominios: usa los hostnames del alcance y no los repite como candidatos" {
  printf 'www.corp.test -> 10.0.0.5\n' > "$D/hostnames.txt"
  alcance_subdominios "$D" "$IPSF"
  grep -q 'crt.sh/?q=%25.www.corp.test' "$CALLS"
  run ! grep -q '^www.corp.test' "$D/subdominios_candidatos.txt"
}

@test "subdominios: suma subfinder si esta instalado" {
  VHOST_DOMAIN=corp.test
  subfinder() { echo "subfinder $*" >> "$CALLS"; printf 'api.corp.test\nmail.otra.test\n'; }
  alcance_subdominios "$D" "$IPSF"
  grep -q 'subfinder -d corp.test -silent' "$CALLS"
  [[ $(estado api.corp.test) == "FUERA del alcance" ]]
  run ! grep -q 'mail.otra.test' "$D/subdominios_candidatos.txt"
}

@test "subdominios: respeta el tope SUB_MAX" {
  VHOST_DOMAIN=corp.test; SUB_MAX=1
  run alcance_subdominios "$D" "$IPSF"
  [[ $output == *"se resuelven solo los primeros 1"* ]]
  [[ $(grep -vc '^#' "$D/subdominios_candidatos.txt") -eq 1 ]]
}
