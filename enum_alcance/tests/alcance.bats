#!/usr/bin/env bats
# Tests de _expand_scope (modules/00_alcance.sh).
# nmap y getent se sustituyen por funciones con respuestas fijas: no se hace DNS
# ni se escanea nada, y no hace falta tener nmap instalado.
#
# Ejecutar desde la raiz del repo:  bats enum_alcance/tests

setup() {
  # shellcheck source=../modules/00_alcance.sh
  source "$BATS_TEST_DIRNAME/../modules/00_alcance.sh"
  D="$BATS_TEST_TMPDIR/00_alcance"
  mkdir -p "$D"
  LOGF="$BATS_TEST_TMPDIR/mensajes.log"
  NMAP_CALLS="$BATS_TEST_TMPDIR/nmap_calls.log"
  : > "$LOGF"; : > "$NMAP_CALLS"
  HOST_OUTSIDE_OK=0
}

warn() { echo "WARN $*" >> "$LOGF"; }
err()  { echo "ERR $*"  >> "$LOGF"; }

# nmap -n -sL <objetivo> -oG -
nmap() {
  echo "$3" >> "$NMAP_CALLS"
  echo "# Nmap 7.95 scan initiated as: nmap -n -sL $3 -oG -"
  case $3 in
    10.0.0.0/30)     printf 'Host: 10.0.0.%s ()\tStatus: Unknown\n' 0 1 2 3 ;;
    192.168.1.10-12) printf 'Host: 192.168.1.%s ()\tStatus: Unknown\n' 10 11 12 ;;
  esac
  echo "# Nmap done"
}

# getent ahostsv4 <host>  (una linea por IP y tipo de socket, como el real)
getent() {
  local ip
  case $2 in
    dentro.ejemplo.test) set -- 10.0.0.2 ;;
    fuera.ejemplo.test)  set -- 203.0.113.5 ;;
    mixto.ejemplo.test)  set -- 198.51.100.7 10.0.0.1 ;;
    *) return 2 ;;
  esac
  for ip in "$@"; do printf '%-15s STREAM x\n%-15s DGRAM\n' "$ip" "$ip"; done
}

# Escribe el alcance (una entrada por argumento) y lo expande
expandir() {
  printf '%s\n' "$@" > "$D/alcance_original.txt"
  _expand_scope "$D/alcance_original.txt" "$D" "$D/ips.txt"
}

# El archivo contiene exactamente estas lineas, en este orden
lineas() {
  local f=$1; shift
  local esperado actual
  esperado=$(printf '%s\n' "$@")
  actual=$(cat "$f")
  if [[ $actual != "$esperado" ]]; then
    printf -- '--- esperado (%s)\n%s\n--- obtenido\n%s\n' "$f" "$esperado" "$actual" >&2
    return 1
  fi
}

@test "IPs sueltas: ignora comentarios, espacios y lineas vacias, y quita duplicados" {
  expandir "10.1.1.1" "  10.1.1.2   # servidor web" "# comentario" "" "10.1.1.1"
  lineas "$D/ips.txt" 10.1.1.1 10.1.1.2
  [[ ! -s $NMAP_CALLS ]]
}

@test "CIDR se expande con nmap -sL" {
  expandir "10.0.0.0/30"
  lineas "$D/ips.txt" 10.0.0.0 10.0.0.1 10.0.0.2 10.0.0.3
  lineas "$NMAP_CALLS" 10.0.0.0/30
}

@test "rango con guion se expande con nmap -sL" {
  expandir "192.168.1.10-12"
  lineas "$D/ips.txt" 192.168.1.10 192.168.1.11 192.168.1.12
}

@test "hostname con guion no se trata como rango" {
  expandir "10.1.1.1" "app-1.ejemplo.test"
  [[ ! -s $NMAP_CALLS ]]
  lineas "$D/hostnames_no_resueltos.txt" app-1.ejemplo.test
}

@test "hostname dentro del rango declarado se incluye sin duplicar su IP" {
  expandir "10.0.0.0/30" "dentro.ejemplo.test"
  lineas "$D/ips.txt" 10.0.0.0 10.0.0.1 10.0.0.2 10.0.0.3
  lineas "$D/hostnames.txt" "dentro.ejemplo.test -> 10.0.0.2"
  [[ ! -s $D/hostnames_fuera_rango.txt ]]
}

@test "hostname que resuelve fuera del rango se EXCLUYE por defecto" {
  expandir "10.0.0.0/30" "fuera.ejemplo.test"
  lineas "$D/ips.txt" 10.0.0.0 10.0.0.1 10.0.0.2 10.0.0.3
  lineas "$D/hostnames_fuera_rango.txt" "fuera.ejemplo.test -> 203.0.113.5"
  grep -q '^ERR .*se EXCLUYEN' "$LOGF"
}

@test "hostname fuera del rango se incluye con -H (HOST_OUTSIDE_OK=1)" {
  HOST_OUTSIDE_OK=1
  expandir "10.0.0.0/30" "fuera.ejemplo.test"
  lineas "$D/ips.txt" 10.0.0.0 10.0.0.1 10.0.0.2 10.0.0.3 203.0.113.5
  lineas "$D/hostnames_fuera_rango.txt" "fuera.ejemplo.test -> 203.0.113.5"
  grep -q '^WARN .*se INCLUYEN por -H' "$LOGF"
}

@test "hostname con varias IPs: solo se excluyen las que quedan fuera" {
  expandir "10.0.0.0/30" "mixto.ejemplo.test"
  lineas "$D/hostnames.txt" "mixto.ejemplo.test -> 10.0.0.1 198.51.100.7"
  lineas "$D/hostnames_fuera_rango.txt" "mixto.ejemplo.test -> 198.51.100.7"
  run grep -x 198.51.100.7 "$D/ips.txt"
  [[ $status -ne 0 ]]
}

@test "alcance solo con hostnames: se incluyen y se avisa" {
  expandir "fuera.ejemplo.test" "dentro.ejemplo.test"
  lineas "$D/ips.txt" 203.0.113.5 10.0.0.2
  [[ ! -s $D/ips_declaradas.txt ]]
  grep -q '^WARN Alcance solo con hostnames' "$LOGF"
}

@test "hostname que no resuelve se omite y queda registrado" {
  expandir "10.1.1.1" "noexiste.ejemplo.test"
  lineas "$D/ips.txt" 10.1.1.1
  lineas "$D/hostnames_no_resueltos.txt" noexiste.ejemplo.test
  grep -q '^WARN Alcance: noexiste.ejemplo.test no resuelve' "$LOGF"
}

@test "hostnames en mayusculas se normalizan y se deduplican" {
  expandir "10.0.0.0/30" "DENTRO.Ejemplo.TEST" "dentro.ejemplo.test"
  lineas "$D/hostnames.txt" "dentro.ejemplo.test -> 10.0.0.2"
}

@test "no deja el temporal de trabajo" {
  expandir "10.0.0.0/30" "dentro.ejemplo.test"
  [[ ! -e $D/.ips_hostnames.tmp ]]
}
