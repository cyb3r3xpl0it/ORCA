#!/usr/bin/env bats
# Tests de modules/03f_ad.sh (Active Directory / Kerberos). kerbrute y
# GetNPUsers se sustituyen por funciones falsas: no sale trafico Kerberos.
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
  # shellcheck source=../lib/creds.sh
  source "$base/lib/creds.sh"
  # shellcheck source=../lib/config.sh
  source "$base/lib/config.sh"
  OTROS_ETAPA2=()
  # shellcheck source=../modules/03f_ad.sh
  source "$base/modules/03f_ad.sh"

  OUT="$BATS_TEST_TMPDIR"
  D="$BATS_TEST_TMPDIR/otros"; mkdir -p "$D" "$OUT/06_resumen"
  TCP="$BATS_TEST_TMPDIR/puertos_tcp.txt"
  CALLS="$BATS_TEST_TMPDIR/calls.log"; : > "$CALLS"
  VHOST_DOMAIN=""; KERBRUTE=""; GETNPUSERS=""
}

puertos() { printf '%s\n' "$@" > "$TCP"; }

# El modulo envuelve las herramientas en 'timeout'; el timeout real no veria las
# funciones simuladas, asi que lo reemplazamos por uno que solo descarta el plazo.
timeout() { shift; "$@"; }

# kerbrute falso: registra argumentos, escribe un usuario valido en el -o
kerbrute() {
  printf 'kerbrute %s\n' "$*" >> "$CALLS"
  echo "[+] VALID USERNAME:  administrator@corp.local"
}
# GetNPUsers falso: registra y escribe un hash AS-REP en el -outputfile
GetNPUsers() {
  printf 'GetNPUsers %s\n' "$*" >> "$CALLS"
  local out; while [[ $# -gt 1 ]]; do [[ $1 == -outputfile ]] && out=$2; shift; done
  [[ -n $out ]] && echo '$krb5asrep$23$svc_admin@CORP.LOCAL:aa$bb' > "$out"
}

@test "sin puerto 88 no hace nada y devuelve 1" {
  puertos 445 389; KERBRUTE=kerbrute
  echo "dc=corp,dc=local" > "$D/ldap_rootdse.txt"
  run otros_ad 10.0.0.5 "$TCP" "" "$D"
  [[ $status -eq 1 ]]
  [[ ! -s $CALLS ]]
}

@test "con 88 pero sin herramientas devuelve 1" {
  puertos 88
  echo "dc=corp,dc=local" > "$D/ldap_rootdse.txt"
  run otros_ad 10.0.0.5 "$TCP" "" "$D"
  [[ $status -eq 1 ]]
}

@test "con 88 y herramientas pero sin dominio avisa y devuelve 1" {
  puertos 88; KERBRUTE=kerbrute
  run otros_ad 10.0.0.5 "$TCP" "" "$D"
  [[ $status -eq 1 ]]
  [[ $output == *"sin dominio conocido"* ]]
  [[ ! -s $CALLS ]]
}

@test "dominio: toma dc= del rootDSE LDAP" {
  echo "dc=corp,dc=local" > "$D/ldap_rootdse.txt"
  [[ "$(_ad_domain "$D")" == "corp.local" ]]
}

@test "dominio: -D (VHOST_DOMAIN) tiene prioridad" {
  VHOST_DOMAIN="otro.local"
  echo "dc=corp,dc=local" > "$D/ldap_rootdse.txt"
  [[ "$(_ad_domain "$D")" == "otro.local" ]]
}

@test "dominio: enum4linux Domain Name" {
  printf 'Domain Name: EMPRESA\n' > "$D/enum4linux-ng.txt"
  [[ "$(_ad_domain "$D")" == "EMPRESA" ]]
}

@test "userlist: semilla + descubiertos, en minusculas y sin duplicados" {
  printf 'user:[Administrator] rid:[0x1f4]\nuser:[jperez] rid:[0x452]\n' > "$D/rpcclient_null.txt"
  _ad_userlist "$D" "$D/ul.txt"
  grep -qx administrator "$D/ul.txt"      # de la semilla y del descubrimiento, una sola vez
  [[ $(grep -c '^administrator$' "$D/ul.txt") -eq 1 ]]
  grep -qx jperez "$D/ul.txt"
  grep -qx krbtgt "$D/ul.txt"             # de la semilla
}

@test "kerbrute y AS-REP: comandos correctos y evidencia" {
  puertos 88 389; KERBRUTE=kerbrute; GETNPUSERS=GetNPUsers
  echo "dc=corp,dc=local" > "$D/ldap_rootdse.txt"
  otros_ad 10.0.0.5 "$TCP" "" "$D"; wait
  grep -q 'kerbrute userenum --dc 10.0.0.5 -d corp.local' "$CALLS"
  grep -q 'GetNPUsers corp.local/ -no-pass -usersfile' "$CALLS"
  grep -q -- '-dc-ip 10.0.0.5' "$CALLS"
  grep -q '^\$krb5asrep\$' "$D/ad_asrep_hashes.txt"
  grep -q 'AS-REP roasting: 1 hash' "$OUT/06_resumen/credenciales_encontradas.txt"
}

@test "AS-REP sin resultados no registra credencial" {
  puertos 88; GETNPUSERS=GetNPUsers
  GetNPUsers() { :; }   # no escribe hashes
  echo "dc=corp,dc=local" > "$D/ldap_rootdse.txt"
  otros_ad 10.0.0.5 "$TCP" "" "$D"; wait
  [[ ! -s $OUT/06_resumen/credenciales_encontradas.txt ]]
}

@test "se registra en la etapa 2 de otros servicios" {
  [[ " ${OTROS_ETAPA2[*]} " == *" otros_ad "* ]]
}
