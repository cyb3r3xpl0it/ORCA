#!/usr/bin/env bats
# Tests de modules/03e_sin_auth.sh. curl se sustituye por una funcion que
# registra cada peticion y responde segun el esquema y el puerto: no sale
# trafico a ningun sitio.
#
# Ejecutar desde la raiz del repo:  bats enum_alcance/tests

bats_require_minimum_version 1.5.0  # run ! (negacion que si hace fallar el test)

setup() {
  local base="$BATS_TEST_DIRNAME/.."
  # shellcheck source=../lib/ui.sh
  source "$base/lib/ui.sh"
  # shellcheck source=../lib/exec.sh
  source "$base/lib/exec.sh"
  # shellcheck source=../lib/nmap.sh
  source "$base/lib/nmap.sh"
  OTROS_ETAPA1=()
  # shellcheck source=../modules/03e_sin_auth.sh
  source "$base/modules/03e_sin_auth.sh"
  OUT="$BATS_TEST_TMPDIR"
  D="$BATS_TEST_TMPDIR/otros"; mkdir -p "$D"
  TCP="$BATS_TEST_TMPDIR/puertos_tcp.txt"
  CALLS="$BATS_TEST_TMPDIR/curl_calls.log"; : > "$CALLS"
  # Por defecto: puertos TLS para los que hablan https
  TLS_PORTS=" 10250 6443 2376 "
}

# curl falso: registra los argumentos; la URL es el ultimo
curl() {
  local url=${!#} port
  printf '%s\n' "$*" >> "$CALLS"
  port=${url#*://*:}; port=${port%%/*}
  if [[ $url == http://* && $TLS_PORTS == *" $port "* ]]; then
    printf 'HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n'
  else
    printf 'HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{"ok":true}'
  fi
}

puertos() { printf '%s\n' "$@" > "$TCP"; }

@test "sin puertos relevantes no lanza nada y devuelve 1" {
  puertos 22 80 443
  run otros_noauth_http 10.0.0.5 "$TCP" "" "$D"
  [[ $status -eq 1 ]]
  run otros_memcached 10.0.0.5 "$TCP" "" "$D"
  [[ $status -eq 1 ]]
  [[ ! -s $CALLS ]]
}

@test "solo consulta los puertos abiertos" {
  puertos 22 9200 5984
  otros_noauth_http 10.0.0.5 "$TCP" "" "$D"; wait
  [[ $(grep -c . "$CALLS") -eq 3 ]]
  grep -q 'http://10.0.0.5:9200/$' "$CALLS"
  grep -q 'http://10.0.0.5:9200/_cat/indices' "$CALLS"
  grep -q 'http://10.0.0.5:5984/_all_dbs$' "$CALLS"
  [[ -s $D/noauth_elasticsearch_9200.txt && -s $D/noauth_couchdb_5984.txt ]]
}

@test "si el puerto habla TLS reintenta por https y guarda esa respuesta" {
  puertos 9200
  TLS_PORTS=" 9200 "
  otros_noauth_http 10.0.0.5 "$TCP" "" "$D"; wait
  grep -q 'http://10.0.0.5:9200/$' "$CALLS"
  grep -q 'https://10.0.0.5:9200/$' "$CALLS"
  grep -q '^HTTP/1.1 200' "$D/noauth_elasticsearch_9200.txt"
}

@test "kubelet y API de Kubernetes van directos por https" {
  puertos 10250 6443
  otros_noauth_http 10.0.0.5 "$TCP" "" "$D"; wait
  run ! grep -q 'http://' "$CALLS"
  grep -q 'https://10.0.0.5:10250/runningpods/$' "$CALLS"
  grep -q 'https://10.0.0.5:6443/api/v1/namespaces$' "$CALLS"
}

@test "etcd pide solo nombres de clave (keys_only) y con limite" {
  puertos 2379
  otros_noauth_http 10.0.0.5 "$TCP" "" "$D"; wait
  grep -- '-X POST' "$CALLS" | grep -q '"keys_only":true,"limit":20'
  grep -q 'http://10.0.0.5:2379/v3/kv/range$' "$CALLS"
}

@test "las peticiones quedan en comandos.log" {
  puertos 2375
  CMDLOG="$BATS_TEST_TMPDIR/comandos.log"
  otros_noauth_http 10.0.0.5 "$TCP" "" "$D"; wait
  grep -q 'curl .*http://10.0.0.5:2375/version' "$CMDLOG"
}

@test "se registran en la etapa 1 de otros servicios" {
  [[ " ${OTROS_ETAPA1[*]} " == *" otros_noauth_http "* ]]
  [[ " ${OTROS_ETAPA1[*]} " == *" otros_memcached "* ]]
}

@test "memcached: envia stats y guarda la respuesta" {
  command -v python3 >/dev/null || skip "sin python3 para el servidor de prueba"
  local port
  # Servidor minimo en localhost que responde como memcached a 'stats'
  python3 - "$BATS_TEST_TMPDIR/port" <<'PY' &
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0)); s.listen(1)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
c, _ = s.accept(); data = b""
while b"quit" not in data:
    data += c.recv(64)
if data.startswith(b"stats"):
    c.sendall(b"STAT pid 1\r\nSTAT version 1.6.21\r\nEND\r\n")
c.close()
PY
  for _ in $(seq 50); do [[ -s $BATS_TEST_TMPDIR/port ]] && break; sleep 0.1; done
  port=$(cat "$BATS_TEST_TMPDIR/port")
  # La funcion usa el puerto 11211 fijo: se prueba el mismo comando contra el puerto de prueba
  puertos 11211
  run_step() { local so=$2; shift 2; "${@//11211/$port}" </dev/null >"$so" 2>&1; }
  otros_memcached 127.0.0.1 "$TCP" "" "$D"; wait
  grep -q '^STAT version 1.6.21' "$D/noauth_memcached_11211.txt"
}
