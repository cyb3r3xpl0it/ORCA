#!/usr/bin/env bats
# Tests de modules/04d_web_apis.sh. curl se sustituye por una funcion que
# responde segun la ruta: no sale trafico.
#
# Ejecutar desde la raiz del repo:  bats enum_alcance/tests

bats_require_minimum_version 1.5.0

setup() {
  local base="$BATS_TEST_DIRNAME/.."
  # shellcheck source=../lib/ui.sh
  source "$base/lib/ui.sh"
  # shellcheck source=../lib/exec.sh
  source "$base/lib/exec.sh"
  # shellcheck source=../lib/config.sh
  source "$base/lib/config.sh"
  # shellcheck source=../modules/04d_web_apis.sh
  source "$base/modules/04d_web_apis.sh"
  OUT="$BATS_TEST_TMPDIR"
  D="$BATS_TEST_TMPDIR/web"; mkdir -p "$D"
  CALLS="$BATS_TEST_TMPDIR/calls.log"; : > "$CALLS"
  RESPUESTAS=1
}

# /v3/api-docs y /graphql existen; el resto da 404 (RESPUESTAS=0: todo 404)
curl() {
  local url=${!#}
  printf '%s\n' "$*" >> "$CALLS"
  if (( RESPUESTAS )) && [[ $url == */v3/api-docs ]]; then
    printf 'HTTP/1.1 200 OK\r\n\r\n{"openapi":"3.0.1","paths":{"/a":{}}}'
  elif (( RESPUESTAS )) && [[ $url == */graphql && $url != */api/graphql && $url != */v1/graphql ]]; then
    printf 'HTTP/1.1 200 OK\r\n\r\n{"data":{"__schema":{"types":[{"name":"Query"}]}}}'
  else
    printf 'HTTP/1.1 404 Not Found\r\n\r\nnope'
  fi
}

@test "consulta todas las rutas de documentacion y de GraphQL" {
  web_apis "https://10.0.0.5:8443/" "$D"
  [[ $(grep -c . "$CALLS") -eq $(( ${#API_DOC_PATHS[@]} + ${#API_GQL_PATHS[@]} )) ]]
  grep -q 'https://10.0.0.5:8443/v3/api-docs$' "$CALLS"   # sin doble barra
  run ! grep -q '8443//' "$CALLS"
}

@test "solo guarda las respuestas 2xx" {
  web_apis "https://10.0.0.5:8443" "$D"
  [[ -s $D/api/doc_v3_api-docs.txt && -s $D/api/graphql_graphql.txt ]]
  [[ $(find "$D/api" -type f | wc -l) -eq 2 ]]
}

@test "sin respuestas 2xx no deja carpeta api vacia" {
  RESPUESTAS=0
  web_apis "https://10.0.0.5:8443" "$D"
  [[ ! -e $D/api ]]
}

@test "documentacion por GET; GraphQL por POST pidiendo solo nombres de tipos" {
  web_apis "https://10.0.0.5:8443" "$D"
  run ! grep -E -- '-X POST' <(grep -v graphql "$CALLS")
  [[ $(grep -c -- '-X POST' "$CALLS") -eq ${#API_GQL_PATHS[@]} ]]
  grep -- '-X POST' "$CALLS" | grep -q -F '{"query":"{__schema{types{name}}}"}'
}

@test "no sigue redirecciones, no envia credenciales y todo va al mismo host" {
  web_apis "https://10.0.0.5:8443" "$D"
  run ! grep -qE -- ' (-L|--location|-u|--user|-b|--cookie) ' "$CALLS"
  run ! grep -vq 'https://10.0.0.5:8443/' "$CALLS"
}

@test "se ejecuta como paso del analisis web" {
  grep -q 'web_step "$k" apis .* web_apis' "$BATS_TEST_DIRNAME/../modules/04_web.sh"
}
