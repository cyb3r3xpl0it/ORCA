# shellcheck shell=bash
# ===================== Descubrimiento de APIs (OpenAPI / GraphQL) ============
# Peticiones de solo lectura, sin credenciales y al MISMO host:puerto que se
# esta analizando (sin seguir redirecciones, que podrian salir del alcance):
#   - documentacion Swagger/OpenAPI en rutas conocidas (GET);
#   - GraphQL: consulta de introspeccion que pide solo los NOMBRES de los tipos
#     del esquema, nunca datos.
# Se guardan solo las respuestas 2xx en 04_web/<id>/api/; report/resumen.py
# decide si de verdad son documentacion/GraphQL (descarta paginas 200 genericas).

API_DOC_PATHS=(/swagger.json /swagger/v1/swagger.json /openapi.json /openapi.yaml
               /v2/api-docs /v3/api-docs /api-docs /api/swagger.json /api/openapi.json
               /swagger-ui.html /swagger-ui/index.html)
API_GQL_PATHS=(/graphql /api/graphql /v1/graphql)
API_GQL_QUERY='{"query":"{__schema{types{name}}}"}'

# _api_get <url> <archivo> [opciones de curl...]   guarda solo si responde 2xx
_api_get() {
  local u=$1 f=$2; shift 2
  xrunb "$f" curl -sk -i --max-time 10 -A "$UA" "$@" "$u"
  grep -qE '^HTTP/[0-9.]+ 2[0-9][0-9]' "$f" || rm -f "$f"
}

# nombre de archivo para una ruta: /v3/api-docs -> v3_api-docs.txt
_api_fn() { local p=${1#/}; printf '%s.txt' "$(printf '%s' "$p" | tr -c 'A-Za-z0-9._-' '_')"; }

web_apis() {  # url dir
  local base=${1%/} a="$2/api" p
  mkdir -p "$a"
  for p in "${API_DOC_PATHS[@]}"; do
    _api_get "$base$p" "$a/doc_$(_api_fn "$p")"
  done
  for p in "${API_GQL_PATHS[@]}"; do
    _api_get "$base$p" "$a/graphql_$(_api_fn "$p")" \
      -X POST -H 'Content-Type: application/json' --data "$API_GQL_QUERY"
  done
  rmdir "$a" 2>/dev/null || true   # sin respuestas 2xx no queda carpeta vacia
  return 0
}
