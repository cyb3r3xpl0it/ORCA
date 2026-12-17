# shellcheck shell=bash
# -----------------------------------------------------------------------------
#  exec.sh - ejecucion de herramientas con registro, estado para reanudar y
#  pool de trabajos en paralelo.
# -----------------------------------------------------------------------------

# ------------------------------ Bitacora ------------------------------------
# Inicio y fin de cada prueba (timestamp, rc, duracion, salida, comando)
bita()     { printf '%s\n' "$*" >> "$BITA"; }
_rel()     { local x=$1; if [[ $x == "$OUT"/* ]]; then printf '%s' "${x#"$OUT"/}"; else printf '%s' "$x"; fi; }
bita_ini() { printf '%s | INICIO | salida=%s | %s\n' "$(date '+%F %T')" "$(_rel "$1")" "$2" >> "$BITA"; }
bita_fin() { printf '%s | FIN rc=%s dur=%ss | salida=%s | %s\n' "$(date '+%F %T')" "$2" "$3" "$(_rel "$1")" "$4" >> "$BITA"; }
_cmdlog()  { printf '[%s] %s\n' "$(date '+%F %T')" "$*" >> "$CMDLOG"; }

# Todas las herramientas leen stdin de /dev/null: ninguna puede quedarse esperando
# entrada de la terminal (p. ej. la consola interactiva de ffuf).

# xrun <archivo_stdout|-> cmd...   (stderr a errores.log, comando a comandos.log)
xrun() {
  local so=$1; shift; local t0 rc
  _cmdlog "$*"; bita_ini "$so" "$*"; t0=$(date +%s)
  if [[ $so == - ]]; then "$@" </dev/null >/dev/null 2>>"$ERRLOG"; else "$@" </dev/null >"$so" 2>>"$ERRLOG"; fi
  rc=$?; bita_fin "$so" "$rc" "$(( $(date +%s) - t0 ))" "$*"
  return "$rc"
}

# xrunb <archivo> cmd...   (stdout y stderr al archivo)
xrunb() {
  local so=$1; shift; local t0 rc
  _cmdlog "$*"; bita_ini "$so" "$*"; t0=$(date +%s)
  "$@" </dev/null >"$so" 2>&1; rc=$?
  bita_fin "$so" "$rc" "$(( $(date +%s) - t0 ))" "$*"
  return "$rc"
}

# run_step <etiqueta> <archivo> cmd...   Ejecuta sin abortar; avisa solo ante
# fallo real (timeout 124/137 o binario ausente 126/127). Devuelve 0 siempre.
run_step() {
  local label=$1 so=$2; shift 2; local rc t0
  _cmdlog "$*"; bita_ini "$so" "[$label] $*"; t0=$(date +%s)
  "$@" </dev/null >"$so" 2>&1; rc=$?
  bita_fin "$so" "$rc" "$(( $(date +%s) - t0 ))" "[$label] $*"
  case $rc in
    124|137) warn "fallo (timeout) en $label" ;;
    126|127) warn "fallo (no ejecutable) en $label" ;;
  esac
  return 0
}

# --------------------------- Estado (reanudar) ------------------------------
# Cada paso completado deja $STATE/<ambito>/<paso>.done; -m continuar los salta.
mark_done() { mkdir -p "$STATE/$1"; date '+%F %T' > "$STATE/$1/$2.done"; }
is_done()   { [[ -f $STATE/$1/$2.done ]]; }

# --------------------------- Pool de trabajos -------------------------------
pool_wait() { while (( $(jobs -rp | wc -l) >= $1 )); do wait -n 2>/dev/null || true; done; }
run_pool() {  # run_pool <funcion> <max> items...
  local fn=$1 max=$2 it; shift 2
  for it in "$@"; do pool_wait "$max"; "$fn" "$it" & done
  wait
}

# ------------------------------ Senales -------------------------------------
on_int() {
  trap - INT TERM
  echo; err "Interrumpido. Retoma con: sudo $0 -o $OUT -m continuar"
  kill 0 2>/dev/null; exit 130
}
