# shellcheck shell=bash
# -----------------------------------------------------------------------------
#  ui.sh - colores y mensajes en pantalla (se replican en enum.log).
# -----------------------------------------------------------------------------

if [[ -t 1 ]]; then
  R=$'\e[1;31m'; G=$'\e[1;32m'; Y=$'\e[1;33m'; B=$'\e[1;34m'; C=$'\e[1;36m'; N=$'\e[0m'
else
  R=""; G=""; Y=""; B=""; C=""; N=""
fi

# Destinos de log; prepare_output (lib/cli.sh) los apunta a la carpeta de salida.
LOG=/dev/null; CMDLOG=/dev/null; ERRLOG=/dev/null; BITA=/dev/null

ts()   { date '+%H:%M:%S'; }
_l()   { printf '[%s] %s\n' "$(date '+%F %T')" "$*" >> "$LOG"; }
log()  { printf '%s[%s]%s %s\n' "$B" "$(ts)" "$N" "$*"; _l "$*"; }
ok()   { printf '%s[%s] [+]%s %s\n' "$G" "$(ts)" "$N" "$*"; _l "[+] $*"; }
warn() { printf '%s[%s] [!]%s %s\n' "$Y" "$(ts)" "$N" "$*"; _l "[!] $*"; }
err()  { printf '%s[%s] [x]%s %s\n' "$R" "$(ts)" "$N" "$*" >&2; _l "[x] $*"; }
die()  { err "$*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
