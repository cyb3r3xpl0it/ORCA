# shellcheck shell=bash
# -----------------------------------------------------------------------------
#  creds.sh - utilidades comunes a las pruebas de credenciales por defecto.
# -----------------------------------------------------------------------------

# Aviso de riesgo de la prueba de credenciales por defecto. Se llama UNA vez desde
# el proceso principal (run_phases), antes de lanzar trabajos en paralelo, para no
# depender de bloqueos entre procesos y para que el aviso se vea antes de empezar.
cred_warn() {
  warn "Prueba de credenciales por defecto ACTIVA (lista acotada de ${#DEFAULT_CREDS[@]} pares)."
  warn "Riesgo: puede bloquear cuentas si hay politica de lockout. Desactiva con -C si el cliente lo pide."
}

# Listas compartidas por los trabajos en paralelo: se escriben una sola vez aqui,
# en el proceso principal, para que ningun hilo las trunque mientras otro las lee.
prepare_shared_lists() {
  printf '%s\n' "${DEFAULT_CREDS[@]}" > "$STATE/creds_combos.txt"
  printf '%s\n' "${SMTP_USERS[@]}"    > "$STATE/smtp_users.txt"
  printf '%s\n' "${WEB_PARAMS[@]}"    > "$STATE/params.txt"
}

# cred_record <linea>   anota un posible acceso en el resumen de credenciales
cred_record() { printf '%s\n' "$*" >> "$OUT/06_resumen/credenciales_encontradas.txt"; }
