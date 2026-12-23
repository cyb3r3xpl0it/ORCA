# shellcheck shell=bash
# -----------------------------------------------------------------------------
#  cli.sh - opciones, validaciones, seleccion de modo y carpeta de salida.
# -----------------------------------------------------------------------------

usage() {
  cat <<EOF
Uso: sudo $0 -t <alcance.txt> [opciones]

  -t FILE   Lista de alcance (IP, CIDR, rango 10.0.0.1-20 o hostname; # comenta).
            Los hostnames se resuelven y solo se aceptan sus IPs dentro de lo declarado
  -o DIR    Carpeta de salida (defecto: enum_resultados)
  -m MODO   nuevo | continuar  (sin -m muestra menu)
  -r PPS    Tasa total de paquetes por segundo para masscan/nmap (defecto 6000)
  -j N      IPs en paralelo (defecto 4). La tasa se reparte entre ellas
  -J N      URLs web en paralelo (defecto = -j)
  -e IFACE  Interfaz de red (masscan/nmap)
  -u N      Top puertos UDP para nmap (defecto 1000; masscan cubre 1-65535)
  -w FILE   Wordlist (defecto $WORDLIST)
  -H        Incluir IPs de hostnames que resuelven FUERA de las IPs/CIDR declarados
  -A        Escanear tambien las IPs NO alcanzadas por ping ni TCP sweep
  -U        Omitir UDP
  -N        Ejecutar nikto (desactivado por defecto por lentitud)
  -S        Ejecutar testssl.sh en cada puerto TLS (lento)
  -I        Permitir interactsh (OOB) en nuclei (por defecto deshabilitado)
  -C        NO probar credenciales por defecto (web y servicios)
  -B        NO hacer fuerza de credenciales en servicios (ssh/ftp/rdp/smb/bd...)
  -W        NO ejecutar nmap --script vuln ni searchsploit
  -X        NO ejecutar nuclei (escaner de vulnerabilidades por plantillas)
  -D DOM    Dominio base para fuzzing de vhosts (Host:) y transferencia de zona
  -P        Buscar subdominios en fuentes publicas (crt.sh, subfinder). Envia los
            dominios a terceros y NO amplia el alcance: solo lista candidatos
  -h        Ayuda
EOF
  exit "${1:-1}"
}

_is_uint() { [[ $1 =~ ^[0-9]+$ ]] && (( $1 > 0 )); }

parse_args() {
  local opt
  OPTIND=1
  while getopts "t:o:m:r:j:J:e:u:w:D:AHUNSICBWXPh" opt; do
    case $opt in
      t) TARGETS=$OPTARG ;;   o) OUT=$OPTARG ;;      m) MODE=$OPTARG ;;
      r) RATE=$OPTARG ;;      j) JOBS=$OPTARG ;;     J) WEBJOBS=$OPTARG ;;
      e) IFACE=$OPTARG ;;     u) UDP_TOP=$OPTARG ;;  w) WORDLIST=$OPTARG ;;
      D) VHOST_DOMAIN=$OPTARG ;;
      A) SCAN_ALL=1 ;;        H) HOST_OUTSIDE_OK=1 ;;
      U) NO_UDP=1 ;;          N) DO_NIKTO=1 ;;
      S) DO_TESTSSL=1 ;;      I) INTERACTSH=1 ;;     C) NO_CREDS=1 ;;
      B) NO_BRUTE=1 ;;        W) NO_VULN=1 ;;        X) NO_NUCLEI=1 ;;
      P) DO_PASSIVE=1 ;;
      h) usage 0 ;;
      *) usage 1 ;;
    esac
  done
  [[ -z $WEBJOBS ]] && WEBJOBS=$JOBS
  local v
  for v in RATE JOBS WEBJOBS UDP_TOP; do
    _is_uint "${!v}" || die "Valor invalido para $v: '${!v}' (entero > 0)"
  done
}

check_prereqs() {
  [[ $EUID -eq 0 ]] || die "Ejecuta como root (masscan, nmap -sS/-sU/-O)."
  local t
  for t in "${REQUIRED_TOOLS[@]}"; do have "$t" || die "Falta herramienta obligatoria: $t"; done
}

select_mode() {
  local o
  if [[ -z $MODE ]]; then
    echo
    echo "${C}=========== enum_alcance.sh ===========${N}"
    echo "  1) Nuevo escaneo (desde cero)"
    echo "  2) Continuar escaneo (retoma donde se quedo)"
    read -rp "  Opcion [1/2]: " o
    case $o in 1) MODE=nuevo ;; 2) MODE=continuar ;; *) die "Opcion invalida" ;; esac
  fi
  case $MODE in
    nuevo|n|new) MODE=nuevo ;;
    continuar|c|continue) MODE=continuar ;;
    *) die "Modo invalido: $MODE (nuevo|continuar)" ;;
  esac
}

# Crea (o retoma) la carpeta de salida y apunta los logs a ella.
prepare_output() {
  local bk
  OUT=$(realpath -m "$OUT")
  STATE="$OUT/.state"

  if [[ $MODE == nuevo ]]; then
    [[ -n $TARGETS && -s $TARGETS ]] || die "Modo nuevo requiere -t <alcance.txt> con contenido."
    if [[ -d $OUT && -n $(ls -A "$OUT" 2>/dev/null) ]]; then
      bk="${OUT}_anterior_$(date +%Y%m%d_%H%M%S)"
      mv "$OUT" "$bk" && warn "Ya existia $OUT; se movio a $bk"
    fi
    mkdir -p "$OUT/00_alcance" "$STATE"
    tr -d '\r' < "$TARGETS" > "$OUT/00_alcance/alcance_original.txt"
  else
    [[ -d $STATE ]] || die "No hay escaneo previo en $OUT (usa -o con la carpeta correcta o modo nuevo)."
  fi

  LOG="$OUT/enum.log"; CMDLOG="$OUT/comandos.log"; ERRLOG="$OUT/errores.log"; BITA="$OUT/bitacora.txt"
  [[ -f $BITA ]] || printf '# Bitacora de pruebas - inicio y fin de cada herramienta\n# formato: FECHA HORA | INICIO/FIN | rc/dur | salida=<ruta relativa> | comando\n' > "$BITA"
  bita "$(date '+%F %T') | ===== SESION ($MODE) rate=$RATE jobs=$JOBS ====="

  IPS="$OUT/00_alcance/ips.txt"
  D1="$OUT/01_descubrimiento"
  SRC="$OUT/Source_code"
  mkdir -p "$D1" "$OUT/02_puertos" "$OUT/03_servicios" "$OUT/04_web/_deteccion" \
           "$OUT/05_nuclei" "$OUT/06_resumen" "$SRC"
  _l "===== Inicio modo=$MODE rate=$RATE jobs=$JOBS webjobs=$WEBJOBS udp_top=$UDP_TOP no_udp=$NO_UDP scan_all=$SCAN_ALL ====="
}
