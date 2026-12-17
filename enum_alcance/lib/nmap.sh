# shellcheck shell=bash
# -----------------------------------------------------------------------------
#  nmap.sh - lectura de salidas grepables de nmap y filtrado de scripts NSE.
# -----------------------------------------------------------------------------

# gnmap_open <archivo.gnmap> <tcp|udp>   puertos abiertos del protocolo
gnmap_open() { [[ -f $1 ]] && grep -oE "[0-9]+/open/$2" "$1" | cut -d/ -f1; true; }

# svc_ports <archivo.gnmap> <regex>   puertos abiertos cuyo servicio cumple la regex
svc_ports() {
  [[ -f $1 ]] || return 0
  grep -oP 'Ports: \K[^\t]*' "$1" | tr ',' '\n' | sed 's/^ *//' \
    | awk -F/ -v re="$2" '$2=="open" && $5 ~ re {print $1}'
}

# filter_nse <lista,separada,por,comas>   deja solo los scripts instalados
filter_nse() {
  local out=() s d
  for s in ${1//,/ }; do
    if [[ $s == default ]]; then out+=(default); continue; fi
    for d in /usr/share/nmap/scripts /usr/local/share/nmap/scripts; do
      [[ -f $d/$s.nse ]] && { out+=("$s"); break; }
    done
  done
  local IFS=,; echo "${out[*]}"
}

# has_port <archivo_puertos> <regex_extendida>   el archivo contiene un puerto que cumple
has_port() { [[ -f $1 ]] && grep -qxE "$2" "$1"; }
