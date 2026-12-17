# shellcheck shell=bash
# ===================== Descarga de codigo fuente (JS/HTML/XML) ==============
# Recursos del mismo host:puerto hallados por crawler, body y fuzzing, con
# extension $DL_EXT, guardados en Source_code/<ip>_<puerto>_<ruta>.txt

san_ruta() {  # normaliza una URL a nombre de archivo
  local p=$1
  p=${p%%#*}; p=${p%%\?*}
  p=${p#*://}; p=${p#*/}            # quita esquema y host:puerto
  [[ -z $p || $p == */ ]] && p="${p}index"
  p=$(printf '%s' "$p" | tr -c 'A-Za-z0-9._-' '_')
  printf '%s' "${p:0:160}"
}

# Candidatos de la URL: katana, src/href del body y rutas 2xx del fuzzing
_source_candidates() {  # dir base
  local d=$1 base=$2
  {
    [[ -f $d/katana.txt ]] && cat "$d/katana.txt"
    [[ -f $d/body.html ]] && grep -oiE '(src|href)[[:space:]]*=[[:space:]]*"[^"]+"' "$d/body.html" \
        | sed -E 's/^[^"]*"//; s/"$//'
    [[ -f $d/gobuster.txt ]] && awk -v b="$base" \
        '/\(Status: 2[0-9][0-9]\)/{p=$1; if(p ~ /^https?:\/\//) print p; else print b p}' "$d/gobuster.txt"
  } 2>/dev/null | sort -u
}

dl_sources() {  # ip port scheme url dir
  local ip=$1 port=$2 s=$3 url=$4 d=$5
  local hostport="$ip:$port" base u abs path fn n=0 log="$d/source_descargado.txt"
  base="${url%/}"
  : > "$log"
  while read -r u; do
    [[ -z $u || $u == data:* || $u == javascript:* || $u == mailto:* || $u == \#* ]] && continue
    case $u in
      http://*|https://*) abs=$u ;;
      //*)                abs="$s:$u" ;;
      /*)                 abs="$s://$hostport$u" ;;
      *)                  abs="$base/$u" ;;
    esac
    # solo el mismo host:puerto
    [[ $abs == "$s://$hostport/"* || $abs == "$s://$hostport" ]] || continue
    path=${abs%%\?*}
    [[ ${path,,} =~ \.($DL_EXT)$ ]] || continue
    fn="$SRC/${ip}_${port}_$(san_ruta "$abs").txt"
    [[ -f $fn ]] && continue
    (( n >= DL_MAX )) && { warn "[src] $url: tope de $DL_MAX recursos, se detiene la descarga"; break; }
    if curl -sk -m 20 --connect-timeout 8 -A "$UA" -o "$fn" "$abs" 2>>"$ERRLOG" && [[ -s $fn ]]; then
      printf '%s -> %s\n' "$abs" "$(basename "$fn")" >> "$log"; n=$((n + 1))
    else
      rm -f "$fn"
    fi
  done < <(_source_candidates "$d" "$base")
  (( n > 0 )) && ok "[src] $url: $n recurso(s) JS/HTML/XML -> Source_code/"
  return 0
}
