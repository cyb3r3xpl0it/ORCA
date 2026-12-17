# shellcheck shell=bash
# ====================== Credenciales por defecto en logins ==================
# Detecta autenticacion HTTP (Basic/Digest/NTLM) o formularios con campo
# password y prueba la lista acotada de credenciales. Los aciertos son
# heuristicos: siempre se marcan para VALIDAR MANUALMENTE.

CRED_LAST_BASIC=0   # 1 si la ultima prueba confirmo acceso por autenticacion HTTP

_cred_http_auth() {  # url tipo out creds...
  local url=$1 auth=$2 out=$3; shift 3
  local cred code base opt=(--basic) ok_re='^(200|301|302|303|207)$'
  [[ $auth == digest ]] && opt=(--digest)
  [[ $auth == ntlm ]] && opt=(--ntlm)
  echo "  Tipo: HTTP $auth (WWW-Authenticate)" >> "$out"
  # Referencia con credenciales invalidas: si ya "acepta", el codigo no discrimina
  base=$(curl -sk -m 10 -A "$UA" "${opt[@]}" -u 'invalido_zxq:invalido_zxq' -o /dev/null -w '%{http_code}' "$url" 2>/dev/null)
  echo "    [referencia invalida: $base]" >> "$out"
  if [[ $base =~ $ok_re ]]; then
    echo "    La referencia invalida ya responde $base: autenticacion no discriminante, se omite." >> "$out"
    return 0
  fi
  for cred in "$@"; do
    code=$(curl -sk -m 10 -A "$UA" "${opt[@]}" -u "$cred" -o /dev/null -w '%{http_code}' "$url" 2>/dev/null)
    printf '    [%s] %s\n' "$code" "$cred" >> "$out"
    if [[ $code =~ $ok_re ]]; then
      echo "    >>> POSIBLE ACCESO con $cred (codigo $code) - VALIDAR MANUALMENTE" >> "$out"
      err "[cred] $url  acceso HTTP $auth con $cred (codigo $code) - validar"
      cred_record "$url | HTTP $auth | $cred | $code"
      CRED_LAST_BASIC=1
    fi
  done
}

# _form_try <url_pagina> <body_respaldo> <usuario> <password> <dir_trabajo>
# Un intento completo y SIEMPRE igual (referencia e intentos): pide la pagina con
# un cookie jar nuevo, extrae el formulario fresco (token CSRF / viewstate) y lo
# envia sin seguir redirecciones. Imprime una linea TSV:
#   codigo  location  longitud  password_en_respuesta(0/1)  logout(0/1)  action  usuario  pass
_form_try() {
  local url=$1 fallback=$2 usr=$3 pass=$4 w=$5
  local jar="$w/jar" page="$w/page" hdr="$w/hdr" resp="$w/resp"
  local k a b action="" method=post ufield=username pfield=password code loc len haspw logout
  local data=()
  rm -f "$jar" "$page" "$hdr" "$resp"
  curl -sk -m 10 -A "$UA" -c "$jar" -o "$page" "$url" 2>/dev/null
  [[ -s $page ]] || cp -f "$fallback" "$page" 2>/dev/null
  while IFS=$'\t' read -r k a b; do
    case $k in
      ACTION) action=$a ;; METHOD) method=$a ;; USER) ufield=$a ;; PASS) pfield=$a ;;
      FIELD)  [[ $a == "$ufield" || $a == "$pfield" ]] || data+=(--data-urlencode "$a=$b") ;;
    esac
  done < <(python3 "$ROOT/lib/form_parse.py" "$page" "$url" 2>/dev/null)
  [[ -z $action ]] && action=$url
  data+=(--data-urlencode "$ufield=$usr" --data-urlencode "$pfield=$pass")
  [[ $method == get ]] && data=(-G "${data[@]}")
  code=$(curl -sk -m 10 -A "$UA" -b "$jar" -c "$jar" -D "$hdr" -o "$resp" -w '%{http_code}' \
         -e "$url" "${data[@]}" "$action" 2>/dev/null)
  loc=$(grep -i '^location:' "$hdr" 2>/dev/null | tail -1 | cut -d' ' -f2- | tr -d '\r')
  len=$(wc -c < "$resp" 2>/dev/null || echo 0)
  haspw=0; grep -qiE '<input[^>]+type=["'\'']?password' "$resp" 2>/dev/null && haspw=1
  logout=0; grep -qiE 'logout|log out|log-out|sign ?out|cerrar sesi' "$resp" 2>/dev/null && logout=1
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${code:-000}" "${loc:--}" "$len" "$haspw" "$logout" "$action" "$ufield" "$pfield"
}

_cred_form() {  # url body out creds...   devuelve 0 si hubo posible acceso
  local url=$1 body=$2 out=$3; shift 3
  local w rc=1 cred usr pass why tol diff
  local b1c b1l b1n b1p b1o action ufield pfield b2c b2l b2n _
  local code loc len haspw logout
  w=$(mktemp -d)
  # Dos referencias con usuarios invalidos distintos: miden lo que cambia "solo"
  IFS=$'\t' read -r b1c b1l b1n b1p b1o action ufield pfield < <(_form_try "$url" "$body" invalido_zxq invalido_zxq "$w")
  IFS=$'\t' read -r b2c b2l b2n _ _ _ _ _ < <(_form_try "$url" "$body" invalido_qwk invalido_qwk "$w")
  tol=$(( b1n > b2n ? b1n - b2n : b2n - b1n ))
  tol=$(( tol * 2 + b1n / 5 + 50 ))
  {
    echo "  Tipo: formulario HTML (campo password detectado)"
    echo "    Formulario: action=$action  usuario=$ufield  pass=$pfield  (token/cookies renovados en cada intento)"
    echo "    Referencia invalida: codigo=$b1c/$b2c location=$b1l longitud=$b1n/$b2n password_en_resp=$b1p tolerancia=$tol"
    echo "    NOTA: heuristico; confirmar manualmente y revisar politica de lockout."
  } >> "$out"
  for cred in "$@"; do
    usr=${cred%%:*}; pass=${cred#*:}
    IFS=$'\t' read -r code loc len haspw logout _ _ _ < <(_form_try "$url" "$body" "$usr" "$pass" "$w")
    diff=$(( len > b1n ? len - b1n : b1n - len ))
    why=()
    # Senales solo si las dos referencias coinciden en ese aspecto (si no, no discrimina)
    [[ $b1c == "$b2c" && $code != "$b1c" ]] && why+=("codigo $b1c->$code")
    [[ $b1l == "$b2l" && $loc != "$b1l" ]] && ! grep -qiE 'login|signin|logon|error|fail|invalid|denied' <<<"$loc" \
      && why+=("redireccion a $loc")
    (( b1p && ! haspw && diff > tol )) && why+=("desaparece el campo password")
    (( logout && ! b1o )) && why+=("aparece logout")
    printf '    [%s len=%s dif=%s] %s%s\n' "$code" "$len" "$diff" "$cred" "${why:+  <- ${why[*]}}" >> "$out"
    if (( ${#why[@]} )); then
      echo "    >>> Respuesta distinta con $cred (${why[*]}) - POSIBLE acceso, VALIDAR MANUALMENTE" >> "$out"
      warn "[cred] $url  formulario responde distinto con $cred - validar manualmente"
      cred_record "$url | formulario | $cred | code=$code ${why[*]}"
      rc=0
    fi
  done
  rm -rf "$w"
  return "$rc"
}

# Prueba credenciales contra UNA URL concreta (cabeceras/cuerpo ya descargados).
cred_probe_target() {  # url hdr body out creds...
  local url=$1 hdr=$2 body=$3 out=$4; shift 4
  local auth="" hasform=0 found=0
  CRED_LAST_BASIC=0
  [[ -f $hdr ]] || return 0
  auth=$(grep -oiE 'www-authenticate:[[:space:]]*(basic|digest|ntlm)' "$hdr" | head -1 | awk '{print tolower($2)}')
  [[ -f $body ]] && grep -qiE '<input[^>]+type=["'\'']?password' "$body" && hasform=1
  [[ -z $auth ]] && (( ! hasform )) && return 0   # aqui no hay login
  echo "--- Login detectado en: $url ---" >> "$out"
  if [[ -n $auth ]]; then
    _cred_http_auth "$url" "$auth" "$out" "$@"
    (( CRED_LAST_BASIC )) && found=1
  fi
  if (( hasform )); then
    _cred_form "$url" "$body" "$out" "$@" && found=1
  fi
  (( found )) || echo "    Sin acceso con las credenciales por defecto probadas." >> "$out"
  return 0
}

# Rutas de login candidatas: tipicas + descubiertas (fuzzing/crawler), mismo host
_login_candidates() {  # dir base
  local d=$1 base=$2 c
  local builtin=(login login.php login.html signin signin.php sign-in admin admin.php
                 administrator administrator.php wp-login.php user/login users/login
                 auth login/ account/login logon.php portal manager/html)
  { for c in "${builtin[@]}"; do echo "$base/$c"; done
    [[ -f $d/gobuster.txt ]] && awk -v b="$base" \
        '/\(Status: (2|3|401|403)/{p=$1; if(p ~ /^https?:\/\//) print p; else print b p}' "$d/gobuster.txt"
    [[ -f $d/katana.txt ]] && cat "$d/katana.txt"
  } 2>/dev/null \
    | grep -iE 'login|logon|signin|sign-in|admin|auth|account|portal|manager' \
    | grep -viE '\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map)([?#]|$)' \
    | sed 's#[?#].*##' | sort -u | head -12
}

_is_tomcat() {  # url dir
  local url=$1 d=$2
  grep -qiE 'tomcat|coyote|catalina' "$d/headers.txt" 2>/dev/null \
    || { [[ -f $d/body.html ]] && grep -qiE 'apache[ -]?tomcat|catalina' "$d/body.html"; } \
    || { [[ -f $d/whatweb.txt ]] && grep -qiE 'tomcat|coyote' "$d/whatweb.txt"; } \
    || [[ ${url,,} == *manager* ]]
}

cred_test() {  # ip port scheme url dir
  local url=$4 d=$5
  local hdr="$d/headers.txt" body="$d/body.html" out="$d/credenciales.txt"
  local base="${url%/}" u cd hf bf st n=0
  [[ -f $hdr ]] || return 0
  echo "Objetivo web: $url" > "$out"

  # Lista efectiva: general + Tomcat solo si el activo es Tomcat
  local creds=("${DEFAULT_CREDS[@]}")
  if _is_tomcat "$url" "$d"; then
    creds+=("${TOMCAT_CREDS[@]}")
    echo "Tomcat detectado: se agregan credenciales por defecto de Tomcat." >> "$out"
  fi

  # 1) La propia raiz (cabeceras/cuerpo ya descargados)
  cred_probe_target "$url" "$hdr" "$body" "$out" "${creds[@]}"
  if (( CRED_LAST_BASIC )); then
    echo "Autenticacion HTTP Basic confirmada en la raiz; se omite reprobar otras rutas (mismo realm)." >> "$out"
    return 0
  fi

  # 2) Rutas de login candidatas
  mkdir -p "$d/.cand"
  _login_candidates "$d" "$base" > "$d/.cand/list.txt"
  while read -r u; do
    [[ -z $u || $u == "$url" || $u == "$base/" ]] && continue
    (( n >= 12 )) && break
    cd="$d/.cand/$(san_ruta "$u")"; hf="$cd.hdr"; bf="$cd.body"
    st=$(curl -sk -m 10 -A "$UA" -D "$hf" -o "$bf" -w '%{http_code}' "$u" 2>/dev/null)
    [[ $st == 000 || $st == 404 ]] && continue
    cred_probe_target "$u" "$hf" "$bf" "$out" "${creds[@]}"
    n=$((n + 1))
    if (( CRED_LAST_BASIC )); then
      echo "Basic confirmado; se detiene la reprueba de rutas restantes (mismo realm)." >> "$out"
      break
    fi
  done < "$d/.cand/list.txt"

  grep -q 'Login detectado' "$out" || echo "Sin formularios de login ni autenticacion HTTP detectados." >> "$out"
}
