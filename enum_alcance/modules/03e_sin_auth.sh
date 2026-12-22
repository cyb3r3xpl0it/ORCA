# shellcheck shell=bash
# ===== FASE 3c (cont.): servicios expuestos sin autenticacion ===============
# Peticiones de SOLO LECTURA que comprueban si el servicio responde sin
# credenciales. Se pide lo minimo para demostrarlo (version, nombres de
# indices/bases/claves, estado), nunca el contenido de los datos.
# La evidencia queda en 03_servicios/<ip>/otros/noauth_<servicio>_<puerto>*.txt
# y report/resumen.py la convierte en hallazgos candidatos.
# Solo usa curl (obligatoria) y /dev/tcp de bash: no anade dependencias.

# _noauth_get <esquemas> <ip> <puerto> <ruta> <archivo> [opciones de curl...]
# Prueba los esquemas en orden ("http https") y se queda con el primero que
# devuelve una respuesta HTTP real (no el 400 de "HTTP plano a puerto HTTPS").
_noauth_get() {
  local schemes=$1 ip=$2 port=$3 path=$4 out=$5 sch; shift 5
  for sch in $schemes; do
    xrunb "$out" curl -sk -i --max-time 10 "$@" "$sch://$ip:$port$path"
    grep -q '^HTTP/' "$out" \
      && ! grep -qiE 'HTTP request to an HTTPS server|plain HTTP request was sent to HTTPS' "$out" \
      && return 0
  done
  return 0
}

otros_noauth_http() {  # APIs HTTP que a menudo quedan abiertas: ES, Docker, Kubelet, K8s, etcd, CouchDB, Consul
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" '9200|2375|2376|10250|6443|2379|5984|8500' || return 1
  pool_wait 5
  { local p
    if has_port "$tcp" 9200; then  # Elasticsearch / OpenSearch
      _noauth_get "http https" "$ip" 9200 / "$d/noauth_elasticsearch_9200.txt"
      _noauth_get "http https" "$ip" 9200 '/_cat/indices?h=index,docs.count' "$d/noauth_elasticsearch_9200_indices.txt"
    fi
    for p in 2375 2376; do  # API de Docker (2376 deberia exigir certificado de cliente)
      has_port "$tcp" "$p" && _noauth_get "http https" "$ip" "$p" /version "$d/noauth_docker_$p.txt"
    done
    if has_port "$tcp" 10250; then  # Kubelet: /runningpods/ es la lista minima de pods
      _noauth_get https "$ip" 10250 /runningpods/ "$d/noauth_kubelet_10250.txt"
    fi
    if has_port "$tcp" 6443; then  # API de Kubernetes como system:anonymous
      _noauth_get https "$ip" 6443 /version "$d/noauth_kubernetes_6443_version.txt"
      _noauth_get https "$ip" 6443 /api/v1/namespaces "$d/noauth_kubernetes_6443.txt"
    fi
    if has_port "$tcp" 2379; then  # etcd v3: hasta 20 NOMBRES de clave, sin valores
      _noauth_get "http https" "$ip" 2379 /version "$d/noauth_etcd_2379_version.txt"
      _noauth_get "http https" "$ip" 2379 /v3/kv/range "$d/noauth_etcd_2379.txt" \
        -X POST -H 'Content-Type: application/json' \
        --data '{"key":"AA==","range_end":"AA==","keys_only":true,"limit":20}'
    fi
    has_port "$tcp" 5984 && _noauth_get "http https" "$ip" 5984 /_all_dbs "$d/noauth_couchdb_5984.txt"
    has_port "$tcp" 8500 && _noauth_get "http https" "$ip" 8500 /v1/catalog/services "$d/noauth_consul_8500.txt"
  } &
}

otros_memcached() {  # Memcached (11211): 'stats' sin autenticacion
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" 11211 || return 1
  pool_wait 5
  # shellcheck disable=SC2016  # $1 se expande en el bash hijo, no aqui
  run_step "[$ip] memcached stats" "$d/noauth_memcached_11211.txt" timeout 15 \
    bash -c 'exec 3<>"/dev/tcp/$1/11211" && printf "stats\r\nquit\r\n" >&3 && cat <&3' _ "$ip" &
}

OTROS_ETAPA1+=(otros_noauth_http otros_memcached)
