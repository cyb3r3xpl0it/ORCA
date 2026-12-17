# shellcheck shell=bash
# ===== FASE 3c: otros servicios (SMB/AD, IKE, SMTP, NFS, LDAP, Redis, rsync,
#       finger, Oracle, SNMP, DNS) =========================================
# Cada prueba corre en su propio hilo; si una falla, se avisa y se sigue.
# Convencion: cada otros_* recibe <ip> <puertos_tcp> <puertos_udp> <dir>,
# lanza sus trabajos en segundo plano y devuelve 0 solo si lanzo alguno.
#
# Se ejecuta en DOS etapas: las pruebas de la etapa 2 (DNS/AXFR y montaje NFS)
# leen resultados de la etapa 1 (ldap_rootdse, enum4linux, showmount), asi que
# deben esperar a que esta termine.

# ------------------------------- Etapa 1 ------------------------------------
otros_smb() {  # enum4linux-ng|enum4linux + rpcclient sesion nula
  local ip=$1 tcp=$2 d=$4 any=1
  has_port "$tcp" '445|139' || return 1
  if [[ $SMBENUM == enum4linux-ng ]]; then
    pool_wait 5; run_step "[$ip] enum4linux-ng" "$d/enum4linux-ng.txt" timeout 360 enum4linux-ng -A "$ip" &
  elif [[ $SMBENUM == enum4linux ]]; then
    pool_wait 5; run_step "[$ip] enum4linux" "$d/enum4linux.txt" timeout 360 enum4linux -a "$ip" &
  else any=0; fi
  if have rpcclient; then
    pool_wait 5; run_step "[$ip] rpcclient null" "$d/rpcclient_null.txt" timeout 60 \
      rpcclient -U "" -N -c "srvinfo;enumdomusers;querydominfo;enumdomgroups;getdompwinfo" "$ip" &
    any=1
  fi
  (( any ))
}

otros_smb_deep() {  # smbmap (permisos de shares) + crackmapexec/nxc (politicas)
  local ip=$1 tcp=$2 d=$4 any=0
  has_port "$tcp" '445|139' || return 1
  if have smbmap; then
    pool_wait 5; run_step "[$ip] smbmap null" "$d/smbmap_null.txt" timeout 120 smbmap -H "$ip" -u '' -p '' &
    any=1
  fi
  if [[ -n $SMBTOOL ]]; then
    pool_wait 5; run_step "[$ip] $SMBTOOL smb" "$d/${SMBTOOL}_smb.txt" timeout 180 \
      "$SMBTOOL" smb "$ip" -u '' -p '' --shares --pass-pol &
    any=1
  fi
  (( any ))
}

otros_ike() {  # VPN IKE (500/udp): main + aggressive (intento de captura de PSK)
  local ip=$1 udp=$3 d=$4
  has_port "$udp" 500 && have ike-scan || return 1
  pool_wait 5
  { run_step "[$ip] ike-scan main" "$d/ike_main.txt" timeout 60 ike-scan -M "$ip"
    run_step "[$ip] ike-scan aggressive" "$d/ike_aggressive.txt" timeout 60 ike-scan -A -M --pskcrack="$d/ike_psk.txt" "$ip"
  } &
}

otros_smtp() {  # SMTP (25/465/587): enumeracion de usuarios por VRFY
  local ip=$1 tcp=$2 d=$4 sp
  has_port "$tcp" '25|465|587' && have smtp-user-enum || return 1
  for sp in $(grep -xE '25|465|587' "$tcp"); do
    pool_wait 5; run_step "[$ip:$sp] smtp-user-enum" "$d/smtp_user_enum_$sp.txt" timeout 180 \
      smtp-user-enum -M VRFY -U "$STATE/smtp_users.txt" -t "$ip" -p "$sp" &
  done
}

otros_nfs() {  # NFS (2049/111): exports
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" '2049|111' && have showmount || return 1
  pool_wait 5; run_step "[$ip] showmount" "$d/nfs_showmount.txt" timeout 40 showmount -e "$ip" &
}

otros_ldap() {  # LDAP (389/636): rootDSE + lectura anonima
  local ip=$1 tcp=$2 d=$4 proto=ldap
  has_port "$tcp" '389|636' && have ldapsearch || return 1
  has_port "$tcp" 636 && proto=ldaps
  pool_wait 5
  { local nc_ctx
    run_step "[$ip] ldap rootDSE" "$d/ldap_rootdse.txt" timeout 40 ldapsearch -x -H "$proto://$ip" -s base -b "" "+" "*"
    nc_ctx=$(grep -oiP 'namingContexts:\s*\K.*' "$d/ldap_rootdse.txt" 2>/dev/null | head -1 | tr -d '\r')
    [[ -n $nc_ctx ]] && run_step "[$ip] ldap anon" "$d/ldap_anon.txt" timeout 90 \
      ldapsearch -x -H "$proto://$ip" -b "$nc_ctx" -s sub -z 300 "(objectClass=*)"
  } &
}

otros_ldapdump() {  # LDAP: ldapdomaindump anonimo
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" '389|636' && have ldapdomaindump || return 1
  mkdir -p "$d/ldapdomaindump"
  pool_wait 5; run_step "[$ip] ldapdomaindump" "$d/ldapdomaindump.log" timeout 180 ldapdomaindump -o "$d/ldapdomaindump" "$ip" &
}

otros_redis() {  # Redis (6379): acceso sin autenticacion
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" 6379 && have redis-cli || return 1
  pool_wait 5; run_step "[$ip] redis INFO" "$d/redis.txt" timeout 20 redis-cli -h "$ip" -p 6379 -t 5 INFO &
}

otros_rsync() {  # rsync (873): modulos expuestos
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" 873 && have rsync || return 1
  pool_wait 5; run_step "[$ip] rsync modulos" "$d/rsync_modules.txt" timeout 30 rsync --contimeout=8 "rsync://$ip/" &
}

otros_finger() {  # finger (79)
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" 79 && have finger || return 1
  pool_wait 5; run_step "[$ip] finger" "$d/finger.txt" timeout 20 finger "root@$ip" &
}

otros_snmp_check() {  # snmp-check con la comunidad encontrada en 3b (o public)
  local ip=$1 udp=$3 d=$4 comm
  has_port "$udp" 161 && have snmp-check || return 1
  comm=$(grep -oP '\[\K[^\]]+' "$d/../snmp_onesixtyone.txt" 2>/dev/null | head -1)
  [[ -z $comm ]] && comm=public
  pool_wait 5; run_step "[$ip] snmp-check ($comm)" "$d/snmp_check.txt" timeout 120 snmp-check -c "$comm" "$ip" &
}

# Oracle (un puerto): NSE, tnscmd10g, odat y credenciales por defecto si hay SID
_oracle_port() {  # ip puerto dir
  local ip=$1 sp=$2 d=$3 sids sid
  # 1) NSE: version del listener y fuerza de SID
  run_step "[$ip:$sp] nmap oracle NSE" "$d/oracle_nse_$sp.log" timeout 300 \
    nmap -n -Pn -sV -p "$sp" --script "oracle-tns-version,oracle-sid-brute" --script-timeout 3m -oN "$d/oracle_nse_$sp.txt" "$ip"
  # 2) tnscmd10g: consulta no autenticada al listener (version/status, a veces revela SID)
  if have tnscmd10g; then
    run_step "[$ip:$sp] tnscmd version" "$d/oracle_tnscmd_version_$sp.txt" timeout 30 tnscmd10g version -h "$ip" -p "$sp"
    run_step "[$ip:$sp] tnscmd status"  "$d/oracle_tnscmd_status_$sp.txt"  timeout 30 tnscmd10g status  -h "$ip" -p "$sp"
  fi
  # 3) odat: TNS, adivinanza de SID y (si hay SID y creds activas) credenciales por defecto
  have odat || return 0
  run_step "[$ip:$sp] odat tnscmd" "$d/odat_tnscmd_$sp.txt" timeout 120 odat tnscmd -s "$ip" -p "$sp" --version --status --ping
  run_step "[$ip:$sp] odat sidguesser" "$d/odat_sidguesser_$sp.txt" timeout 300 odat sidguesser -s "$ip" -p "$sp"
  (( NO_CREDS )) && return 0
  sids=$( { grep -oiE "'[A-Za-z0-9_.\$#]+' *is a valid SID" "$d/odat_sidguesser_$sp.txt" "$d/oracle_nse_$sp.txt" 2>/dev/null \
              | sed -E "s/.*'([^']+)'.*/\1/"
            grep -oiP 'oracle-sid-brute:\s*\K.*' "$d/oracle_nse_$sp.txt" 2>/dev/null
          } | tr -d '\r' | grep -E '^[A-Za-z0-9_.$#]+$' | sort -u | head -4 )
  for sid in $sids; do
    run_step "[$ip:$sp] odat passwordguesser SID=$sid" "$d/odat_pwdguess_${sp}_$sid.txt" timeout 300 \
      odat passwordguesser -s "$ip" -p "$sp" -d "$sid"
    grep -qiE 'valid credential|login.*password|password found' "$d/odat_pwdguess_${sp}_$sid.txt" 2>/dev/null \
      && cred_record "$ip:$sp | Oracle SID=$sid | credencial por defecto (ver odat_pwdguess_${sp}_$sid.txt)"
  done
}

otros_oracle() {  # Oracle DB (1520-1529)
  local ip=$1 tcp=$2 d=$4 sp
  has_port "$tcp" '152[0-9]' || return 1
  for sp in $(grep -xE '152[0-9]' "$tcp"); do
    pool_wait 4; _oracle_port "$ip" "$sp" "$d" &
  done
  return 0
}

# ------------------------------- Etapa 2 ------------------------------------
otros_dns() {  # DNS (53): version.bind y transferencia de zona si hay dominio
  local ip=$1 tcp=$2 udp=$3 d=$4
  { has_port "$tcp" 53 || has_port "$udp" 53; } && have dig || return 1
  pool_wait 5
  { local doms dm
    dig +time=3 +tries=2 @"$ip" version.bind txt chaos +short > "$d/dns_version.txt" 2>>"$ERRLOG"
    # dominios candidatos: -D, ldap rootDSE (dc=...), enum4linux
    doms=$(
      { [[ -n $VHOST_DOMAIN ]] && echo "$VHOST_DOMAIN"
        grep -oiP 'dc=\K[^,]+' "$d/ldap_rootdse.txt" 2>/dev/null | paste -sd.
        grep -oiP '(?<=Domain Name:)\s*\K\S+' "$d"/enum4linux*.txt 2>/dev/null
      } | sort -u | grep -E '.')
    for dm in $doms; do
      run_step "[$ip] AXFR $dm" "$d/axfr_$dm.txt" timeout 40 dig @"$ip" "$dm" axfr
      have dnsrecon && run_step "[$ip] dnsrecon $dm" "$d/dnsrecon_$dm.txt" timeout 120 dnsrecon -n "$ip" -d "$dm" -a
    done
  } &
}

otros_nfs_mount() {  # NFS: montaje real de exports (solo lectura) y listado
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" 2049 && have mount.nfs && [[ -s $d/nfs_showmount.txt ]] || return 1
  pool_wait 3
  { local ex mp
    for ex in $(grep -oE '^/[^ ]+' "$d/nfs_showmount.txt" 2>/dev/null | head -5); do
      mp=$(mktemp -d)
      if timeout 30 mount -t nfs -o ro,nolock,vers=3 "$ip:$ex" "$mp" 2>>"$ERRLOG"; then
        { echo "== $ip:$ex =="; ls -la "$mp" 2>/dev/null | head -50; } >> "$d/nfs_montaje.txt"
        umount "$mp" 2>/dev/null
      fi
      rmdir "$mp" 2>/dev/null
    done
  } &
}

OTROS_ETAPA1=(otros_smb otros_ike otros_smtp otros_nfs otros_ldap otros_redis otros_rsync
              otros_finger otros_oracle otros_smb_deep otros_snmp_check otros_ldapdump)
OTROS_ETAPA2=(otros_dns otros_nfs_mount)

ip_otros() {
  local ip=$1 tcp="$OUT/02_puertos/$1/puertos_tcp.txt" udp="$OUT/02_puertos/$1/puertos_udp.txt"
  local d="$OUT/03_servicios/$1/otros" any=0 fn
  is_done "ip_$ip" otros && return
  mkdir -p "$d"
  for fn in "${OTROS_ETAPA1[@]}"; do "$fn" "$ip" "$tcp" "$udp" "$d" && any=1; done
  wait
  for fn in "${OTROS_ETAPA2[@]}"; do "$fn" "$ip" "$tcp" "$udp" "$d" && any=1; done
  wait
  (( any )) && ok "[$ip] otros servicios -> 03_servicios/$ip/otros/"
  mark_done "ip_$ip" otros
}
