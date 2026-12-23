# shellcheck shell=bash
# ===== FASE 3c (cont.): administracion remota (WinRM) =======================
# WinRM (5985 http / 5986 https): un POST vacio a /wsman SIN credenciales
# devuelve 401 con los metodos de autenticacion que acepta (Negotiate,
# Kerberos, Basic...). No se envia ninguna credencial.
# RDP no necesita prueba propia: los NSE rdp-enum-encryption y rdp-ntlm-info
# ya corren en la fase 3 y report/resumen.py los convierte en hallazgos.

otros_winrm() {  # WinRM: metodos de autenticacion ofrecidos
  local ip=$1 tcp=$2 d=$4
  has_port "$tcp" '5985|5986' || return 1
  pool_wait 5
  { local p sch
    for p in 5985 5986; do
      has_port "$tcp" "$p" || continue
      sch=http; [[ $p == 5986 ]] && sch=https
      xrunb "$d/winrm_$p.txt" curl -sk -i --max-time 10 -X POST \
        -H 'Content-Type: application/soap+xml;charset=UTF-8' --data '' "$sch://$ip:$p/wsman"
    done
  } &
}

OTROS_ETAPA1+=(otros_winrm)
