# shellcheck shell=bash
# -----------------------------------------------------------------------------
#  config.sh - valores por defecto. Las opciones de linea de comandos
#  (lib/cli.sh) sobrescriben estas variables.
# -----------------------------------------------------------------------------
# shellcheck disable=SC2034  # variables consumidas por otros modulos

# ------------------------------- Parametros ---------------------------------
TARGETS=""
OUT="enum_resultados"
MODE=""
RATE=6000
JOBS=4
WEBJOBS=""
IFACE=""
UDP_TOP=1000
SCAN_ALL=0
NO_UDP=0
DO_NIKTO=0          # nikto desactivado por defecto (es lento); se activa con -N
DO_TESTSSL=0
INTERACTSH=0
NO_BRUTE=0          # -B para omitir fuerza de credenciales en servicios (hydra/medusa)
NO_VULN=0           # -W para omitir nmap --script vuln + searchsploit
NO_NUCLEI=0         # -X para omitir nuclei (escaner de vulnerabilidades por plantillas)
NO_CREDS=0          # -C para desactivar la prueba de credenciales por defecto
HOST_OUTSIDE_OK=0   # -H incluir IPs de hostnames que caen fuera de los rangos declarados
VHOST_DOMAIN=""     # -D dominio base para fuzzing de vhosts (Host:) y AXFR
DO_PASSIVE=0        # -P subdominios por fuentes publicas (crt.sh/subfinder); envia dominios a terceros
SUB_MAX=500         # tope de subdominios candidatos a resolver
NUC_RL=300
WORDLIST="/usr/share/wordlists/dirbuster/directory-list-1.0.txt"
SHCHECK="/root/.local/bin/shcheck.py"
SWEEP_PORTS="22,80,443,445,3389"
GOBUSTER_THREADS=50
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
TRACE_MARK="enum-trace-7f3a"
DL_EXT="js|html|htm|xml|xhtml|json|txt|config|xsd|wsdl"   # extensiones a descargar a Source_code
DL_MAX=500          # tope de recursos descargados por URL

# Credenciales por defecto a probar en logins (usuario:contrasena).
# Las 6 primeras las indico el cliente; el resto son comunes del sector.
DEFAULT_CREDS=(
  "admin:admin" "admin:root" "admin:password" "root:toor" "root:admin" "root:password"
  "administrator:administrator" "admin:admin123" "admin:123456" "guest:guest" "user:user"
)
# Credenciales especificas de Tomcat: SOLO se prueban si se detecta Tomcat en el activo.
TOMCAT_CREDS=(
  "tomcat:tomcat" "tomcat:s3cret" "admin:tomcat" "tomcat:admin" "role1:role1"
)
# Comunidades SNMP, usuarios SMTP y parametros web a probar
SNMP_COMMUNITIES=(public private manager community snmp admin cisco monitor)
SMTP_USERS=(root admin administrator test user info postmaster mail webmaster guest backup oracle)
# Semilla de usuarios AD para validar por Kerberos (kerbrute/AS-REP). Se amplia con
# los usuarios ya descubiertos en la etapa 1 (rpcclient/enum4linux/ldapdomaindump).
AD_USERS_SEED=(administrator admin guest krbtgt svc-admin svc_backup backup sqladmin
               sql_svc web_svc helpdesk soporte test adm)
WEB_PARAMS=(id page file path dir cmd exec q query search s keyword name user
            action "do" view item cat category product lang debug test url redirect next return token key)

# ------------------------- Tiempos maximos (segundos) ------------------------
T_SVC=1200; T_GOBUSTER=900; T_KATANA=300; T_WHATWEB=180
T_NUCLEI=1200; T_NIKTO=1200; T_SSL=240
# nmap --host-timeout: si un host se cuelga, nmap lo abandona y sigue con los demas
# (un poco por debajo del timeout externo para que nmap cierre limpio)
HT_PORTS=900; HT_SVC=1020; HT_UDP=480; HT_VULN=1020
T_MASS=600          # tope duro para masscan por IP (por si no cierra)
# Capturas de pantalla: espera de carga y pausa antes del screenshot
SHOT_LOAD_TO=35     # segundos para que la pagina cargue
SHOT_DELAY=6        # segundos extra tras cargar, antes de capturar
# ffuf: tope propio con -maxtime (se autodetiene) y tope externo de respaldo
T_FFUF=900; FFUF_MT=840            # dir fuzzing (ffuf como DIRTOOL)
T_FFUF_VHOST=360; FFUF_VHOST_MT=320
T_FFUF_PARAMS=120; FFUF_PARAMS_MT=90
FFUF_REQ_TO=5       # timeout por peticion HTTP de ffuf (evita hilos atascados)

# ------------------------------ Scripts NSE ---------------------------------
# Se filtran en tools_init para usar solo los que existan en la instalacion de nmap.
NSE_TCP_WANTED="default,banner,ssh2-enum-algos,ssh-hostkey,sshv1,ssh-auth-methods,ssl-enum-ciphers,ssl-cert,ssl-dh-params,ssl-heartbleed,ssl-ccs-injection,ssl-poodle,rdp-enum-encryption,rdp-ntlm-info,smb-protocols,smb2-security-mode,smb-security-mode,smb-os-discovery,smb2-time,smb-enum-shares,smb-enum-users,smb-vuln-ms17-010,ftp-anon,ftp-syst,smtp-commands,smtp-ntlm-info,smtp-open-relay,smtp-enum-users,mysql-info,mysql-empty-password,ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password,oracle-tns-version,mongodb-info,mongodb-databases,redis-info,ldap-rootdse,vnc-info,realvnc-auth-bypass,telnet-encryption,telnet-ntlm-info,x11-access,rsync-list-modules,finger,http-methods,http-webdav-scan,http-title,http-server-header,http-ntlm-info,http-trace,nfs-showmount,rpcinfo,dns-recursion,dns-nsid"
NSE_UDP_WANTED="default,snmp-info,snmp-sysdescr,snmp-interfaces,snmp-processes,ntp-info,ntp-monlist,dns-recursion,dns-nsid,ike-version,ipmi-version,ipmi-cipher-zero,nfs-showmount,rpcinfo,tftp-enum"

# Herramientas obligatorias y opcionales (las opcionales solo generan aviso)
REQUIRED_TOOLS=(nmap curl python3 openssl timeout awk grep sort)
OPTIONAL_TOOLS=(masscan gobuster katana whatweb nuclei sslscan ssh-audit smbclient onesixtyone snmpwalk
  wafw00f enum4linux-ng ike-scan smtp-user-enum ldapsearch redis-cli rsync showmount rpcclient finger nc
  httpx hydra medusa smbmap crackmapexec snmp-check dnsrecon dnsenum fierce dig ldapdomaindump
  odat tnscmd10g nikto ffuf searchsploit mount.nfs rustscan naabu)
