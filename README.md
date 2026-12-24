<h1 align="center">ORCA</h1>

<p align="center">
  <img alt="Lenguaje principal" src="https://img.shields.io/github/languages/top/cyb3r3xpl0it/ORCA?color=56BEB8">
  <img alt="Tamano" src="https://img.shields.io/github/repo-size/cyb3r3xpl0it/ORCA?color=56BEB8">
  <img alt="Licencia" src="https://img.shields.io/github/license/cyb3r3xpl0it/ORCA?color=56BEB8">
</p>

Herramientas de reconocimiento y enumeración para **pruebas de penetración autorizadas**
(caja negra / red interna o externa). Automatizan el reconocimiento repetitivo —descubrimiento,
puertos, servicios, web— y reúnen toda la evidencia en un informe HTML navegable, dejando el
análisis y la explotación al pentester.

> [!WARNING]
> **Uso autorizado únicamente.** Ejecuta estas herramientas solo contra activos para los que
> tengas **autorización escrita** del propietario. Algunas pruebas tienen efectos que debes conocer:
> - Las **credenciales por defecto** (`-C` para desactivarlas) y la **fuerza de credenciales**
>   (`-B`) pueden **bloquear cuentas** si hay política de lockout.
> - Los **subdominios pasivos** (`-P`) envían los dominios del cliente a servicios de **terceros**
>   (crt.sh, subfinder).
> - El escaneo genera tráfico que los sistemas de detección registran como una intrusión.

## Contenido

| Herramienta | Descripción |
|---|---|
| [`enum_alcance/`](enum_alcance/) | Enumeración automatizada del alcance en 7 fases. Genera matrices CSV/HTML, un resumen con hallazgos candidatos y un informe `reporte.html` navegable. Reanudable (`-m continuar`). |

---

## enum_alcance

### Requisitos

- **Linux** (probado en Kali / Debian, también bajo WSL2) y ejecución como **`root`**
  (masscan y `nmap -sS/-sU/-O` necesitan sockets raw).
- **Obligatorias:** `nmap`, `curl`, `python3`, `openssl` y coreutils (`timeout`, `awk`, `grep`, `sort`).
- **Opcionales:** si falta una, esa prueba concreta se omite con un aviso y el resto continúa.
  Masscan/rustscan/naabu, httpx, gobuster/ffuf/feroxbuster, katana, whatweb, nuclei, sslscan,
  ssh-audit, smbclient/enum4linux-ng/crackmapexec, ldapsearch, snmpwalk, hydra/medusa,
  kerbrute/impacket, subfinder, etc. Lista completa en
  [`enum_alcance/lib/config.sh`](enum_alcance/lib/config.sh) (`REQUIRED_TOOLS` / `OPTIONAL_TOOLS`).

### Instalación

```bash
git clone https://github.com/cyb3r3xpl0it/ORCA.git
cd ORCA/enum_alcance

./instalar_herramientas.sh -c      # solo comprobar qué hay y qué falta (sin root)
sudo ./instalar_herramientas.sh    # instalar lo que falte vía apt y pipx
sudo ./instalar_herramientas.sh -g # además, permitir 'go install' (naabu, nuclei, katana, subfinder...)
sudo ./instalar_herramientas.sh -m # solo las obligatorias
```

El instalador está pensado para Kali/Debian/Ubuntu: para cada herramienta usa el paquete de `apt`
si existe, y si no recurre a `pipx` o (con `-g`) a `go install`. Al final imprime un informe
`OK/FALTA` y actualiza las plantillas de nuclei.

### Uso

```bash
cp alcance.ejemplo.txt alcance.txt                           # edita con el alcance AUTORIZADO
sudo ./enum_alcance.sh -t alcance.txt -o recon_salida -m nuevo
sudo ./enum_alcance.sh -o recon_salida -m continuar          # retomar tras una interrupción
./enum_alcance.sh -h                                         # todas las opciones
```

Al terminar, abre **`recon_salida/reporte.html`**: desde ahí se navega toda la evidencia.

Sin `-m`, un menú pregunta si es un escaneo nuevo o una continuación. En modo `nuevo`, si la
carpeta de salida ya existía, se conserva renombrada a `<salida>_anterior_<fecha>` antes de empezar.

#### El archivo de alcance

Una entrada por línea; `#` comenta. Se admiten cuatro formas:

```text
192.0.2.10          # IP suelta
192.0.2.0/28        # CIDR
198.51.100.1-20     # rango del último octeto
app.ejemplo.test    # hostname (se resuelve; ver más abajo)
```

Los **hostnames** se resuelven con `getent` y la relación nombre→IPs queda en
`00_alcance/hostnames.txt`. Si una IP resuelta **no** cae dentro de las IPs/CIDR/rangos declarados,
se **excluye** y se anota en `00_alcance/hostnames_fuera_rango.txt` (así no se escanea por error a un
tercero: CDN, nube, hosting compartido). Usa `-H` para incluirlas cuando estén autorizadas. Si el
alcance solo contiene hostnames, no hay rangos contra los que validar: se incluyen con aviso.

### Opciones

| Opción | Descripción | Defecto |
|---|---|---|
| `-t FILE` | Archivo de alcance (obligatorio en modo `nuevo`) | — |
| `-o DIR`  | Carpeta de salida | `enum_resultados` |
| `-m MODO` | `nuevo` \| `continuar` (sin `-m`, menú) | — |
| `-r PPS`  | Tasa total de paquetes/seg para masscan/nmap (se reparte entre las IPs en paralelo) | `6000` |
| `-j N`    | IPs escaneadas en paralelo | `4` |
| `-J N`    | URLs web en paralelo | `= -j` |
| `-e IFACE`| Interfaz de red | — |
| `-u N`    | Top de puertos UDP para nmap (masscan cubre 1-65535) | `1000` |
| `-w FILE` | Wordlist para el fuzzing de directorios | dirbuster `directory-list-1.0` |
| `-D DOM`  | Dominio base para fuzzing de vhosts (`Host:`), transferencia de zona (AXFR) y Kerberos | — |
| `-H`      | Incluir IPs de hostnames que resuelven **fuera** de lo declarado | off |
| `-A`      | Escanear también las IPs **no** alcanzadas por ping ni TCP sweep | off |
| `-P`      | Buscar subdominios en fuentes **públicas** (crt.sh, subfinder); solo lista candidatos, **no** amplía el alcance | off |
| `-U`      | Omitir todo el escaneo UDP | off |
| `-N`      | Ejecutar **nikto** (desactivado por lento) | off |
| `-S`      | Ejecutar **testssl.sh** en cada puerto TLS (lento) | off |
| `-I`      | Permitir **interactsh** (OOB) en nuclei | off |
| `-C`      | **No** probar credenciales por defecto (web y servicios) | off |
| `-B`      | **No** hacer fuerza de credenciales en servicios (hydra/medusa) | off |
| `-W`      | **No** ejecutar `nmap --script vuln` ni searchsploit | off |
| `-X`      | **No** ejecutar nuclei | off |
| `-h`      | Ayuda | — |

### Qué hace, fase por fase

Cada prueba corre **aislada**: si una falla (timeout o herramienta ausente) se avisa y el resto
continúa. Toda herramienta externa se lanza con `timeout` y se registra en `comandos.log` y
`bitacora.txt` (inicio/fin, código de salida y duración), así que el escaneo es auditable y ninguna
prueba puede bloquearlo.

| Fase | Qué hace |
|---|---|
| **0 · Alcance** | Expande CIDR/rangos a IPs, resuelve hostnames y los valida contra lo declarado. Guarda los datos del equipo origen (IP, rutas) y la configuración de la sesión. |
| **0b · Subdominios** (`-P`) | Consulta crt.sh y subfinder para los dominios de `-D` y del alcance. Clasifica cada nombre como *dentro*, *FUERA del alcance* o *no resuelve* en `subdominios_candidatos.txt`. **No** escanea ninguno: es material para pedir autorización. |
| **1 · Descubrimiento** | Ping ICMP y TCP sweep (`nmap -sS` a 22,80,443,445,3389). Aviso inmediato en rojo de las IPs no alcanzadas. |
| **2 · Puertos** | TCP completo (1-65535) con el motor rápido disponible (rustscan/naabu/masscan) y respaldo `nmap -p-`. UDP con masscan + `nmap --top-ports`. |
| **3 · Servicios** | `nmap -sV -O` con detección de versión, SO y una batería de scripts NSE por servicio (SSH, TLS, SMB, RDP, FTP, SMTP, bases de datos, LDAP, SNMP, etc.). |
| **3b · Por servicio** | TLS con sslscan (y testssl con `-S`); SSH con ssh-audit; SMB con smbclient/nxc (sesión nula, shares); SNMP con onesixtyone + snmpwalk. |
| **3c · Otros servicios** | Pruebas de solo lectura por servicio: SMB/AD (enum4linux, rpcclient), IKE, SMTP (VRFY), NFS (exports y montaje), LDAP (rootDSE y lectura anónima), Redis, rsync, finger, Oracle/TNS, DNS (versión y AXFR). **Servicios sin autenticación:** Elasticsearch, API de Docker, Kubelet, API de Kubernetes, etcd, CouchDB, Consul y Memcached (solo comprueba el acceso, no lee datos). **AD/Kerberos:** validación de usuarios con kerbrute y AS-REP roasting (sin envío de contraseñas, no bloquean cuentas). **WinRM:** métodos de autenticación que ofrece. |
| **3d · Credenciales en servicios** | Lista acotada de credenciales por defecto con hydra o medusa sobre ssh/ftp/telnet/rdp/smb/vnc y bases de datos. Se omite con `-C`/`-B`. |
| **4 · Web** | Detecta http/https en todos los puertos TCP abiertos (sondeo con httpx) y, por cada URL: cabeceras, métodos (OPTIONS/TRACE), robots, fuzzing de directorios (gobuster/ffuf/feroxbuster), crawler (katana), cabeceras de seguridad (shcheck), tecnologías (whatweb), WAF (wafw00f), captura de pantalla, descarga de código fuente JS/HTML/XML a `Source_code/`, credenciales por defecto en formularios y HTTP Basic/Digest/NTLM, y **descubrimiento de APIs** (documentación OpenAPI/Swagger y GraphQL con introspección). |
| **5 · nuclei** | nuclei por IP, solo contra los puertos encontrados. |
| **5b · Vulnerabilidades** | `nmap --script vuln` + searchsploit sobre las versiones detectadas. Se omite con `-W`. |
| **6 · Resumen e informe** | Genera las matrices, el `resumen.txt`, los `hallazgos_candidatos.txt` y el `reporte.html` que enlaza toda la evidencia. |

> Los **hallazgos candidatos** (política de contraseñas débil, TLS obsoleto, servicios sin
> autenticación, cuentas AS-REP roasteables, APIs expuestas, cookies inseguras, resultados de
> nuclei, etc.) **siempre requieren validación manual** antes de incluirlos en un informe.

### Estructura de la salida

```text
recon_salida/
├── reporte.html            # informe único: ábrelo para navegar TODA la evidencia
├── bitacora.txt            # inicio/fin de cada prueba (hora, rc, duración, comando)
├── enum.log                # avance en pantalla
├── comandos.log            # cada comando ejecutado con su hora
├── errores.log             # stderr de las herramientas
├── 00_alcance/             # alcance original, ips.txt, hostnames.txt, subdominios, origen y config
├── 01_descubrimiento/      # ping, TCP sweep, no_alcanzables, matriz_descubrimiento.(csv|html)
├── 02_puertos/<ip>/        # puertos TCP/UDP (masscan/rustscan/naabu/nmap)
├── 03_servicios/<ip>/      # nmap -sV/-sC/NSE, tls/, otros/ (SMB, LDAP, AD, sin-auth…), brute/, vuln/
├── 04_web/<host_port>/     # headers, body, fuzzing, katana, whatweb, api/, captura/, Web_discovery
├── 05_nuclei/<ip>/         # resultados de nuclei (txt/json)
├── 06_resumen/             # resumen.txt, hallazgos_candidatos.txt, credenciales, inventarios json
└── Source_code/            # recursos JS/HTML/XML descargados
```

> [!CAUTION]
> La carpeta de resultados contiene **evidencia y posibles credenciales del cliente**. Está
> excluida en `.gitignore`; **no la subas al repositorio**. La carpeta queda lista para
> empaquetar y entregar.

### Reanudar

`-m continuar` retoma el escaneo donde se quedó: cada prueba completada deja una marca en
`recon_salida/.state/`, y al continuar se saltan las ya hechas. Sirve tras una interrupción
(`Ctrl-C` imprime el comando exacto para reanudar), un corte de red o para ampliar un escaneo.

## Docker

Imagen basada en Kali con todas las herramientas ya instaladas, sin depender de la distro del equipo:

```bash
docker build -t orca .                               # completa (varios GB: wordlists, nuclei...)
docker build -t orca --build-arg INSTALL_FLAGS=-m .  # solo las obligatorias, para probar

# Desde la carpeta que contiene alcance.txt; los resultados quedan en ./recon_salida
docker run --rm -it --network host \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
  --security-opt no-new-privileges \
  -v "$PWD":/work \
  orca -t alcance.txt -o recon_salida -m nuevo
```

- `--network host` es necesario para alcanzar la red objetivo tal como la ve el equipo (en Linux
  nativo; con Docker Desktop en Windows/macOS la red del contenedor es la de la VM).
- Dentro del contenedor se ejecuta como root porque la herramienta lo exige; las opciones de arriba
  le quitan el resto de privilegios.
- Los resultados quedan con dueño root en el host: `sudo chown -R "$USER" recon_salida`.
- Las plantillas de nuclei son las del momento del build: reconstruye la imagen para actualizarlas.

## Desarrollo

Detalles de la arquitectura modular, convenciones y cómo añadir una prueba en
[`enum_alcance/README.md`](enum_alcance/README.md). Los tests se ejecutan desde la raíz del repo y
el CI (GitHub Actions) los corre en cada PR junto con shellcheck y ruff:

```bash
python3 -m unittest discover -s enum_alcance/tests -v   # lógica de Python (report/, form_parse)
bats enum_alcance/tests                                 # módulos de shell con red/DNS simulados
```

## Licencia

MIT. Ver [LICENSE](LICENSE).

Hecho por [cyb3r3xpl0it](https://github.com/cyb3r3xpl0it).
