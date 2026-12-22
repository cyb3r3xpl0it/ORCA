# enum_alcance (v2, modular)

Enumeración automatizada de los activos del alcance (caja negra / red). Misma
funcionalidad, opciones y estructura de salida que la v1 (`enum_alcance 1.sh`);
`-m continuar` retoma también escaneos iniciados con la v1.

```bash
./instalar_herramientas.sh -c          # comprobar que hay (sin root)
sudo ./instalar_herramientas.sh        # instalar lo que falte (apt, pipx; -g añade go install)
sudo ./enum_alcance.sh -t alcance.txt -o recon_salida -m nuevo
sudo ./enum_alcance.sh -o recon_salida -m continuar
./enum_alcance.sh -h
```

## Alcance y hostnames

Los hostnames del alcance se resuelven (`getent`) y la relación queda en `00_alcance/hostnames.txt`.
Si una IP resuelta **no** está dentro de las IPs/CIDR/rangos declarados, se excluye y se anota en
`00_alcance/hostnames_fuera_rango.txt` (evita escanear a terceros: CDN, nube, hosting compartido).
Usa `-H` para incluirlas cuando estén autorizadas. Si el alcance solo tiene hostnames, se incluyen con aviso.

## Credenciales por defecto en formularios

Cada intento (y las dos referencias con usuarios inválidos) repite el mismo flujo: GET de la página
con cookie jar nuevo → se reenvían tokens ocultos y botón submit → POST sin seguir redirecciones.
Se marca "posible acceso" solo si cambia el código o la redirección respecto a la referencia,
desaparece el campo password o aparece un enlace de logout. Siempre hay que validarlo manualmente.

## Estructura

| Ruta | Contenido |
|---|---|
| `enum_alcance.sh` | Punto de entrada: carga `lib/` y `modules/`, orquesta las fases |
| `lib/config.sh` | Valores por defecto, tiempos, credenciales, listas NSE |
| `lib/cli.sh` | Opciones, validaciones, menú de modo, carpeta de salida |
| `lib/ui.sh` | Colores y mensajes (`log/ok/warn/err/die`) |
| `lib/exec.sh` | `xrun`/`xrunb`/`run_step`, bitácora, estado `.state`, pool de hilos |
| `lib/tools.sh` | Detección de herramientas y alternativas |
| `lib/nmap.sh` | Lectura de `.gnmap`, filtro NSE, `has_port` |
| `lib/creds.sh` | Aviso único y registro de credenciales encontradas |
| `lib/form_parse.py` | Extrae el formulario de login (action, método, campos, tokens CSRF ocultos) |
| `alcance.ejemplo.txt` | Plantilla del archivo de alcance |
| `modules/00_alcance.sh` … `06_resumen.sh` | Una fase por archivo |
| `report/` | Matrices CSV/HTML, resumen, hallazgos e informe (`report.py <desc\|web\|resumen\|index> <salida>`) |

## Añadir una prueba

- **Por IP:** crea una función `ip_<nombre> <ip>` que use `is_done`/`mark_done "ip_$ip" <nombre>`,
  y añade `run_pool ip_<nombre> "$JOBS" "${SCAN_IPS[@]}"` en `run_phases`.
- **Otro servicio (fase 3c):** función `otros_<nombre> <ip> <tcp> <udp> <dir>` que lance su
  trabajo en segundo plano y devuelva 1 si no aplica; añádela a `OTROS_ETAPA1`
  (o a `OTROS_ETAPA2` si lee resultados de la etapa 1).
- **Por URL web:** función `web_<nombre> <url> <dir>` y una línea `web_step` en `url_tests`.

Las herramientas externas se ejecutan siempre con `xrun`/`run_step` para que queden en
`comandos.log` y `bitacora.txt`, y con `timeout` para que ninguna bloquee el escaneo.

## Tests

Desde la raíz del repo (el CI ejecuta lo mismo en cada PR):

```bash
python3 -m unittest discover -s enum_alcance/tests -v   # lib/form_parse.py (sin dependencias)
bats enum_alcance/tests                                  # _expand_scope de 00_alcance.sh
```

Los tests de bats sustituyen `nmap` y `getent` por funciones con respuestas fijas: no hacen
DNS ni escanean nada y no necesitan root ni nmap. Si cambias cómo se valida el alcance
(sobre todo la exclusión de hostnames fuera de rango), añade aquí el caso.
