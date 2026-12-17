<h1 align="center">ORCA</h1>

<p align="center">
  <img alt="Lenguaje principal" src="https://img.shields.io/github/languages/top/cyb3r3xpl0it/ORCA?color=56BEB8">
  <img alt="Tamano" src="https://img.shields.io/github/repo-size/cyb3r3xpl0it/ORCA?color=56BEB8">
  <img alt="Licencia" src="https://img.shields.io/github/license/cyb3r3xpl0it/ORCA?color=56BEB8">
</p>

Herramientas de reconocimiento y enumeración para pruebas de penetración autorizadas
(caja negra / red interna o externa).

> **Uso autorizado únicamente.** Ejecuta estas herramientas solo contra activos para los que
> tengas autorización escrita del propietario. Las pruebas de credenciales por defecto pueden
> bloquear cuentas: desactívalas con `-C` si el cliente lo pide.

## Contenido

| Herramienta | Descripción |
|---|---|
| [`enum_alcance/`](enum_alcance/) | Enumeración automatizada del alcance: descubrimiento, puertos TCP/UDP, servicios y NSE, pruebas por servicio, web (fuzzing, crawler, cabeceras, capturas, código fuente), credenciales por defecto, nuclei y vulnerabilidades. Genera matrices CSV/HTML y un informe `reporte.html` navegable. Se puede reanudar (`-m continuar`). |

## Requisitos

- Linux (probado en Kali / Debian, también bajo WSL2) y ejecución como `root`.
- Obligatorias: `nmap`, `curl`, `python3`, `openssl`, coreutils.
- Opcionales (si faltan, esa prueba se omite con aviso): masscan/rustscan/naabu, httpx, gobuster/ffuf,
  katana, whatweb, nuclei, hydra/medusa, enum4linux-ng, etc. Lista completa en `enum_alcance/lib/config.sh`.

## Inicio rápido

```bash
git clone https://github.com/cyb3r3xpl0it/ORCA.git
cd ORCA/enum_alcance

./instalar_herramientas.sh -c                  # comprobar herramientas (sin root)
sudo ./instalar_herramientas.sh                # instalar lo que falte

cp alcance.ejemplo.txt alcance.txt             # edita con el alcance autorizado
sudo ./enum_alcance.sh -t alcance.txt -o recon_salida -m nuevo
sudo ./enum_alcance.sh -o recon_salida -m continuar   # retomar tras una interrupción
./enum_alcance.sh -h                           # todas las opciones
```

Abre `recon_salida/reporte.html` para navegar toda la evidencia. Detalles de la estructura,
fases y cómo añadir pruebas en [`enum_alcance/README.md`](enum_alcance/README.md).

> La carpeta de resultados contiene evidencia y posibles credenciales del cliente: está excluida
> en `.gitignore`; no la subas al repositorio.

## Licencia

MIT. Ver [LICENSE](LICENSE).

Hecho por [cyb3r3xpl0it](https://github.com/cyb3r3xpl0it).
