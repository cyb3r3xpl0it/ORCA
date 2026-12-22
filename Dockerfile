# syntax=docker/dockerfile:1
# Imagen con enum_alcance y todas sus herramientas.
#
#   docker build -t orca .                              # completa (varios GB: wordlists, nuclei...)
#   docker build -t orca --build-arg INSTALL_FLAGS=-m . # solo herramientas obligatorias
#
# Uso: ver "Docker" en README.md.
#
# Se ejecuta como root dentro del contenedor a proposito: enum_alcance.sh lo exige
# (masscan y nmap -sS/-sU/-O usan sockets raw). Lanzalo con --cap-drop ALL
# --cap-add NET_RAW --cap-add NET_ADMIN --security-opt no-new-privileges.

# Kali rolling fijada por digest (manifiesto multi-arquitectura). Dependabot la actualiza.
FROM kalilinux/kali-rolling@sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30

# Opciones para instalar_herramientas.sh (p. ej. -m para solo las obligatorias, -g para go install)
ARG INSTALL_FLAGS=""

LABEL org.opencontainers.image.title="ORCA enum_alcance" \
      org.opencontainers.image.description="Enumeracion automatizada del alcance para pruebas de penetracion autorizadas" \
      org.opencontainers.image.source="https://github.com/cyb3r3xpl0it/ORCA" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Primero solo el instalador: la capa de herramientas (la pesada) se reutiliza
# mientras no cambie el catalogo, aunque cambie el resto del codigo.
COPY enum_alcance/instalar_herramientas.sh /opt/orca/enum_alcance/instalar_herramientas.sh

# ca-certificates antes del instalador: pipx, go y la descarga de plantillas de nuclei usan HTTPS.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && /opt/orca/enum_alcance/instalar_herramientas.sh ${INSTALL_FLAGS} \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /tmp/instalar_herramientas_*.log /root/.cache

COPY enum_alcance/ /opt/orca/enum_alcance/
RUN ln -s /opt/orca/enum_alcance/enum_alcance.sh /usr/local/bin/enum_alcance

# Monta aqui la carpeta con el alcance; los resultados se escriben aqui tambien.
WORKDIR /work

ENTRYPOINT ["enum_alcance"]
CMD ["-h"]
