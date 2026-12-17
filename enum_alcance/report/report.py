#!/usr/bin/env python3
"""Genera matrices, resumen e informe HTML a partir de la carpeta de resultados.

Uso: report.py <desc|web|resumen|index> <carpeta_salida> [marca_trace]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import DEFAULT_MARK  # noqa: E402
from descubrimiento import matriz_descubrimiento  # noqa: E402
from indice import build_index  # noqa: E402
from resumen import resumen  # noqa: E402
from web import matriz_web  # noqa: E402

ACCIONES = {"desc": matriz_descubrimiento, "web": matriz_web, "resumen": resumen, "index": build_index}


def main(argv):
    if len(argv) < 3 or argv[1] not in ACCIONES:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    mode, out = argv[1], argv[2]
    mark = argv[3] if len(argv) > 3 else DEFAULT_MARK
    ACCIONES[mode](out, mark)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
