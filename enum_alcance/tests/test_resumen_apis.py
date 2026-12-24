"""Tests de los hallazgos de APIs web (OpenAPI/Swagger y GraphQL) en report/resumen.py.

Ejecutar desde la raiz del repo:  python3 -m unittest discover -s enum_alcance/tests -v
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "report"))

import resumen  # noqa: E402

URL = "https://10.0.0.5:8443/"
DOC = "API: documentación OpenAPI/Swagger expuesta"
UI = "API: interfaz Swagger UI expuesta"
GQL = "GraphQL: introspección habilitada"
GQL_EP = "GraphQL: endpoint detectado (introspección deshabilitada)"


def http(code, body, ctype="application/json"):
    return f"HTTP/1.1 {code} OK\r\ncontent-type: {ctype}\r\n\r\n{body}"


class ApisTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.ad = os.path.join(self.d, "api")
        os.makedirs(self.ad)

    def put(self, name, text):
        with open(os.path.join(self.ad, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def hallazgos(self):
        h = resumen.Hallazgos()
        resumen._apis(h, URL, self.ad)
        return h.cat

    def test_openapi3_json(self):
        self.put("doc_v3_api-docs.txt",
                 http(200, '{"openapi":"3.0.1","info":{"title":"x"},"paths":{"/users":{},"/orders":{},"/login":{}}}'))
        self.assertEqual(self.hallazgos(), {DOC: ["https://10.0.0.5:8443/v3/api-docs -> versión 3.0.1, 3 ruta(s)"]})

    def test_swagger2_json(self):
        self.put("doc_swagger_v1_swagger.json.txt", http(200, '{"swagger":"2.0","paths":{"/a":{}}}'))
        self.assertEqual(self.hallazgos()[DOC], ["https://10.0.0.5:8443/swagger/v1/swagger.json -> versión 2.0, 1 ruta(s)"])

    def test_openapi_yaml(self):
        self.put("doc_openapi.yaml.txt",
                 http(200, "openapi: 3.0.0\ninfo:\n  title: x\npaths:\n  /users:\n    get: {}\n  /items/{id}:\n    get: {}\n",
                      "application/yaml"))
        self.assertEqual(self.hallazgos()[DOC], ["https://10.0.0.5:8443/openapi.yaml -> YAML, 2 ruta(s)"])

    def test_swagger_ui(self):
        self.put("doc_swagger-ui.html.txt",
                 http(200, '<html><div id="swagger-ui"></div><script>SwaggerUIBundle({})</script></html>', "text/html"))
        self.assertEqual(self.hallazgos(), {UI: ["https://10.0.0.5:8443/swagger-ui.html"]})

    def test_pagina_200_generica_no_es_documentacion(self):
        # Servidores/SPA que devuelven 200 con la misma pagina para cualquier ruta
        self.put("doc_swagger.json.txt", http(200, "<html><title>Inicio</title></html>", "text/html"))
        self.put("doc_openapi.json.txt", http(200, '{"status":"ok"}'))
        self.assertEqual(self.hallazgos(), {})

    def test_json_con_swagger_pero_sin_paths(self):
        self.put("doc_api-docs.txt", http(200, '{"swagger":"2.0","error":"disabled"}'))
        self.assertEqual(self.hallazgos(), {})

    def test_graphql_introspeccion(self):
        self.put("graphql_graphql.txt",
                 http(200, '{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"},{"name":"String"}]}}}'))
        self.assertEqual(self.hallazgos(), {GQL: ["https://10.0.0.5:8443/graphql -> 3 tipo(s) en el esquema"]})

    def test_graphql_introspeccion_deshabilitada(self):
        self.put("graphql_api_graphql.txt",
                 http(200, '{"errors":[{"message":"GraphQL introspection is not allowed"}]}'))
        self.assertEqual(self.hallazgos(), {GQL_EP: ["https://10.0.0.5:8443/api/graphql"]})

    def test_graphql_html_no_es_graphql(self):
        self.put("graphql_v1_graphql.txt", http(200, "<html>Not here</html>", "text/html"))
        self.assertEqual(self.hallazgos(), {})

    def test_ignora_respuestas_no_2xx(self):
        self.put("doc_swagger.json.txt", http(404, '{"swagger":"2.0","paths":{"/a":{}}}'))
        self.assertEqual(self.hallazgos(), {})

    def test_sin_carpeta_api(self):
        shutil.rmtree(self.ad)
        self.assertEqual(self.hallazgos(), {})


if __name__ == "__main__":
    unittest.main()
