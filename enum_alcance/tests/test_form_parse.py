"""Tests de lib/form_parse.py (extraccion del formulario de login).

Ejecutar desde la raiz del repo:  python3 -m unittest discover -s enum_alcance/tests -v
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import form_parse  # noqa: E402

PAGE = "https://app.ejemplo.test/auth/login.php"


class ParseTests(unittest.TestCase):
    def test_formulario_basico(self):
        html = """<form action="/auth/check" method="POST">
                    <input type="text" name="usuario"><input type="password" name="clave">
                  </form>"""
        f = form_parse.parse(html, PAGE)
        self.assertEqual(f["action"], "https://app.ejemplo.test/auth/check")
        self.assertEqual(f["method"], "post")
        self.assertEqual(f["user"], "usuario")
        self.assertEqual(f["pass"], "clave")
        self.assertEqual(f["fields"], [])

    def test_sin_password_devuelve_none(self):
        html = '<form action="/buscar"><input name="q"><input type="submit" name="go"></form>'
        self.assertIsNone(form_parse.parse(html, PAGE))

    def test_html_vacio(self):
        self.assertIsNone(form_parse.parse("", PAGE))

    def test_action_relativo_y_ausente(self):
        rel = form_parse.parse('<form action="check.php"><input type="password" name="p"></form>', PAGE)
        self.assertEqual(rel["action"], "https://app.ejemplo.test/auth/check.php")
        sin = form_parse.parse('<form><input type="password" name="p"></form>', PAGE)
        self.assertEqual(sin["action"], PAGE)

    def test_action_absoluto_se_respeta(self):
        f = form_parse.parse('<form action="https://sso.ejemplo.test/x"><input type="password" name="p"></form>', PAGE)
        self.assertEqual(f["action"], "https://sso.ejemplo.test/x")

    def test_metodo(self):
        for metodo, esperado in (("get", "get"), ("GET", "get"), ("post", "post"), ("put", "post"), ("", "post")):
            with self.subTest(metodo=metodo):
                html = f'<form method="{metodo}"><input type="password" name="p"></form>'
                self.assertEqual(form_parse.parse(html, PAGE)["method"], esperado)

    def test_usuario_por_pista_antes_que_primer_texto(self):
        html = """<form><input type="text" name="empresa"><input type="email" name="correo">
                  <input type="password" name="p"></form>"""
        self.assertEqual(form_parse.parse(html, PAGE)["user"], "correo")

    def test_usuario_cae_al_primer_texto(self):
        html = '<form><input name="campo1"><input name="campo2"><input type="password" name="p"></form>'
        self.assertEqual(form_parse.parse(html, PAGE)["user"], "campo1")

    def test_sin_campo_texto_usa_username(self):
        self.assertEqual(form_parse.parse('<form><input type="password" name="p"></form>', PAGE)["user"], "username")

    def test_campos_sin_nombre_se_ignoran(self):
        html = '<form><input type="password"><input type="text"><input type="password" name="real"></form>'
        f = form_parse.parse(html, PAGE)
        self.assertEqual(f["pass"], "real")
        self.assertEqual(f["user"], "username")

    def test_ocultos_y_primer_submit(self):
        html = """<form>
                    <input type="hidden" name="csrf" value="abc123">
                    <input type="hidden" name="__VIEWSTATE" value="dDw=">
                    <input name="user"><input type="password" name="pass">
                    <input type="submit" name="entrar" value="Entrar">
                    <input type="submit" name="otro" value="Otro">
                  </form>"""
        self.assertEqual(
            form_parse.parse(html, PAGE)["fields"],
            [("csrf", "abc123"), ("__VIEWSTATE", "dDw="), ("entrar", "Entrar")],
        )

    def test_button_sin_type_es_submit(self):
        html = '<form><input name="u"><input type="password" name="p"><button name="btn" value="1">OK</button></form>'
        self.assertEqual(form_parse.parse(html, PAGE)["fields"], [("btn", "1")])

    def test_entidades_html_decodificadas(self):
        html = '<form action="/a?x=1&amp;y=2"><input type="hidden" name="t" value="a&amp;b"><input type="password" name="p"></form>'
        f = form_parse.parse(html, PAGE)
        self.assertEqual(f["action"], "https://app.ejemplo.test/a?x=1&y=2")
        self.assertEqual(f["fields"], [("t", "a&b")])

    def test_elige_el_primer_formulario_con_password(self):
        html = """<form action="/buscar"><input name="q"></form>
                  <form action="/login"><input name="user"><input type="password" name="pw"></form>
                  <form action="/otro"><input type="password" name="pw2"></form>"""
        f = form_parse.parse(html, PAGE)
        self.assertEqual(f["action"], "https://app.ejemplo.test/login")
        self.assertEqual(f["pass"], "pw")

    def test_campos_fuera_de_form(self):
        html = '<div><input name="login"><input type="password" name="pwd"></div>'
        f = form_parse.parse(html, PAGE)
        self.assertEqual((f["action"], f["method"], f["user"], f["pass"]), (PAGE, "post", "login", "pwd"))

    def test_mayusculas_en_tipos_y_atributos(self):
        html = '<FORM METHOD="GET"><INPUT TYPE="TEXT" NAME="User"><INPUT TYPE="PASSWORD" NAME="Pass"></FORM>'
        f = form_parse.parse(html, PAGE)
        self.assertEqual((f["method"], f["user"], f["pass"]), ("get", "User", "Pass"))


class MainTests(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = form_parse.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _html(self, contenido):
        fd, path = tempfile.mkstemp(suffix=".html")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(contenido)
        self.addCleanup(os.remove, path)
        return path

    def test_salida_tsv(self):
        path = self._html("""<form action="/c"><input type="hidden" name="tok" value="x\ty">
                             <input name="user"><input type="password" name="pass"></form>""")
        rc, out, _ = self._run(["form_parse.py", path, PAGE])
        self.assertEqual(rc, 0)
        self.assertEqual(
            out.splitlines(),
            [
                "ACTION\thttps://app.ejemplo.test/c",
                "METHOD\tpost",
                "USER\tuser",
                "PASS\tpass",
                "FIELD\ttok\tx y",  # el tabulador del valor se limpia para no romper el TSV
            ],
        )

    def test_sin_formulario_sale_con_1_y_sin_salida(self):
        rc, out, _ = self._run(["form_parse.py", self._html("<p>hola</p>"), PAGE])
        self.assertEqual((rc, out), (1, ""))

    def test_archivo_inexistente_sale_con_1(self):
        rc, out, _ = self._run(["form_parse.py", "/no/existe/body.html", PAGE])
        self.assertEqual((rc, out), (1, ""))

    def test_argumentos_incorrectos_sale_con_2(self):
        rc, out, err = self._run(["form_parse.py"])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("Uso:", err)


if __name__ == "__main__":
    unittest.main()
