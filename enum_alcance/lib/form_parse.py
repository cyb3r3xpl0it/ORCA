#!/usr/bin/env python3
"""Extrae el formulario de login (el primero con campo password) de un HTML.

Uso: form_parse.py <body.html> <url_de_la_pagina>

Salida (TSV, una clave por linea):
  ACTION  <url absoluta>
  METHOD  <post|get>
  USER    <nombre del campo usuario>
  PASS    <nombre del campo password>
  FIELD   <nombre> <valor>     campos ocultos (tokens CSRF, viewstate...) y el
                                primer boton submit con nombre
Sale con 1 y no imprime nada si no hay formulario con campo password.
"""
import sys
from html.parser import HTMLParser
from urllib.parse import urljoin

USER_HINTS = ("user", "login", "email", "mail", "usuario", "name", "account", "uid", "correo")
TEXT_TYPES = ("", "text", "email", "tel")


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.cur = [], None

    def _new(self, action="", method="post"):
        self.cur = {"action": action, "method": method, "inputs": []}
        self.forms.append(self.cur)

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._new(a.get("action", ""), (a.get("method") or "post").lower())
        elif tag in ("input", "button"):
            if self.cur is None:  # campos fuera de <form>: formulario implicito
                self._new()
            default = "submit" if tag == "button" else "text"
            self.cur["inputs"].append({"type": (a.get("type") or default).lower(),
                                       "name": a.get("name", ""), "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form":
            self.cur = None


def _clean(s):
    return s.replace("\t", " ").replace("\r", " ").replace("\n", " ")


def parse(html, page_url):
    p = _Forms()
    p.feed(html)
    for f in p.forms:
        named = [i for i in f["inputs"] if i["name"]]
        pw = next((i for i in named if i["type"] == "password"), None)
        if not pw:
            continue
        texts = [i for i in named if i["type"] in TEXT_TYPES]
        user = next((i for i in texts if any(h in i["name"].lower() for h in USER_HINTS)),
                    texts[0] if texts else None)
        fields = [(i["name"], i["value"]) for i in named if i["type"] == "hidden"]
        submit = next((i for i in named if i["type"] == "submit"), None)
        if submit:
            fields.append((submit["name"], submit["value"]))
        return {
            "action": urljoin(page_url, f["action"]) if f["action"] else page_url,
            "method": "get" if f["method"] == "get" else "post",
            "user": user["name"] if user else "username",
            "pass": pw["name"],
            "fields": fields,
        }
    return None


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8", errors="ignore") as fh:
            form = parse(fh.read(), argv[2])
    except OSError:
        return 1
    if not form:
        return 1
    print(f"ACTION\t{_clean(form['action'])}")
    print(f"METHOD\t{form['method']}")
    print(f"USER\t{_clean(form['user'])}")
    print(f"PASS\t{_clean(form['pass'])}")
    for name, value in form["fields"]:
        print(f"FIELD\t{_clean(name)}\t{_clean(value)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
