"""Tests de los hallazgos de servicios sin autenticacion en report/resumen.py.

Ejecutar desde la raiz del repo:  python3 -m unittest discover -s enum_alcance/tests -v
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "report"))

import resumen  # noqa: E402

IP = "10.0.0.5"


def http(code, body, reason="OK", ctype="application/json"):
    """Salida de curl -i (cabeceras con CRLF, como la real)."""
    return f"HTTP/1.1 {code} {reason}\r\ncontent-type: {ctype}\r\ncontent-length: {len(body)}\r\n\r\n{body}"


class Base(unittest.TestCase):
    def setUp(self):
        self.sd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.sd)
        self.od = os.path.join(self.sd, "otros")
        os.makedirs(self.od)

    def put(self, name, text, sub="otros"):
        with open(os.path.join(self.sd, sub, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def hallazgos(self):
        h = resumen.Hallazgos()
        resumen._noauth(h, IP, self.sd)
        resumen._nse(h, IP, self.sd)
        return h.cat


class HttpRespTests(unittest.TestCase):
    def test_codigo_y_cuerpo(self):
        self.assertEqual(resumen._http_resp(http(200, '{"a":1}')), (200, '{"a":1}'))

    def test_sin_respuesta(self):
        self.assertEqual(resumen._http_resp(""), (None, ""))
        self.assertEqual(resumen._http_resp("curl: (7) Failed to connect"), (None, ""))

    def test_respuesta_sin_cabeceras(self):
        self.assertEqual(resumen._http_resp('HTTP/1.1 200 OK\r\n\r\n{"a":1}'), (200, '{"a":1}'))

    def test_usa_la_ultima_respuesta(self):
        text = "HTTP/1.1 100 Continue\r\n\r\n" + http(401, "no")
        self.assertEqual(resumen._http_resp(text), (401, "no"))


class ServiciosHttpTests(Base):
    def test_elasticsearch_abierto(self):
        self.put("noauth_elasticsearch_9200.txt",
                 http(200, '{"name":"n1","cluster_name":"prod","version":{"number":"7.17.9"}}'))
        self.put("noauth_elasticsearch_9200_indices.txt", http(200, "logs-2026 120\nusers 15\n", ctype="text/plain"))
        self.assertEqual(self.hallazgos()["Elasticsearch sin autenticación"],
                         ["10.0.0.5:9200 -> versión 7.17.9, 2 índice(s)"])

    def test_elasticsearch_con_auth(self):
        self.put("noauth_elasticsearch_9200.txt", http(401, '{"error":{"type":"security_exception"}}', "Unauthorized"))
        self.assertNotIn("Elasticsearch sin autenticación", self.hallazgos())

    def test_docker(self):
        self.put("noauth_docker_2375.txt", http(200, '{"Version":"24.0.7","ApiVersion":"1.43"}'))
        self.assertEqual(self.hallazgos()["Docker API sin autenticación (control del host)"],
                         ["10.0.0.5:2375 -> Docker 24.0.7"])

    def test_docker_sin_respuesta_http(self):
        self.put("noauth_docker_2376.txt", "")  # handshake TLS rechazado sin certificado de cliente
        self.assertEqual(self.hallazgos(), {})

    def test_kubelet(self):
        self.put("noauth_kubelet_10250.txt", http(200, '{"kind":"PodList","items":[{"metadata":{}},{"metadata":{}}]}'))
        self.assertEqual(self.hallazgos()["Kubelet: acceso anónimo (permite ejecutar en pods)"],
                         ["10.0.0.5:10250 -> 2 pod(s) visibles"])

    def test_kubelet_401(self):
        self.put("noauth_kubelet_10250.txt", http(401, "Unauthorized", "Unauthorized", "text/plain"))
        self.assertEqual(self.hallazgos(), {})

    def test_kubernetes(self):
        body = '{"kind":"NamespaceList","items":[{"metadata":{"name":"default"}},{"metadata":{"name":"kube-system"}}]}'
        self.put("noauth_kubernetes_6443.txt", http(200, body))
        self.put("noauth_kubernetes_6443_version.txt", http(200, '{"gitVersion":"v1.29.0"}'))
        self.assertEqual(self.hallazgos(),
                         {"API de Kubernetes: lectura anónima": ["10.0.0.5:6443 -> namespaces: default, kube-system"]})

    def test_kubernetes_403_anonimo_sin_permisos(self):
        self.put("noauth_kubernetes_6443.txt",
                 http(403, '{"kind":"Status","reason":"Forbidden","message":"User \\"system:anonymous\\" cannot list"}',
                      "Forbidden"))
        self.assertEqual(self.hallazgos(), {})

    def test_etcd(self):
        self.put("noauth_etcd_2379.txt", http(200, '{"header":{"revision":"9"},"kvs":[{"key":"L2E="}],"count":"37"}'))
        self.assertEqual(self.hallazgos()["etcd: lectura de claves sin autenticación"], ["10.0.0.5:2379 -> 37 clave(s)"])

    def test_etcd_con_auth(self):
        self.put("noauth_etcd_2379.txt", http(401, '{"error":"etcdserver: user name is empty","code":2}', "Unauthorized"))
        self.assertEqual(self.hallazgos(), {})

    def test_couchdb(self):
        self.put("noauth_couchdb_5984.txt", http(200, '["_users","clientes"]'))
        self.assertEqual(self.hallazgos()["CouchDB: bases accesibles sin autenticación"],
                         ["10.0.0.5:5984 -> _users, clientes"])

    def test_consul(self):
        self.put("noauth_consul_8500.txt", http(200, '{"consul":[],"web":["v1"]}'))
        self.assertEqual(self.hallazgos()["Consul: catálogo accesible sin token"], ["10.0.0.5:8500 -> servicios: consul, web"])

    def test_consul_vacio_por_acl(self):
        self.put("noauth_consul_8500.txt", http(200, "{}"))
        self.assertEqual(self.hallazgos(), {})

    def test_memcached(self):
        self.put("noauth_memcached_11211.txt", "STAT pid 1\r\nSTAT version 1.6.21\r\nEND\r\n")
        self.assertEqual(self.hallazgos()["Memcached sin autenticación"], ["10.0.0.5:11211"])

    def test_memcached_cerrado(self):
        self.put("noauth_memcached_11211.txt", "bash: connect: Connection refused\n")
        self.assertEqual(self.hallazgos(), {})


class ServiciosExistentesTests(Base):
    def test_redis(self):
        self.put("redis.txt", "# Server\r\nredis_version:7.0.11\r\nredis_mode:standalone\r\n")
        self.assertEqual(self.hallazgos()["Redis sin autenticación"], ["10.0.0.5:6379"])

    def test_redis_con_auth(self):
        self.put("redis.txt", "NOAUTH Authentication required.\n")
        self.assertEqual(self.hallazgos(), {})

    def test_rsync(self):
        self.put("rsync_modules.txt", "backup         \tCopias nocturnas\nwww\n")
        self.assertEqual(self.hallazgos()["rsync: módulos expuestos"], ["10.0.0.5:873 -> backup, www"])

    def test_rsync_error(self):
        self.put("rsync_modules.txt", "rsync: failed to connect to 10.0.0.5: Connection refused (111)\n"
                                      "rsync error: error in socket IO (code 10) at clientserver.c(139)\n")
        self.assertEqual(self.hallazgos(), {})

    def test_nfs(self):
        self.put("nfs_showmount.txt", "Export list for 10.0.0.5:\n/srv/nfs   *\n/home      10.0.0.0/24\n")
        self.put("nfs_montaje.txt", "== 10.0.0.5:/srv/nfs ==\ntotal 8\n")
        cat = self.hallazgos()
        self.assertEqual(cat["NFS: exports visibles"], ["10.0.0.5 -> /srv/nfs   * | /home      10.0.0.0/24"])
        self.assertIn("NFS: export montable sin autenticación", cat)

    def test_nfs_sin_exports(self):
        self.put("nfs_showmount.txt", "clnt_create: RPC: Program not registered\n")
        self.assertEqual(self.hallazgos(), {})

    def test_ldap_anonimo(self):
        self.put("ldap_anon.txt", "# search result\nsearch: 2\nresult: 0 Success\n\n# numResponses: 301\n# numEntries: 300\n")
        self.assertEqual(self.hallazgos()["LDAP: lectura anónima del directorio"], ["10.0.0.5 -> 300 entrada(s)"])

    def test_ldap_anonimo_sin_entradas(self):
        self.put("ldap_anon.txt", "result: 1 Operations error\n\n# numResponses: 1\n")
        self.assertEqual(self.hallazgos(), {})

    def test_sin_carpeta_otros(self):
        shutil.rmtree(self.od)
        self.assertEqual(self.hallazgos(), {})


class AdTests(Base):
    def test_kerbrute_usuarios_validos(self):
        self.put("ad_kerbrute.txt",
                 "2026/12/22 Using KDC(s):\n"
                 "[+] VALID USERNAME:\t administrator@corp.local\n"
                 "[+] VALID USERNAME:\t svc_backup@corp.local\n"
                 "Done! Tested 14 usernames\n")
        self.assertEqual(self.hallazgos()["AD: usuarios válidos por Kerberos (kerbrute)"],
                         ["10.0.0.5 -> 2: administrator, svc_backup"])

    def test_kerbrute_sin_validos(self):
        self.put("ad_kerbrute.txt", "Done! Tested 14 usernames\n")
        self.assertEqual(self.hallazgos(), {})

    def test_kerbrute_usuario_sin_dominio(self):
        self.put("ad_kerbrute.txt", "[+] VALID USERNAME: guest\n")
        self.assertEqual(self.hallazgos()["AD: usuarios válidos por Kerberos (kerbrute)"], ["10.0.0.5 -> 1: guest"])

    def test_asrep_roasteables(self):
        self.put("ad_asrep_hashes.txt",
                 "$krb5asrep$23$svc_admin@CORP.LOCAL:a1b2$deadbeef...\n"
                 "$krb5asrep$23$helpdesk@CORP.LOCAL:c3d4$cafe...\n")
        self.assertEqual(self.hallazgos()["AD: cuentas AS-REP roasteables (sin preauth, hash crackeable)"],
                         ["10.0.0.5 -> helpdesk, svc_admin"])

    def test_asrep_vacio(self):
        self.put("ad_asrep_hashes.txt", "")
        self.assertEqual(self.hallazgos(), {})

    def test_asrep_deduplica(self):
        self.put("ad_asrep_hashes.txt",
                 "$krb5asrep$23$admin@CORP.LOCAL:aa$bb\n$krb5asrep$23$admin@CORP.LOCAL:cc$dd\n")
        self.assertEqual(self.hallazgos()["AD: cuentas AS-REP roasteables (sin preauth, hash crackeable)"],
                         ["10.0.0.5 -> admin"])


class PoliticaTests(Base):
    CAT_LON = "AD: longitud mínima de contraseña baja"
    CAT_LOCK = "AD: sin bloqueo de cuenta por intentos fallidos"
    CAT_CPX = "AD: complejidad de contraseña desactivada"

    def test_rpcclient_debil(self):
        self.put("rpcclient_null.txt", "min_password_length: 5\npassword_properties: 0x00000000\n")
        cat = self.hallazgos()
        self.assertEqual(cat[self.CAT_LON], ["10.0.0.5 -> 5 caracteres (recomendado >= 8)"])
        self.assertEqual(cat[self.CAT_CPX], ["10.0.0.5"])

    def test_rpcclient_fuerte(self):
        self.put("rpcclient_null.txt", "min_password_length: 14\npassword_properties: 0x00000001\n")
        self.assertEqual(self.hallazgos(), {})

    def test_nxc(self):
        self.put("nxc_smb.txt",
                 "SMB  10.0.0.5  445  DC01  [+] Dumping password info for domain: CORP\n"
                 "SMB  10.0.0.5  445  DC01  Minimum password length: 7\n"
                 "SMB  10.0.0.5  445  DC01  Password Complexity Flags: 000000\n"
                 "SMB  10.0.0.5  445  DC01      Domain Password Complex: 0\n"
                 "SMB  10.0.0.5  445  DC01  Account Lockout Threshold: None\n")
        cat = self.hallazgos()
        self.assertIn(self.CAT_LON, cat)
        self.assertIn(self.CAT_CPX, cat)
        self.assertEqual(cat[self.CAT_LOCK], ["10.0.0.5 -> umbral de bloqueo: ninguno"])

    def test_nxc_con_bloqueo(self):
        self.put("nxc_smb.txt", "SMB  10.0.0.5  445  DC01  Minimum password length: 12\n"
                                "SMB  10.0.0.5  445  DC01      Domain Password Complex: 1\n"
                                "SMB  10.0.0.5  445  DC01  Account Lockout Threshold: 5\n")
        self.assertEqual(self.hallazgos(), {})

    def test_enum4linux_ng(self):
        self.put("enum4linux-ng.txt", "Domain password information:\n  Minimum password length: 7\n"
                                      "  Password properties:\n  - DOMAIN_PASSWORD_COMPLEX: false\n"
                                      "Domain lockout information:\n  Lockout threshold: None\n")
        self.assertEqual(set(self.hallazgos()), {self.CAT_LON, self.CAT_LOCK, self.CAT_CPX})

    def test_un_hallazgo_por_ip_aunque_varias_fuentes(self):
        self.put("rpcclient_null.txt", "min_password_length: 5\npassword_properties: 0x00000000\n")
        self.put("nxc_smb.txt", "SMB 10.0.0.5 445 DC01 Minimum password length: 5\n"
                                "SMB 10.0.0.5 445 DC01     Domain Password Complex: 0\n")
        cat = self.hallazgos()
        self.assertEqual(len(cat[self.CAT_LON]), 1)
        self.assertEqual(len(cat[self.CAT_CPX]), 1)


class WinrmTests(Base):
    def winrm(self, port, auths, code=401):
        hdr = "".join(f"WWW-Authenticate: {a}\r\n" for a in auths)
        self.put(f"winrm_{port}.txt", f"HTTP/1.1 {code} \r\nServer: Microsoft-HTTPAPI/2.0\r\n{hdr}Content-Length: 0\r\n\r\n")

    def test_expuesto_negotiate(self):
        self.winrm(5985, ["Negotiate", "Kerberos"])
        self.assertEqual(self.hallazgos(),
                         {"WinRM expuesto (administración remota)": ["10.0.0.5:5985 -> Kerberos, Negotiate"]})

    def test_basic_sobre_http(self):
        self.winrm(5985, ["Basic realm=\"WSMAN\"", "Negotiate"])
        self.assertEqual(self.hallazgos()["WinRM: autenticación Basic sobre HTTP (credenciales en claro)"],
                         ["10.0.0.5:5985"])

    def test_basic_sobre_https_no_es_en_claro(self):
        self.winrm(5986, ["Basic", "Negotiate"])
        cat = self.hallazgos()
        self.assertIn("WinRM expuesto (administración remota)", cat)
        self.assertNotIn("WinRM: autenticación Basic sobre HTTP (credenciales en claro)", cat)

    def test_otro_servicio_en_el_puerto(self):
        self.put("winrm_5985.txt", "HTTP/1.1 404 Not Found\r\nServer: nginx\r\n\r\nnot found")
        self.assertEqual(self.hallazgos(), {})

    def test_sin_respuesta(self):
        self.put("winrm_5986.txt", "")
        self.assertEqual(self.hallazgos(), {})


class SubdominiosTests(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.out)

    def test_sin_archivo_no_anade_lineas(self):
        self.assertEqual(resumen._subdominios(self.out), [])

    def test_cuenta_fuera_del_alcance(self):
        os.makedirs(os.path.join(self.out, "00_alcance"))
        with open(os.path.join(self.out, "00_alcance", "subdominios_candidatos.txt"), "w", encoding="utf-8") as fh:
            fh.write("# nombre\tIPs\testado\n"
                     "dev.corp.test\t203.0.113.9\tFUERA del alcance\n"
                     "vpn.corp.test\t10.0.0.5\tIP ya en alcance\n"
                     "old.corp.test\t-\tno resuelve\n")
        (linea,) = resumen._subdominios(self.out)
        self.assertIn("-P): 3, FUERA del alcance: 1", linea)


class NseTests(Base):
    def nmap(self, text):
        self.put("nmap_tcp_svc.nmap", text, sub="")

    def test_mongodb_abierto(self):
        self.nmap("27017/tcp open  mongodb MongoDB 4.4.6\n| mongodb-databases:\n|   ok = 1.0\n|   databases\n"
                  "|     0\n|       name = admin\n|     1\n|_      name = clientes\n")
        self.assertEqual(self.hallazgos()["MongoDB sin autenticación"], ["10.0.0.5:27017/tcp -> bases: admin, clientes"])

    def test_mongodb_con_auth(self):
        self.nmap("27017/tcp open  mongodb MongoDB 6.0\n| mongodb-databases:\n|   ok = 0.0\n"
                  "|   codeName = Unauthorized\n|_  errmsg = command listDatabases requires authentication\n")
        self.assertEqual(self.hallazgos(), {})

    def test_mysql_vacio(self):
        self.nmap("3306/tcp open  mysql MySQL 5.5.62\n| mysql-empty-password:\n|_  root account has empty password\n")
        self.assertEqual(self.hallazgos()["MySQL: cuenta sin contraseña"], ["10.0.0.5:3306/tcp -> root"])

    def test_rdp_ntlm_info(self):
        self.nmap("3389/tcp open  ms-wbt-server Microsoft Terminal Services\n| rdp-ntlm-info:\n"
                  "|   Target_Name: CORP\n|   DNS_Domain_Name: corp.local\n|   DNS_Computer_Name: dc01.corp.local\n"
                  "|_  Product_Version: 10.0.17763\n")
        self.assertEqual(self.hallazgos()["RDP: información NTLM expuesta (dominio/host/versión)"],
                         ["10.0.0.5:3389/tcp -> DNS_Domain_Name=corp.local, DNS_Computer_Name=dc01.corp.local, "
                          "Product_Version=10.0.17763"])

    def test_rdp_sin_ntlm_info(self):
        self.nmap("3389/tcp open  ms-wbt-server Microsoft Terminal Services\n")
        self.assertEqual(self.hallazgos(), {})

    def test_mssql_vacio(self):
        self.nmap("1433/tcp open  ms-sql-s Microsoft SQL Server 2019\n| ms-sql-empty-password:\n"
                  "|   [10.0.0.5:1433]\n|_    sa:<empty> => Login Success\n")
        self.assertEqual(self.hallazgos()["MSSQL: cuenta sin contraseña"], ["10.0.0.5:1433/tcp -> sa"])


if __name__ == "__main__":
    unittest.main()
