"""Testes do comparador caddy_parity.py (inclusão controlada de um host: políticas TLS e rotas). Uso: python -I -m unittest tests/tools/test_caddy_parity.py"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PARITY = os.path.join(HERE, "caddy_parity.py")
NEW = "gateway.home.doublesilva.com"


def route(host, upstream):
    return {"match": [{"host": [host]}], "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": upstream}]}], "terminal": True}


def base():
    return {
        "apps": {
            "http": {"servers": {"srv0": {"listen": [":443"], "routes": [route("a.home", "x:1"), route("b.home", "x:2"), route("c.home", "x:3")]}}},
            "tls": {"automation": {"policies": [{"subjects": ["a.home", "b.home", "c.home"], "issuers": [{"module": "internal"}]}]}},
        }
    }


def with_new(cfg, position=3, subject_at=1):
    cfg = copy.deepcopy(cfg)
    cfg["apps"]["http"]["servers"]["srv0"]["routes"].insert(position, route(NEW, "bff:8080"))
    cfg["apps"]["tls"]["automation"]["policies"][0]["subjects"].insert(subject_at, NEW)
    return cfg


class Parity(unittest.TestCase):
    def run_cmp(self, blue, green, *extra):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, cfg in (("blue", blue), ("green", green)):
                p = os.path.join(d, name + ".json")
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                paths.append(p)
            r = subprocess.run([sys.executable, "-I", PARITY, *paths, *extra], capture_output=True, text=True)
            return r.returncode, r.stdout

    def authorized(self, blue, green):
        return self.run_cmp(blue, green, "--diverge-host", NEW)

    # ---- positivos ----
    def test_inclusao_autorizada_do_novo_dominio_em_qualquer_posicao(self):
        for pos in range(4):
            rc, out = self.authorized(base(), with_new(base(), subject_at=pos))
            self.assertEqual(rc, 0, out)

    def test_reordenacao_equivalente_dos_subjects(self):
        green = base()
        green["apps"]["tls"]["automation"]["policies"][0]["subjects"].reverse()
        self.assertEqual(self.run_cmp(base(), green)[0], 0)

    def test_reordenacao_somada_a_inclusao_autorizada(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"][0]["subjects"].reverse()
        self.assertEqual(self.authorized(base(), green)[0], 0)

    def test_politica_exclusiva_do_novo_host_e_aceita(self):
        green = with_new(base(), subject_at=3)
        green["apps"]["tls"]["automation"]["policies"][0]["subjects"].remove(NEW)
        green["apps"]["tls"]["automation"]["policies"].append({"subjects": [NEW], "issuers": [{"module": "internal"}]})
        self.assertEqual(self.authorized(base(), green)[0], 0)

    # ---- negativos ----
    def test_sem_autorizacao_a_inclusao_e_recusada(self):
        self.assertEqual(self.run_cmp(base(), with_new(base()))[0], 1)

    def test_novo_dominio_nao_declarado_e_recusado(self):
        rc, _ = self.run_cmp(base(), with_new(base()), "--diverge-host", "outro.home")
        self.assertEqual(rc, 1)

    def test_remocao_de_dominio_existente(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"][0]["subjects"].remove("b.home")
        rc, out = self.authorized(base(), green)
        self.assertEqual(rc, 1, out)

    def test_substituicao_de_dominio_existente(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"][0]["subjects"] = [s.replace("b.home", "z.home") for s in green["apps"]["tls"]["automation"]["policies"][0]["subjects"]]
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_dominio_extra_nao_autorizado(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"][0]["subjects"].append("intruso.home")
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_dominio_duplicado_nao_e_aceito(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"][0]["subjects"].append("a.home")
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_alteracao_de_emissor(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"][0]["issuers"] = [{"module": "acme"}]
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_politica_tls_adicional_com_dominio_existente(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"].append({"subjects": ["a.home"], "issuers": [{"module": "internal"}]})
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_politica_removida(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"] = []
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_certificado_carregado_diferente(self):
        green = with_new(base())
        green["apps"]["tls"]["certificates"] = {"load_files": [{"certificate": "/c.pem", "key": "/k.pem"}]}
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_propriedade_extra_da_politica(self):
        green = with_new(base())
        green["apps"]["tls"]["automation"]["policies"][0]["on_demand"] = True
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_alteracao_de_rota_de_outro_host(self):
        green = with_new(base())
        green["apps"]["http"]["servers"]["srv0"]["routes"][1] = route("b.home", "x:99")
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_ordem_das_rotas_http_continua_estrita(self):
        green = with_new(base())
        r = green["apps"]["http"]["servers"]["srv0"]["routes"]
        r[0], r[1] = r[1], r[0]
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_remocao_de_rota_existente(self):
        green = with_new(base())
        del green["apps"]["http"]["servers"]["srv0"]["routes"][0]
        self.assertEqual(self.authorized(base(), green)[0], 1)

    def test_ordem_de_outras_listas_continua_estrita(self):
        blue, green = base(), with_new(base())
        for cfg in (blue, green):
            cfg["apps"]["tls"]["automation"]["policies"][0]["issuers"] = [{"module": "internal"}, {"module": "acme"}]
        green["apps"]["tls"]["automation"]["policies"][0]["issuers"].reverse()
        self.assertEqual(self.authorized(blue, green)[0], 1)


if __name__ == "__main__":
    unittest.main()
