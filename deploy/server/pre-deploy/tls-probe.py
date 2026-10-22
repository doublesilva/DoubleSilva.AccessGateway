"""T09.10.6 — Sonda de conectividade e confiança TLS, executada DENTRO de um contêiner temporário na rede da aplicação (sem iniciar API/BFF).
Reproduz o que o .NET fará: resolver o nome pelo DNS do contêiner, abrir TCP 443, validar a cadeia SOMENTE contra a CA informada (sem bypass) e o NOME do host,
e ler o documento de descoberta OIDC conferindo o emissor. Uso: tls-probe.py <host> <porta> <arquivo-CA> <emissor-esperado>. Saída sem segredos."""
import http.client
import json
import socket
import ssl
import sys

host, port, cafile, issuer = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
try:
    ips = sorted({a[4][0] for a in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)})
    print("dns: %s -> %s" % (host, ",".join(ips)))
    ctx = ssl.create_default_context(cafile=cafile)  # só a CA informada; hostname e cadeia verificados
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(host, port, timeout=8, context=ctx)
    conn.request("GET", "/.well-known/openid-configuration", headers={"Accept": "application/json"})
    r = conn.getresponse()
    body = r.read(65536)
    print("tls: %s, cipher %s; http %d" % (conn.sock.version(), conn.sock.cipher()[0], r.status))
    if r.status != 200:
        raise SystemExit("resposta HTTP %d" % r.status)
    got = json.loads(body).get("issuer")
    if got != issuer:
        raise SystemExit("emissor divergente")
    print("oidc: emissor confere; jwks_uri e token_endpoint presentes: %s" % (bool(json.loads(body).get("jwks_uri")) and bool(json.loads(body).get("token_endpoint"))))
except (OSError, ssl.SSLError, ValueError) as e:
    print("FALHA: %s: %s" % (type(e).__name__, e))
    sys.exit(1)
except SystemExit as e:
    print("FALHA: %s" % e)
    sys.exit(1)
