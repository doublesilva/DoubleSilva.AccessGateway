"""Cliente do laboratório de roteamento (T09.10.6): executa a matriz de requisições HTTPS contra o Caddy com o site candidato e confere QUEM respondeu (API ou BFF), os
cabeçalhos de segurança, o certificado (CA local, SAN, TLS >= 1.2) e o comportamento para outros hosts. Uso: client.py <host-caddy> <nome-do-site> <arquivo-CA>"""
import http.client
import socket
import ssl
import sys

target, site, cafile = sys.argv[1], sys.argv[2], sys.argv[3]
fails = 0


def check(cond, msg):
    global fails
    print(("[PASS] " if cond else "[FAIL] ") + msg)
    if not cond:
        fails += 1


def request(method, path, body=None, headers=None):
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    raw = socket.create_connection((target, 443), timeout=8)
    tls = ctx.wrap_socket(raw, server_hostname=site)
    conn = http.client.HTTPSConnection(site, 443, timeout=8)
    conn.sock = tls
    conn.request(method, path, body=body, headers=headers or {})
    r = conn.getresponse()
    data = r.read().decode()
    info = (tls.version(), tls.getpeercert())
    conn.close()
    return r.status, data, dict((k.lower(), v) for k, v in r.getheaders()), info


MATRIX = [
    ("POST", "/api/invitations/accept", "API"),
    ("POST", "/api/invitations/set-password", "API"),
    ("GET", "/api/invitations/accept", "BFF"),       # outro método: não vai direto à API
    ("PUT", "/api/invitations/accept", "BFF"),
    ("POST", "/api/invitations/accept/extra", "BFF"),  # só as duas rotas exatas
    ("POST", "/api/invitations", "BFF"),
    ("GET", "/", "BFF"),
    ("GET", "/bff/user", "BFF"),
    ("POST", "/bff/logout", "BFF"),
    ("GET", "/api/admin/users", "BFF"),
    ("POST", "/api/admin/users", "BFF"),
    ("GET", "/api/authorization/me/applications/x", "BFF"),
    ("GET", "/health", "BFF"),
    ("GET", "/health/ready", "BFF"),
]
for method, path, want in MATRIX:
    st, body, hdr, (ver, cert) = request(method, path, body=b"{}" if method in ("POST", "PUT") else None, headers={"Content-Type": "application/json"})
    check(body.startswith(want + " "), "%s %s -> %s (obtido %s)" % (method, path, want, body.split(" ")[0]))

st, body, hdr, (ver, cert) = request("POST", "/api/invitations/accept", body=b"{}")
check(ver in ("TLSv1.2", "TLSv1.3"), "TLS %s com validação da cadeia pela CA local" % ver)
sans = [v for k, v in cert.get("subjectAltName", ())]
check(sans == [site], "certificado emitido só para o host do site (SAN=%s)" % sans)
check("xfp=https" in body, "a API recebe X-Forwarded-Proto=https (limite por origem/esquema corretos)")
check("xff=" in body and "xff=\n" not in body and "xff=-" not in body, "a API recebe X-Forwarded-For com o IP do cliente")
for h, v in (("strict-transport-security", "max-age=31536000"), ("x-content-type-options", "nosniff"), ("x-frame-options", "DENY"), ("referrer-policy", "no-referrer")):
    check(hdr.get(h) == v, "cabeçalho %s: %s" % (h, hdr.get(h)))
check("server" not in hdr, "cabeçalho Server removido")

# outro host (SNI diferente): sem certificado/rota — o site não vaza para nomes vizinhos
try:
    ctx = ssl.create_default_context(cafile=cafile)
    raw = socket.create_connection((target, 443), timeout=8)
    ctx.wrap_socket(raw, server_hostname="outro-host.lab.test")
    check(False, "host vizinho foi atendido com certificado válido")
except (ssl.SSLError, OSError) as e:
    check(True, "host vizinho recusado (%s)" % type(e).__name__)

# HTTP simples redireciona para HTTPS
c = http.client.HTTPConnection(target, 80, timeout=8)
c.request("GET", "/x", headers={"Host": site})
r = c.getresponse()
check(r.status in (301, 302, 307, 308) and r.getheader("Location", "").startswith("https://" + site), "HTTP :80 redireciona para https://%s (%d)" % (site, r.status))
print("RESULTADO client: %s" % ("OK" if fails == 0 else "%d FALHA(S)" % fails))
sys.exit(1 if fails else 0)
