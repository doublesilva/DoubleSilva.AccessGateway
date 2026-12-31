"""T10.2 — cliente do portal para o laboratório das sessões. Só usuário fictício.
  login <nome>    entra e guarda a sessão em /state/<nome>
  check <nome>    acessa um host protegido com a sessão guardada
Saída: "<código HTTP> <Remote-User ou -> <ms>"; 000 = sem resposta."""
import http.client, json, sys, time

H = {"Host": "auth.home.doublesilva.com", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "auth.home.doublesilva.com", "X-Forwarded-For": "192.0.2.10"}
acao, nome = sys.argv[1:3]
t0 = time.time()
try:
    c = http.client.HTTPConnection("authelia", 9091, timeout=40)
    if acao == "login":
        c.request("POST", "/api/firstfactor", json.dumps({"username": "maria", "password": "Lab-Maria-Senha-1", "keepMeLoggedIn": False}), {**H, "Content-Type": "application/json"})
    else:
        c.request("GET", "/api/authz/forward-auth", headers={**H, "X-Forwarded-Method": "GET", "X-Forwarded-Host": "panel.home.doublesilva.com", "X-Forwarded-Uri": "/", "Cookie": open(f"/state/{nome}").read()})
    r = c.getresponse()
    r.read()
    if acao == "login" and r.status == 200:
        ck = [v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie" and v.startswith("authelia_session=")]
        open(f"/state/{nome}", "w").write(ck[-1])
    print(r.status, r.getheader("Remote-User") or "-", int((time.time() - t0) * 1000))
except OSError:
    print("000 -", int((time.time() - t0) * 1000))
