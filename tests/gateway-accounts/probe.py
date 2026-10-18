"""T09.4.3 — Isolamento OIDC das contas técnicas gateway-api e gateway-pw contra Authelia 4.39.28 + LLDAP 0.6.3 reais (laboratório).
Reaproveita o cliente da T09.3.9b.1. Fases: isolation | control. Variáveis: LLDAP_URL, AUTHELIA_URL, ADMIN_PW, CLIENT_SECRET, GW_ROOT, ALICE_PW."""
import importlib.util, os, sys

spec = importlib.util.spec_from_file_location("idc", "/t/identity-contract/probe.py")
idc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(idc)
say, check, gql, Portal, flow = idc.say, idc.check, idc.gql, idc.Portal, idc.flow

ROOT = os.environ.get("GW_ROOT", "/srv")
PW = {"gateway-api": open(f"{ROOT}/secrets/gateway-api/LLDAP_ADMIN_PASSWORD").read().strip(),
      "gateway-pw": open(f"{ROOT}/secrets/gateway-pw/LDAP_PASSWORD").read().strip(),
      "alice": os.environ["ALICE_PW"]}
MAIL = {"gateway-api": "gateway-api@example.test", "gateway-pw": "gateway-pw@example.test", "alice": "alice@example.test"}
SCOPE = "openid profile email groups"
CB = "https://app.example.test/cb"


def gid(name):
    d, _ = gql("{groups{id displayName}}")
    return next(g["id"] for g in d["groups"] if g["displayName"] == name)


def in_group(user, group):
    d, _ = gql("{groups{displayName users{id}}}")
    return any(user == u["id"] for g in d["groups"] if g["displayName"] == group for u in g["users"])


def isolation():
    print("== contas técnicas × Authelia (users_filter do repositório)")
    a = flow("alice", PW["alice"], "app", SCOPE, CB)
    check(a and a.get("id"), "controle positivo: alice (humana) autentica e obtém token OIDC")
    for u in ("gateway-api", "gateway-pw"):
        check(in_group(u, "service-accounts"), f"{u} está em service-accounts")
        check(Portal().login(u, PW[u]) != 200, f"{u}: login interativo RECUSADO no portal com a senha correta")
        check(Portal().login(MAIL[u], PW[u]) != 200, f"{u}: login pelo e-mail também RECUSADO")
        check(flow(u, PW[u], "app", SCOPE, CB) is None, f"{u}: nenhum token OIDC (o fluxo nem inicia sessão)")
    check(Portal().login("alice", "senha-errada") != 200, "senha errada continua recusada")


def control():
    print("== controle negativo: sem o grupo a conta consegue logar (prova que o bloqueio é a associação)")
    for u in ("gateway-api", "gateway-pw"):
        d, e = gql("mutation($u:String!,$g:Int!){removeUserFromGroup(userId:$u,groupId:$g){ok}}", {"u": u, "g": gid("service-accounts")})
        check(not e, f"{u} retirada de service-accounts (simulando deriva)")
        check(Portal().login(u, PW[u]) == 200, f"{u}: SEM o grupo, autentica no portal (risco real; o monitor/pré-flight existe por isso)")
        d, e = gql("mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}", {"u": u, "g": gid("service-accounts")})
        check(not e, f"{u} recolocada em service-accounts")
        check(Portal().login(u, PW[u]) != 200, f"{u}: bloqueio restabelecido sem reiniciar o Authelia")


{"isolation": isolation, "control": control}[sys.argv[1]]()
sys.exit(1 if idc.FAIL else 0)
