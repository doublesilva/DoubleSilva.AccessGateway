"""T09.3.9b.2 — Isolamento de contas técnicas (grupo service-accounts no users_filter). Reaproveita o cliente do laboratório
da T09.3.9b.1 (LLDAP GraphQL + portal do Authelia). Fases: bootstrap | baseline | failopen | protect | drift.
Só dados fictícios. Variáveis: LLDAP_URL, AUTHELIA_URL, ADMIN_PW, CLIENT_SECRET, SERVICE_PW, GW_PW, PREV_SUB_ALICE."""
import importlib.util, os, re, sys

spec = importlib.util.spec_from_file_location("idc", "/t/identity-contract/probe.py")
idc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(idc)
say, check, gql, Portal, flow = idc.say, idc.check, idc.gql, idc.Portal, idc.flow

PW = {"authelia": os.environ.get("SERVICE_PW", ""), "gateway-api": os.environ.get("GW_PW", ""),
      "alice": "Lab-alice-Senha-1", "bob": "Lab-bob-Senha-1", "carol": "Lab-carol-Senha-1"}
MAIL = {"authelia": "authelia-service@example.test", "gateway-api": "gateway-api@example.test"}


def gid(name):
    d, _ = gql("{groups{id displayName}}")
    return next((g["id"] for g in d["groups"] if g["displayName"] == name), None)


def add(user, group):
    return gql("mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}", {"u": user, "g": gid(group)})


def remove(user, group):
    return gql("mutation($u:String!,$g:Int!){removeUserFromGroup(userId:$u,groupId:$g){ok}}", {"u": user, "g": gid(group)})


def login_ok(user, pw=None, ident=None):
    return Portal().login(ident or user, pw or PW[user]) == 200


def bootstrap():
    for g in ("home-admin", "home-user", "gateway-disabled"):
        gql("mutation($n:String!){createGroup(name:$n){id}}", {"n": g})
    for uid, mail, name in (("authelia", MAIL["authelia"], "Authelia svc"), ("gateway-api", MAIL["gateway-api"], "AccessGateway API svc"),
                            ("alice", "alice@example.test", "Alice"), ("bob", "bob@example.test", "Bob"), ("carol", "carol@example.test", "Carol")):
        d, e = idc.create_user(uid, mail, name)
        check(not e, f"usuário {uid} criado", f"{uid}: {e}")
    for u, g in (("authelia", "lldap_password_manager"), ("gateway-api", "lldap_admin"), ("alice", "home-admin"), ("bob", "home-user"),
                 ("carol", "home-user"), ("carol", "gateway-disabled")):
        add(u, g)
    say("INFO", "grupo service-accounts NÃO criado ainda (estado de uma instalação que esqueceu esse passo)")


def baseline():
    print("== A. filtro ANTERIOR (sem exclusão de service-accounts)")
    for u in ("authelia", "gateway-api", "alice", "bob"):
        check(login_ok(u), f"{u} autentica no portal")
    check(not login_ok("carol"), "carol (gateway-disabled) não autentica")
    check(login_ok("authelia", ident=MAIL["authelia"]), "a conta técnica também autentica pelo e-mail")
    a = flow("alice", PW["alice"], "app", "openid profile email groups", "https://app.example.test/cb")
    s = flow("authelia", PW["authelia"], "app", "openid profile email groups", "https://app.example.test/cb")
    check(a and a.get("id"), "alice obtém token OIDC")
    check(s and s.get("id"), "RISCO CONFIRMADO: a conta técnica 'authelia' obtém token OIDC (sub " + ((s or {}).get("id") or {}).get("sub", "?")[:8] + "…)")
    print(f"SUB_ALICE={a['id']['sub']}")


def failopen():
    print("== B. filtro NOVO, mas o grupo service-accounts ainda NÃO existe no LLDAP")
    check(gid("service-accounts") is None, "o grupo service-accounts não existe")
    r = login_ok("authelia")
    say("INFO", f"FALHA ABERTA: com o grupo ausente a conta técnica {'AINDA autentica' if r else 'não autentica'} — o filtro não acusa erro; criar o grupo é pré-requisito do cutover")
    check(r, "confirmado: a exclusão só vale depois que o grupo e as associações existem")
    check(login_ok("alice") and login_ok("bob"), "humanos autenticam normalmente (o filtro novo não quebra a busca)")


def protect():
    print("== C. filtro NOVO + grupo service-accounts com as duas contas técnicas")
    # sessão aberta ANTES da proteção (mesma instância do Authelia): continua válida depois?
    old = Portal()
    check(old.login("authelia", PW["authelia"]) == 200, "sessão da conta técnica aberta antes de criar o grupo")
    d, e = gql('mutation{createGroup(name:"service-accounts"){id}}')
    check(not e, "grupo service-accounts criado")
    for u in ("authelia", "gateway-api"):
        add(u, "service-accounts")
    members = sorted(u["id"] for g in gql("{groups{displayName users{id}}}")[0]["groups"] if g["displayName"] == "service-accounts" for u in g["users"])
    check(members == ["authelia", "gateway-api"], f"service-accounts contém exclusivamente as contas técnicas {members}")
    # login interativo
    for u in ("authelia", "gateway-api"):
        check(not login_ok(u), f"{u}: login interativo RECUSADO")
    check(not login_ok("authelia", ident=MAIL["authelia"]), "authelia: login pelo e-mail também recusado")
    check(not login_ok("authelia", pw="senha-errada"), "(controle) senha errada continua recusada")
    # sessão antiga e OIDC
    code, st, loc = old.code("app", "openid profile", "https://app.example.test/cb")
    check(code is None, f"sessão aberta ANTES da proteção não obtém código OIDC (refresh_interval: always revalida o usuário) [status {st}]",
          "sessão antiga AINDA obtém código OIDC — a proteção só vale para novas sessões")
    s = flow("authelia", PW["authelia"], "app", "openid profile", "https://app.example.test/cb")
    check(s is None, "conta técnica: nenhum token OIDC novo (login recusado, sem sessão)")
    # humanos
    a = flow("alice", PW["alice"], "app", "openid profile email groups", "https://app.example.test/cb")
    b = flow("bob", PW["bob"], "app", "openid profile email groups", "https://app.example.test/cb")
    check(a and b, "alice e bob: login + OIDC funcionam")
    check(a["id"]["sub"] == os.environ.get("PREV_SUB_ALICE"), "sub da alice igual ao do filtro anterior (a proteção não afeta o sub)")
    check(a["userinfo"].get("groups") == ["home-admin"] and b["userinfo"].get("groups") == ["home-user"], "claim groups intacto: alice=[home-admin], bob=[home-user]")
    check(login_ok("alice", ident="alice@example.test"), "login de humano pelo e-mail continua funcionando")
    # grupos
    check(not login_ok("carol"), "carol em gateway-disabled continua bloqueada")
    remove("carol", "gateway-disabled")
    check(login_ok("carol"), "carol fora de gateway-disabled autentica (home-user)")
    add("carol", "gateway-disabled")
    check(not login_ok("carol"), "e bloqueada de novo ao voltar para gateway-disabled")
    # bind do Authelia: toda a busca de usuário acima usa o bind de serviço; a troca de senha usa Password Modify com ele
    new_pw = "Lab-alice-Senha-NOVA-2"
    p = Portal()
    check(p.login("alice", PW["alice"]) == 200, "alice: sessão para a troca de senha")
    st, _, _ = p.req("POST", "/api/user/session/elevation")
    code = None
    if st < 300:
        txt = open("/authelia-data/notification.txt").read()
        m = re.findall(r"(?m)^([A-Z0-9]{8})\r?$", txt)
        code = m[-1] if m else None
    st2, _, _ = p.req("PUT", "/api/user/session/elevation", {"otc": code}) if code else (0, 0, 0)
    st3, _, raw = p.req("POST", "/api/change-password", {"username": "alice", "old_password": PW["alice"], "new_password": new_pw})
    check(st3 == 200, f"troca de senha pelo Authelia (Password Modify com a conta de serviço) [HTTP {st3}]", f"troca de senha falhou: elevação {st}/{st2}, change {st3} {raw[:120]!r}")
    check(login_ok("alice", pw=new_pw) and not login_ok("alice"), "alice autentica com a senha nova e a antiga deixa de valer")


def drift():
    print("== D. manutenção: o que acontece se a associação se perder")
    remove("authelia", "service-accounts")
    r = login_ok("authelia")
    say("INFO", f"conta técnica retirada do grupo: {'volta a autenticar no portal (DERIVA — detectar por verificação periódica)' if r else 'continua bloqueada'}")
    check(r, "confirmado: a proteção depende 100% da associação ao grupo")
    add("authelia", "service-accounts")
    check(not login_ok("authelia"), "recolocada no grupo, volta a ser bloqueada (efeito imediato, sem reiniciar o Authelia)")


def unlink():
    remove("gateway-api", "service-accounts")


def extra():
    add("bob", "service-accounts")


def clean():
    remove("bob", "service-accounts")


if __name__ == "__main__":
    {"bootstrap": bootstrap, "baseline": baseline, "failopen": failopen, "protect": protect, "drift": drift, "unlink": unlink, "extra": extra, "clean": clean}[sys.argv[1]]()
    print(f"RESULTADO fase {sys.argv[1]}: {'PASS' if idc.FAIL == 0 else str(idc.FAIL) + ' FAIL'}")
    sys.exit(1 if idc.FAIL else 0)
