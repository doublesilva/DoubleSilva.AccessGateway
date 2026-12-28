"""T09.3.9b.1 — Sondas do contrato de identidade contra LLDAP 0.6.3 e Authelia 4.39.28 REAIS, num laboratório descartável.

Fases (argumento): bootstrap | ldap | oidc.  Saída: linhas "[PASS]/[FAIL]/[INFO] ..." com evidências; só dados fictícios.
Variáveis: LLDAP_URL, AUTHELIA_URL, ADMIN_PW, CLIENT_SECRET.
"""
import base64, concurrent.futures as cf, http.client, json, os, sys, urllib.parse, urllib.request

LLDAP = os.environ.get("LLDAP_URL", "http://lldap:17170")
AUTH = os.environ.get("AUTHELIA_URL", "http://authelia:9091")
ADMIN_PW = os.environ.get("ADMIN_PW", "")
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "")
AUTH_HOST = "auth.example.test"
FAIL = 0


def say(kind, msg):
    global FAIL
    if kind == "FAIL":
        FAIL += 1
    print(f"[{kind}] {msg}", flush=True)


def check(cond, ok_msg, bad_msg=None):
    say("PASS" if cond else "FAIL", ok_msg if cond else (bad_msg or ok_msg))
    return bool(cond)


def post_json(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {"raw": e.read().decode(errors="replace")[:200]}


_token = None


def token():
    global _token
    if _token is None:
        _, r = post_json(f"{LLDAP}/auth/simple/login", {"username": "admin", "password": ADMIN_PW})
        _token = r["token"]
    return _token


def gql(query, variables=None):
    """→ (data, erros). Nunca levanta exceção para erro de negócio do GraphQL."""
    req = urllib.request.Request(f"{LLDAP}/api/graphql", data=json.dumps({"query": query, "variables": variables or {}}).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token()}"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            j = json.loads(r.read())
    except urllib.error.HTTPError as e:
        return None, [e.read().decode(errors="replace")[:200]]
    return j.get("data"), [e["message"] for e in j.get("errors", [])]


def lname(k):
    """Nome no LLDAP: só a-z A-Z 0-9 e hífen (sem sublinhado); o claim OIDC mantém o sublinhado."""
    return k.replace("_", "-")


def create_user(uid, email, display="Nome", extra=None):
    q = "mutation($u:CreateUserInput!){createUser(user:$u){id uuid}}"
    u = {"id": uid, "email": email, "displayName": display}
    if extra:
        u["attributes"] = [{"name": lname(k), "value": v if isinstance(v, list) else [v]} for k, v in extra.items()]
    return gql(q, {"u": u})


def set_attrs(uid, attrs, email=None):
    u = {"id": uid, "insertAttributes": [{"name": lname(k), "value": v if isinstance(v, list) else [v]} for k, v in attrs.items()]}
    if email:
        u["email"] = email
    return gql("mutation($u:UpdateUserInput!){updateUser(user:$u){ok}}", {"u": u})


def users_ids():
    d, _ = gql("{users{id}}")
    return sorted(u["id"] for u in d["users"])


def get_user(uid):
    d, e = gql("query($i:String!){user(userId:$i){id email displayName uuid creationDate groups{displayName} attributes{name value}}}", {"i": uid})
    return (d or {}).get("user"), e


# ----------------------------------------------------------------------------------------------- bootstrap
def bootstrap():
    d, _ = gql("{schema{userSchema{attributes{name attributeType isList isVisible isEditable isHardcoded}}}}")
    names = {a["name"]: a for a in d["schema"]["userSchema"]["attributes"]}
    say("INFO", "atributos NATIVOS de usuário no LLDAP 0.6.3: " + ", ".join(f"{n}({'hardcoded' if a['isHardcoded'] else 'custom'})" for n, a in sorted(names.items())))
    for name, lst in (("cpf", False), ("phone", False), ("roles-saldo360", True), ("roles-homeautomation", True)):
        d, e = gql("mutation($n:String!,$l:Boolean!){addUserAttribute(name:$n,attributeType:STRING,isList:$l,isVisible:true,isEditable:false){ok}}", {"n": name, "l": lst})
        check(not e, f"atributo personalizado '{name}' (STRING{', lista' if lst else ''}) criado no esquema" , f"criar atributo {name}: {e}")
    for g in ("home-admin", "home-user", "gateway-disabled", "saldo360-admin"):
        d, e = gql("mutation($n:String!){createGroup(name:$n){id}}", {"n": g})
        check(not e, f"grupo {g} criado", f"grupo {g}: {e}")
    for uid, mail, name in (("authelia", "authelia-service@example.test", "Authelia svc"), ("alice", "alice@example.test", "Alice Souza"),
                            ("bob", "bob@example.test", "Bob Lima"), ("carol", "carol@example.test", "Carol Dias")):
        d, e = create_user(uid, mail, name)
        check(not e, f"usuário {uid} criado (uuid {((d or {}).get('createUser') or {}).get('uuid', '?')[:8]}…)", f"{uid}: {e}")
    gid = lambda n: next(g["id"] for g in gql("{groups{id displayName}}")[0]["groups"] if g["displayName"] == n)
    for u, g in (("authelia", "lldap_password_manager"), ("alice", "home-admin"), ("bob", "home-user"), ("carol", "home-user")):
        gql("mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}", {"u": u, "g": gid(g)})
    set_attrs("alice", {"cpf": "11144477735", "phone": "+5551999990001", "roles_saldo360": ["admin", "viewer"], "roles_homeautomation": ["operator"]})
    set_attrs("bob", {"cpf": "52998224725", "phone": "+5551999990002", "roles_saldo360": ["viewer"]})


# ----------------------------------------------------------------------------------------------- ldap (LLDAP isolado)
def ldap_phase():
    print("== LLDAP: unicidade, normalização, renomeação")
    # username/e-mail duplicados
    d, e = create_user("alice", "outro@example.test")
    check(e, f"username duplicado recusado ({e[0][:70] if e else ''})", "username duplicado ACEITO")
    d, e = create_user("alice2", "alice@example.test")
    check(e, f"e-mail duplicado recusado pelo LLDAP ({e[0][:70] if e else ''})", "e-mail duplicado ACEITO pelo LLDAP (sem unicidade nativa)")
    d, e = create_user("ALICE", "alice-upper@example.test")
    say("INFO", "username 'ALICE' vs 'alice': " + ("recusado: " + e[0][:70] if e else f"ACEITO (ids no diretório: {users_ids()}) → a normalização para minúsculas é responsabilidade do AccessGateway"))
    d, e = create_user("Mixed.Case", "Mixed.Case@Example.TEST")
    u, _ = get_user("Mixed.Case") if not e else (None, None)
    say("INFO", f"id/e-mail com maiúsculas: id e e-mail guardados como '{u['id']}' / '{u['email']}'" if u else f"recusado: {e}")
    d, e = create_user("espaco x", "espaco@example.test")
    say("INFO", "username com espaço: " + ("recusado: " + e[0][:60] if e else "ACEITO"))
    d, e = create_user("joão", "joao@example.test")
    say("INFO", "username com acento: " + ("recusado: " + e[0][:60] if e else "ACEITO"))
    # CPF duplicado: atributo personalizado sem índice único
    d, e = create_user("dup-cpf", "dupcpf@example.test", extra={"cpf": "11144477735"})
    check(not e, "CPF duplicado ACEITO pelo LLDAP (atributo personalizado não tem índice único) → unicidade tem de ser garantida fora do LLDAP",
          f"inesperado: LLDAP recusou o CPF duplicado ({e}) — rever a conclusão")
    # concorrência
    def mk(i, kind):
        if kind == "id":
            return create_user("race-same", f"race{i}@example.test")
        if kind == "email":
            return create_user(f"race-e{i}", "race-mail@example.test")
        return create_user(f"race-c{i}", f"race-c{i}@example.test", extra={"cpf": "00000000191"})
    for kind in ("id", "email", "cpf"):
        with cf.ThreadPoolExecutor(16) as ex:
            res = list(ex.map(lambda i: mk(i, kind), range(16)))
        ok = sum(1 for d, e in res if not e)
        say("INFO", f"concorrência (16 criações simultâneas com o mesmo {kind}): {ok} aceitas")
        if kind == "id":
            check(ok == 1, "mesmo username sob concorrência: exatamente 1 vence (unicidade garantida pelo LLDAP)")
        elif kind == "email":
            check(ok == 1, "mesmo e-mail sob concorrência: exatamente 1 vence", f"mesmo e-mail sob concorrência: {ok} aceitas → NÃO é único no LLDAP")
        else:
            check(ok > 1, f"mesmo CPF sob concorrência: {ok} aceitas (comprova: sem unicidade nativa; exige tabela/índice único externo)", "CPF único?")
    # validação de tipo/valores do atributo personalizado
    d, e = set_attrs("bob", {"cpf": ["a", "b"]})
    say("INFO", "atributo cpf (não-lista) com 2 valores: " + ("recusado: " + e[0][:70] if e else "ACEITO"))
    d, e = set_attrs("bob", {"cpf": "abc-não-é-cpf"})
    check(not e, "o LLDAP não valida o formato do CPF (aceita texto livre) → validação (dígitos verificadores) é do AccessGateway")
    set_attrs("bob", {"cpf": "52998224725"})
    # renomear username
    d, e = gql("mutation($u:UpdateUserInput!){updateUser(user:$u){ok}}", {"u": {"id": "carol", "email": "carol2@example.test", "displayName": "Carol D."}})
    check(not e, "edição de e-mail e nome de exibição é possível (updateUser)")
    d, e = gql("mutation($u:UpdateUserInput!){updateUser(user:$u){ok}}", {"u": {"id": "carol", "newId": "carol-nova"}})
    check(e, f"NÃO existe renomeação de username no LLDAP (updateUser não aceita novo id: {e[0][:80] if e else ''})", "renomeação aceita?!")
    u, _ = get_user("alice")
    say("INFO", f"uuid do LLDAP é estável e independente de username/e-mail: alice.uuid={u['uuid']}")
    # visibilidade LDAP dos atributos personalizados
    say("INFO", "atributos de alice no LLDAP (GraphQL): " + json.dumps({a["name"]: a["value"] for a in u["attributes"] if a["name"] in ("cpf", "phone", "roles-saldo360", "roles-homeautomation")}, ensure_ascii=False))
    for gname in ("saldo360:admin", "saldo360.admin", "App Saldo 360", "saldo360-admin"):
        d, e = gql("mutation($n:String!){createGroup(name:$n){id}}", {"n": gname})
        say("INFO", f"grupo '{gname}': " + ("recusado: " + e[0][:60] if e else "aceito"))
    d, e = create_user("mixed2", "MIXED.case@EXAMPLE.test")
    d2, e2 = create_user("mixed3", "mixed.case@example.test")
    say("INFO", "e-mail duplicado só na caixa (MIXED.case@EXAMPLE.test x mixed.case@example.test): " + ("recusado → a unicidade do e-mail é case-insensitive" if e2 else "ACEITO → normalizar para minúsculas antes de gravar"))
    # remoção/desativação
    d, e = gql("mutation{deleteUser(userId:\"race-same\"){ok}}")
    say("INFO", "limpeza de usuários de teste: " + ("ok" if not e else str(e)))


# ----------------------------------------------------------------------------------------------- oidc
class Portal:
    def __init__(self):
        self.cookie = None

    def req(self, method, path, body=None, headers=None, form=None):
        c = http.client.HTTPConnection(AUTH.split("//")[1].split(":")[0], int(AUTH.rsplit(":", 1)[1]), timeout=20)
        h = {"Host": AUTH_HOST, "X-Forwarded-Proto": "https", "X-Forwarded-Host": AUTH_HOST, "X-Forwarded-For": "192.0.2.10", **(headers or {})}
        data = None
        if body is not None:
            data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
        if form is not None:
            data = urllib.parse.urlencode(form).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
        if self.cookie and "Cookie" not in h:
            h["Cookie"] = self.cookie
        c.request(method, path, data, h)
        r = c.getresponse()
        raw = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie" and "authelia_session=" in v:
                self.cookie = v.split(";")[0]
        return r.status, dict(r.getheaders()), raw

    def login(self, user, pw):
        self.cookie = None
        st, _, _ = self.req("POST", "/api/firstfactor", {"username": user, "password": pw, "keepMeLoggedIn": False})
        return st

    def code(self, client, scope, redirect):
        q = urllib.parse.urlencode({"client_id": client, "redirect_uri": redirect, "response_type": "code", "scope": scope, "state": "s123456789", "nonce": "n123456789"})
        st, h, _ = self.req("GET", f"/api/oidc/authorization?{q}")
        loc = h.get("Location", "")
        if "code=" not in loc:
            return None, st, loc
        return urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0], st, loc

    def tokens(self, client, code, redirect):
        st, _, raw = Portal().req("POST", "/api/oidc/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": redirect,
                                                               "client_id": client, "client_secret": CLIENT_SECRET})
        return st, json.loads(raw or b"{}")

    def userinfo(self, access):
        st, _, raw = Portal().req("GET", "/api/oidc/userinfo", headers={"Authorization": f"Bearer {access}", "Cookie": ""})
        return st, json.loads(raw or b"{}")


def jwt(t):
    p = t.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def flow(user, pw, client, scope, redirect):
    p = Portal()
    if p.login(user, pw) != 200:
        return None
    code, st, loc = p.code(client, scope, redirect)
    if not code:
        return {"error": loc[:160], "status": st}
    st, tk = p.tokens(client, code, redirect)
    out = {"token_status": st, "id": jwt(tk["id_token"]) if "id_token" in tk else None}
    if "access_token" in tk:
        out["userinfo"] = p.userinfo(tk["access_token"])[1]
        out["access_is_jwt"] = tk["access_token"].count(".") == 2
    return out


def show(title, d):
    say("INFO", f"{title}: " + json.dumps(d, ensure_ascii=False, sort_keys=True))


def oidc_phase():
    pw = lambda u: f"Lab-{u}-Senha-1"
    full = "openid profile email groups phone cpf roles_saldo360 roles_homeautomation"
    print("== OIDC: alice no client app-completa (claims_policy completa; scopes máximos)")
    a = flow("alice", pw("alice"), "app-completa", full, "https://app.example.test/cb")
    check(a and a.get("id"), "login + autorização + troca de código + token", f"fluxo falhou: {a}")
    if not (a and a.get("id")):
        return
    idc, ui = a["id"], a["userinfo"]
    show("ID Token (claims)", {k: v for k, v in idc.items() if k not in ("iat", "exp", "rat", "auth_time", "jti", "at_hash", "nonce")})
    show("UserInfo", ui)
    check(len(idc.get("sub", "")) == 36, f"sub = UUID opaco do Authelia ({idc['sub'][:8]}…), distinto do uuid do LLDAP")
    u, _ = get_user("alice")
    check(idc["sub"] != u["uuid"], "sub do Authelia ≠ uuid do LLDAP (são identificadores diferentes; o sub é chaveado por username)")
    for c in ("name", "preferred_username", "email", "email_verified", "groups", "phone_number", "cpf", "roles_saldo360", "roles_homeautomation"):
        where = [w for w, d in (("id_token", idc), ("userinfo", ui)) if c in d]
        say("INFO", f"claim {c}: presente em {where or 'NENHUM'}" + (f" = {(idc.get(c) if c in idc else ui.get(c))!r}" if where else ""))
    # app-minima: sem cpf nem escopos de outras apps
    print("== OIDC: alice no client app-minima (sem CPF; roles só do próprio app, claims_policy so_userinfo)")
    m = flow("alice", pw("alice"), "app-minima", "openid profile email roles_saldo360", "https://min.example.test/cb")
    show("ID Token app-minima", {k: v for k, v in m["id"].items() if k not in ("iat", "exp", "rat", "auth_time", "jti", "at_hash", "nonce")})
    show("UserInfo app-minima", m["userinfo"])
    check(m["id"]["sub"] == idc["sub"], "sub igual em clients diferentes (sem sector_identifier: um sub por usuário)")
    check("cpf" not in m["id"] and "cpf" not in m["userinfo"], "CPF NÃO aparece para o client sem o escopo cpf")
    check("roles_homeautomation" not in m["userinfo"] and "roles_homeautomation" not in m["id"], "roles de outra aplicação NÃO aparecem sem o escopo")
    bad = flow("alice", pw("alice"), "app-minima", "openid cpf", "https://min.example.test/cb")
    say("INFO", f"app-minima pedindo o escopo cpf (não permitido): {bad}")
    check(bad and ("error" in bad or "cpf" not in (bad.get("userinfo") or {})), "escopo não autorizado para o client não entrega CPF")
    # e-mail verificado / telefone
    print("== OIDC: efeito de edições no LLDAP sobre o sub")
    sub0 = idc["sub"]
    set_attrs("alice", {"cpf": "11144477735"}, email="alice.novo@example.test")
    n = flow("alice", pw("alice"), "app-completa", full, "https://app.example.test/cb")
    check(n["id"]["sub"] == sub0, "trocar o e-mail NÃO muda o sub")
    check(n["id"].get("email") == "alice.novo@example.test", "o claim email reflete o novo e-mail no próximo login")
    ok_login = Portal().login("alice.novo@example.test", pw("alice")) == 200
    say("INFO", f"login com o NOVO e-mail (users_filter aceita uid ou mail): {'aceito' if ok_login else 'recusado'}")
    ok_old = Portal().login("alice@example.test", pw("alice")) == 200
    check(not ok_old, "o e-mail antigo deixa de logar")
    # papéis por app: edição reflete
    set_attrs("alice", {"roles_saldo360": ["viewer"]})
    n2 = flow("alice", pw("alice"), "app-minima", "openid roles_saldo360", "https://min.example.test/cb")
    check(n2["userinfo"].get("roles_saldo360") == ["viewer"], "revogar um role (atributo de lista) vale no próximo login/userinfo", f"roles após revogar: {n2['userinfo']}")
    # grupos
    print("== OIDC: grupos, desativação e conta técnica")
    b = flow("bob", pw("bob"), "app-completa", full, "https://app.example.test/cb")
    show("bob (home-user): groups/roles", {"groups": b["userinfo"].get("groups"), "roles_saldo360": b["userinfo"].get("roles_saldo360"), "roles_homeautomation": b["userinfo"].get("roles_homeautomation")})
    check(b["id"]["sub"] != sub0, "usuários diferentes têm subs diferentes")
    print(f"SUB_BOB={b['id']['sub']}")
    say("INFO", f"access token é JWT? {a['access_is_jwt']} (se False, o token é opaco: roles só pelo UserInfo/introspecção, nunca lidos do access token)")
    gid = next(g["id"] for g in gql("{groups{id displayName}}")[0]["groups"] if g["displayName"] == "gateway-disabled")
    gql("mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}", {"u": "bob", "g": gid})
    check(Portal().login("bob", pw("bob")) != 200, "usuário no grupo gateway-disabled não autentica (desativação por grupo)")
    gql("mutation($u:String!,$g:Int!){removeUserFromGroup(userId:$u,groupId:$g){ok}}", {"u": "bob", "g": gid})
    check(Portal().login("bob", pw("bob")) == 200, "removido do grupo, volta a autenticar (sub preservado)")
    svc = Portal().login("authelia", os.environ.get("SERVICE_PW", ""))
    say("INFO", f"RISCO: a CONTA TÉCNICA 'authelia' consegue autenticar no portal? {'SIM — risco: restringir (grupo/filtro)' if svc == 200 else 'não'} (HTTP {svc})")
    if svc == 200:
        s = flow("authelia", os.environ.get("SERVICE_PW", ""), "app-completa", "openid profile", "https://app.example.test/cb")
        say("INFO", f"  e obtém token OIDC (sub {((s or {}).get('id') or {}).get('sub', '?')[:8]}…) — o users_filter atual não distingue conta técnica de humana")


def recreate_phase():
    d, e = gql('mutation{deleteUser(userId:"bob"){ok}}')
    check(not e, "bob removido do LLDAP")
    d, e = create_user("bob", "bob.outra.pessoa@example.test", "Outra Pessoa")
    check(not e, "outra pessoa criada com o MESMO username bob")


def reuse_phase():
    prev = os.environ["PREV_SUB"]
    r = flow("bob", "Lab-bob-Senha-2", "app-minima", "openid profile email", "https://min.example.test/cb")
    show("novo 'bob' (outra pessoa)", {"sub": r["id"]["sub"], "email": r["userinfo"].get("email")})
    check(r["id"]["sub"] == prev, "REUSO DE USERNAME: a outra pessoa herda o MESMO sub do bob removido (o Authelia chaveia o sub por username e não apaga o registro) → username nunca pode ser reutilizado",
          "o sub mudou ao recriar o username (rever a conclusão)")


if __name__ == "__main__":
    {"bootstrap": bootstrap, "ldap": ldap_phase, "oidc": oidc_phase, "recreate": recreate_phase, "reuse": reuse_phase}[sys.argv[1]]()
    print(f"RESULTADO fase {sys.argv[1]}: {'PASS' if FAIL == 0 else str(FAIL) + ' FAIL'}")
    sys.exit(1 if FAIL else 0)
