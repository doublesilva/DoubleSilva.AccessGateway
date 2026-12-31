"""T10.2 — "Esqueci a senha" com o Authelia e o LLDAP reais do laboratório. Fases: bootstrap | off | on | expired | smtpdown.
Só dados fictícios. Reaproveita o cliente do LLDAP e do portal de tests/identity-contract."""
import email, email.policy, glob, importlib.util, itertools, json, re, sys, time

spec = importlib.util.spec_from_file_location("idc", "/t/identity-contract/probe.py")
idc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(idc)
idc.AUTH_HOST = "auth.home.doublesilva.com"
say, check, gql, Portal = idc.say, idc.check, idc.gql, idc.Portal

IPS = (f"198.51.{int(time.time()) % 250}.{n}" for n in itertools.count(1))  # um IP por pedido: o limite por IP é testado à parte
USERS = {  # usuário: grupos
    "alice": ["home-admin"], "bob": ["home-user"], "carol": ["home-user", "gateway-disabled"], "dave": ["home-user", "lldap_admin"], "erin": ["home-user"], "curta": ["home-user"],
    "tecnica": ["service-accounts"], "authelia": ["lldap_password_manager", "service-accounts"],
}


def mail_of(user):
    return f"{user}@example.test"


def pw_of(user):
    return f"Lab-{user}-Senha-1"


def mails(user):
    out = []
    for f in sorted(glob.glob("/mail/*.eml")):
        m = email.message_from_bytes(open(f, "rb").read(), policy=email.policy.default)
        if m["X-Lab-Rcpt"] == mail_of(user):
            out.append((m["Subject"], m.get_body(("plain",)).get_content()))
    return out


def start(ident, ip=None):
    return Portal().req("POST", "/api/reset-password/identity/start", {"username": ident}, {"X-Forwarded-For": ip or next(IPS)})


def wait_mail(user, before, secs=6):
    for _ in range(secs * 5):
        got = mails(user)
        if len(got) > before:
            return got[-1]
        time.sleep(0.2)
    return None


def ask(user, ident=None):
    """Pede o link e devolve (token do link, token de cancelamento)."""
    n = len(mails(user))
    finish.last = setpw.last = valid.last = "não enviado"
    st, _, _ = start(ident or user)
    m = wait_mail(user, n)
    ask.last = f"pedido HTTP {st}, e-mail {m[0] if m else 'não chegou'!r}"
    if st != 200 or not m:
        return None, None
    link = re.search(r"https://auth\.home\.doublesilva\.com/reset-password/step2\?token=([\w.\-]+)", m[1])
    revoke = re.search(r"https://auth\.home\.doublesilva\.com/revoke/reset-password\?token=([\w.\-]+)", m[1])
    return link and link[1], revoke and revoke[1]


def finish(token):
    p = Portal()
    st, _, raw = p.req("POST", "/api/reset-password/identity/finish", {"token": token}, {"X-Forwarded-For": next(IPS)})
    finish.last = f"HTTP {st} {raw[:90].decode(errors='replace')!r}"
    return p, st == 200 and b'"OK"' in raw


def valid(user, pw):
    """Confere a senha direto no LLDAP: três erros no portal bloqueariam o usuário e falseariam os testes seguintes."""
    valid.last = f"LLDAP HTTP {idc.post_json(f'{idc.LLDAP}/auth/simple/login', {'username': user, 'password': pw})[0]}"
    return valid.last.endswith(" 200")


def setpw(p, user, pw):
    """Envia a senha nova. Quem decide é o LLDAP aceitá-la, não a resposta HTTP (guardada em setpw.last)."""
    st, _, raw = p.req("POST", "/api/reset-password", {"password": pw})
    setpw.last = f"HTTP {st} {raw[:90].decode(errors='replace')!r}"
    return valid(user, pw)


def login(user, pw):
    p = Portal()
    return p if p.login(user, pw) == 200 else None


def authz(p, host):
    st, _, _ = p.req("GET", "/api/authz/forward-auth", headers={"X-Forwarded-Method": "GET", "X-Forwarded-Host": host, "X-Forwarded-Uri": "/"})
    return st


def elevate(p, user):
    """Confirma a identidade com o código enviado por e-mail, exigido na troca de senha."""
    n = len(mails(user))
    p.req("POST", "/api/user/session/elevation")
    m = wait_mail(user, n)
    code = m and re.search(r"(?m)^\s*([A-Z0-9]{8})\s*$", m[1])
    return bool(code) and p.req("PUT", "/api/user/session/elevation", {"otc": code[1]})[0] == 200


def change(p, user, old, new):
    return p.req("POST", "/api/change-password", {"username": user, "old_password": old, "new_password": new})[0]


def portal_flag():
    m = re.search(rb'data-resetpassword="(\w+)"', Portal().req("GET", "/")[2])
    return m and m[1].decode()


def bootstrap():
    for g in ("home-admin", "home-user", "gateway-disabled", "service-accounts"):
        gql("mutation($n:String!){createGroup(name:$n){id}}", {"n": g})
    ids = {g["displayName"]: g["id"] for g in gql("{groups{id displayName}}")[0]["groups"]}
    for user, groups in USERS.items():
        _, e = idc.create_user(user, mail_of(user), user.title())
        errs = list(e) + [x for g in groups for x in gql("mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}", {"u": user, "g": ids[g]})[1]]
        check(not errs, f"usuário {user} criado em {groups}", f"{user}: {errs}")


def off():
    print("== Desligado (configuração anterior)")
    check(portal_flag() == "false", "a tela de login não oferece a redefinição")
    n = len(mails("bob"))
    st, _, _ = start("bob")
    time.sleep(1)
    check(st != 200 and len(mails("bob")) == n, f"o pedido é recusado [HTTP {st}] e nenhum e-mail sai")
    check(login("bob", pw_of("bob")), "o login continua normal")


def on():
    print("== Ligado: caminho normal")
    check(portal_flag() == "true", "a tela de login oferece a redefinição")
    old = login("bob", pw_of("bob"))
    check(old and authz(old, "panel.home.doublesilva.com") == 200, "bob tem uma sessão aberta antes da redefinição")
    tok, _ = ask("bob")
    if not check(tok, "o link chega ao e-mail cadastrado, por SMTP com TLS"):
        return
    p, ok = finish(tok)
    check(ok, "o link abre em outro navegador")
    n = len(mails("bob"))
    check(setpw(p, "bob", "Lab-bob-Nova-2"), f"a senha nova é gravada no LLDAP [{setpw.last}]")
    check(login("bob", "Lab-bob-Nova-2") and not login("bob", pw_of("bob")), "no portal, só a senha nova entra")
    aviso = wait_mail("bob", n)
    check(aviso, f"o usuário recebe o aviso de senha alterada: {aviso and aviso[0]!r}")
    st = authz(old, "panel.home.doublesilva.com")
    say("INFO", f"sessão aberta antes da redefinição: {'CONTINUA válida' if st == 200 else 'encerrada'} [HTTP {st}]")

    print("== Links usados, cancelados e adulterados")
    check(not finish(tok)[1], "o link já usado é recusado")
    check(not setpw(p, "bob", "Lab-bob-Outra-3"), f"a mesma etapa não troca a senha duas vezes [{setpw.last}]")
    check(not setpw(Portal(), "bob", "Lab-bob-Outra-4") and valid("bob", "Lab-bob-Nova-2"), f"sem link, a troca é recusada e a senha atual vale [{setpw.last}]")
    tok, rev = ask("bob")
    st, _, raw = Portal().req("DELETE", "/api/reset-password", {"token": rev}, {"X-Forwarded-For": next(IPS)}) if rev else (0, 0, b"")
    check(st == 200 and b'"OK"' in raw, f"o link de cancelamento do e-mail funciona [HTTP {st}]")
    check(tok and not finish(tok)[1], "o link cancelado é recusado")
    a, _ = ask("bob")
    b, _ = ask("bob")
    check(a and not finish(a[:-3] + ("AAA" if a[-3:] != "AAA" else "BBB"))[1], "o link adulterado é recusado")
    p, ok = finish(b)
    check(ok and setpw(p, "bob", "Lab-bob-Nova-3"), "com dois pedidos, o segundo link funciona")
    say("INFO", f"o primeiro link, ainda no prazo, depois de usar o segundo: {'CONTINUA válido' if finish(a)[1] else 'recusado'}")

    print("== Quem não pode redefinir")
    ref = start("bob")
    for user, motivo in (("nao-existe", "usuário inexistente"), ("carol", "conta desativada"), ("tecnica", "conta técnica"), ("authelia", "conta de serviço do Authelia")):
        n = len(mails(user))
        st, _, raw = start(user)
        time.sleep(2)
        check(len(mails(user)) == n, f"{motivo}: nenhum e-mail sai")
        check((st, raw) == (ref[0], ref[2]), f"{motivo}: resposta idêntica à de um usuário válido [HTTP {st}]", f"{motivo}: resposta diferente: {st} {raw!r} x {ref[0]} {ref[2]!r}")
    tok, _ = ask("dave")
    p, ok = finish(tok) if tok else (None, False)
    check(ok and not setpw(p, "dave", "Lab-dave-Nova-2"), f"administrador do LLDAP: o link chega, mas a troca é recusada [{setpw.last}]")
    check(login("dave", pw_of("dave")), "administrador do LLDAP: a senha atual continua valendo")

    print("== Alcance e política")
    tok, _ = ask("alice", mail_of("alice"))
    check(tok, "o pedido também aceita o e-mail no lugar do usuário")
    p, ok = finish(tok) if tok else (None, False)
    check(ok and setpw(p, "alice", "Lab-alice-Nova-2"), "home-admin redefine a senha")
    s = login("alice", "Lab-alice-Nova-2")
    say("INFO", f"home-admin só com a senha redefinida, sem segundo fator, no admin.home: HTTP {authz(s, 'admin.home.doublesilva.com') if s else 'sem login'}")

    print("== Tamanho mínimo da senha (12)")
    st, _, raw = Portal().req("GET", "/api/configuration/password-policy")
    pol = json.loads(raw).get("data", {}) if st == 200 else {}
    check(pol.get("mode") == "standard" and pol.get("min_length") == 12, f"o Authelia informa à tela o mínimo de 12: {pol}")
    tok, _ = ask("bob")
    p, ok = finish(tok) if tok else (None, False)
    for ruim, nome in (("a", "1 caractere"), ("abcdefghijk", "11 caracteres")):
        check(ok and not setpw(p, "bob", ruim) and valid("bob", "Lab-bob-Nova-3"), f"link: senha de {nome} recusada e a atual vale [{setpw.last}]")
    check(ok and setpw(p, "bob", "abcdefghijkl"), f"link: depois das recusas, o mesmo link ainda aceita 12 letras minúsculas [{setpw.last}]")
    p = login("bob", "abcdefghijkl")
    check(p and elevate(p, "bob"), "troca de senha: o código de confirmação chega por e-mail e é aceito")
    st = change(p, "bob", "abcdefghijkl", "abcdefghijk") if p else 0
    check(st not in (0, 200) and not valid("bob", "abcdefghijk") and valid("bob", "abcdefghijkl"), f"troca de senha: 11 caracteres recusados e a atual vale [HTTP {st}]")
    st = change(p, "bob", "abcdefghijkl", "Lab-bob-Nova-5") if p else 0
    check(st == 200 and valid("bob", "Lab-bob-Nova-5"), f"troca de senha: senha com mais de 12 aceita [HTTP {st}]")
    # O Authelia mede o tamanho em bytes: letra acentuada conta como duas. Limitação dele, registrada em docs/T10.2-esqueci-a-senha.md.
    tok, _ = ask("bob")
    p, ok = finish(tok) if tok else (None, False)
    say("INFO", f"senha de 6 letras acentuadas (12 bytes): {('ACEITA' if setpw(p, 'bob', 'çãéíõú') else 'recusada') + f' [{setpw.last}]' if ok else 'não testada: link falhou'}")
    check(login("curta", "curta-12"), "quem já tem senha curta continua entrando")

    print("== Quem errou a senha várias vezes antes de pedir o link")
    for _ in range(4):
        login("erin", "senha-errada")
    check(not login("erin", pw_of("erin")), "erros seguidos bloqueiam o login até com a senha certa")
    tok, _ = ask("erin")
    p, ok = finish(tok) if tok else (None, False)
    check(ok and setpw(p, "erin", "Lab-erin-Nova-2"), "o usuário bloqueado consegue redefinir a senha", f"o usuário bloqueado não redefiniu a senha: {ask.last}; link lido: {bool(tok)}; link {finish.last}; senha {setpw.last}; conferência {valid.last}")
    say("INFO", f"login logo depois da redefinição: {'liberado' if login('erin', 'Lab-erin-Nova-2') else 'ainda BLOQUEADO até o fim do prazo'}")

    print("== Limite de pedidos")
    codes = [start("nao-existe", "203.0.113.77")[0] for _ in range(8)]
    check(429 in codes, f"pedidos seguidos do mesmo IP são barrados: {codes}")
    check(start("nao-existe")[0] == 200, "outro IP não é afetado")
    check(login("alice", "Lab-alice-Nova-2"), "o limite não atinge o login")


def expired():
    print("== Link vencido (validade reduzida a 3 s só neste passo)")
    tok, _ = ask("alice")
    time.sleep(5)
    check(tok and not finish(tok)[1], "o link vencido é recusado")


def smtpdown():
    print("== SMTP fora do ar")
    n = len(mails("alice"))
    st, _, raw = start("alice")
    check(login("alice", "Lab-alice-Nova-2") and len(mails("alice")) == n, "o login continua normal")
    say("INFO", f"resposta ao pedido sem SMTP: HTTP {st} {raw[:100]!r}")


if __name__ == "__main__":
    globals()[sys.argv[1]]()
    print(f"RESULTADO {sys.argv[1]}: {'PASS' if idc.FAIL == 0 else str(idc.FAIL) + ' FAIL'}")
    sys.exit(1 if idc.FAIL else 0)
