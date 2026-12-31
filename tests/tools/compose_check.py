"""Verifica o compose renderizado (docker compose config --format json) no modo preparação.

Uso: python compose_check.py rendered.json                (render normal: o LLDAP NÃO pode aparecer)
     python compose_check.py rendered.json --expect-lldap (render com --profile lldap, T09.3.6)
     python compose_check.py rendered.json --expect-lldap-cutover
                                    (render com -f compose.lldap.yml --profile lldap, T09.3.7: Authelia no LDAP)
     --expect-redis                 (render com -f compose.redis.yml, T10.2: sessões do Authelia no Redis; combina com os demais)

Regras:
  - Redis (T10.2) só com compose.redis.yml: sem portas, sem persistência, senha só por arquivo, somente leitura, sem capabilities além
    das de trocar de usuário, e o Authelia espera por ele saudável;
  - LLDAP (T09.3.6) só no perfil "lldap": ausente do render normal (o deploy não o sobe); no render do perfil, sem
    portas, restart unless-stopped, healthcheck do próprio LLDAP, config versionada somente leitura, segredos só por
    arquivo (*_FILE em /secrets, montado somente leitura; nenhum segredo em variável), dados em .../data/lldap,
    cap_drop ALL e no-new-privileges;
  - Caddy em network_mode host com portas 18080/18443, admin 2020 e bind restrito a 127.0.0.1;
  - Authelia publicado somente em 127.0.0.1:19091;
  - nenhuma porta de produção (80, 443, 9091) publicada;
  - nenhum caminho da Blue (/opt/caddy, /home/diego/containers/authelia) montado (desde a T07.4, nem somente
    leitura); a raiz pública da CA vem de <GATEWAY_ROOT>/shared/public-certs, montada somente leitura em
    /config/public-certs;
  - todas as montagens bind com create_host_path=false;
  - imagens fixadas por digest.
"""
import json
import sys

BLUE_PATHS = ("/opt/caddy", "/home/diego/containers/authelia")
PUBLIC_CERTS_TARGET = "/config/public-certs"
LLDAP_CONFIG = "/config/lldap_config.toml"
LLDAP_SECRET_FILES = {"LLDAP_KEY_SEED_FILE": "/secrets/KEY_SEED", "LLDAP_JWT_SECRET_FILE": "/secrets/JWT_SECRET",
                      "LLDAP_LDAP_USER_PASS_FILE": "/secrets/ADMIN_PASSWORD"}
LLDAP_PLAIN_SECRETS = ("LLDAP_KEY_SEED", "LLDAP_JWT_SECRET", "LLDAP_LDAP_USER_PASS")


def argval(flag, default):
    argv = sys.argv
    return argv[argv.index(flag) + 1] if flag in argv and argv.index(flag) + 1 < len(argv) else default


def check_lldap(svc, errors):
    def need(cond, msg):
        if not cond:
            errors.append(f"lldap: {msg}")

    env = svc.get("environment", {})
    # --lldap-container: o nome que os scripts de implantação usam (GREEN_LLDAP; só os laboratórios o trocam)
    expected_name = argval("--lldap-container", "accessgateway-lldap")
    need(svc.get("profiles") == ["lldap"], f"deve estar só no perfil 'lldap' (profiles={svc.get('profiles')})")
    need(svc.get("container_name") == expected_name, f"container_name={svc.get('container_name')!r}, esperado {expected_name!r}")
    need(svc.get("restart") == "unless-stopped", f"restart={svc.get('restart')!r}")
    need(not svc.get("ports"), f"não pode publicar portas: {svc.get('ports')}")
    need(svc.get("command") == ["run", "--config-file", LLDAP_CONFIG], f"command={svc.get('command')}")
    test = svc.get("healthcheck", {}).get("test", [])
    need(test[:3] == ["CMD", "/app/lldap", "healthcheck"] and LLDAP_CONFIG in test, f"healthcheck={test}")
    for k, v in LLDAP_SECRET_FILES.items():
        need(env.get(k) == v, f"{k}={env.get(k)!r}, esperado {v!r}")
    for k in LLDAP_PLAIN_SECRETS:
        need(k not in env, f"segredo em variável de ambiente: {k}")
    need(svc.get("cap_drop") == ["ALL"], f"cap_drop={svc.get('cap_drop')}")
    need(any(str(o).startswith("no-new-privileges") for o in svc.get("security_opt", [])), "sem no-new-privileges")
    mounts = {v.get("target"): v for v in svc.get("volumes", [])}
    need(mounts.get(LLDAP_CONFIG, {}).get("read_only") is True, "config sem montagem somente leitura")
    need(mounts.get("/secrets", {}).get("read_only") is True
         and mounts["/secrets"]["source"].replace("\\", "/").endswith("/secrets/lldap"), "segredos fora de .../secrets/lldap (ro)")
    need(not mounts.get("/data", {}).get("read_only")
         and mounts.get("/data", {}).get("source", "").replace("\\", "/").endswith("/data/lldap"), "dados fora de .../data/lldap (rw)")


def check_sessions(services, expected, errors):
    """T10.2: sem o overlay, nada de Redis; com ele, o Redis isolado e o Authelia apontando para ele."""
    def need(cond, msg):
        if not cond:
            errors.append(f"redis: {msg}")

    authelia, svc = services["authelia"], services.get("redis")
    env = authelia.get("environment", {})
    need("AUTHELIA_SESSION_REDIS_PASSWORD" not in env, "senha em variável de ambiente do Authelia")
    if not expected:
        need(svc is None and not any(k.startswith("AUTHELIA_SESSION_REDIS") for k in env), "presente no render sem compose.redis.yml")
        return
    if svc is None:
        errors.append("redis: ausente do render com compose.redis.yml")
        return
    need(env.get("AUTHELIA_SESSION_REDIS_HOST") == "redis" and env.get("AUTHELIA_SESSION_REDIS_PASSWORD_FILE") == "/secrets/REDIS_PASSWORD",
         "Authelia sem o endereço do Redis ou sem a senha por arquivo")
    need(authelia.get("depends_on", {}).get("redis", {}).get("condition") == "service_healthy", "o Authelia deve esperar o Redis saudável")
    need(not svc.get("ports") and svc.get("network_mode") != "host", f"não pode publicar portas: {svc.get('ports')}")
    need(svc.get("restart") == "unless-stopped", f"restart={svc.get('restart')!r}")
    need(svc.get("read_only") is True and svc.get("cap_drop") == ["ALL"], "deve ser somente leitura e com cap_drop ALL")
    need(sorted(svc.get("cap_add", [])) == ["CHOWN", "SETGID", "SETUID"], f"cap_add={svc.get('cap_add')}")
    need(any(str(o).startswith("no-new-privileges") for o in svc.get("security_opt", [])), "sem no-new-privileges")
    need(not svc.get("environment"), "não deve ter variáveis de ambiente")
    need("--save '' --appendonly no" in " ".join(svc.get("entrypoint") or []), "as sessões não podem ir para o disco")
    need("PONG" in " ".join(svc.get("healthcheck", {}).get("test", [])), "sem healthcheck autenticado")
    mounts = svc.get("volumes", [])
    need(len(mounts) == 1 and mounts[0].get("read_only") is True
         and mounts[0]["source"].replace("\\", "/").endswith("/secrets/authelia/REDIS_PASSWORD"), "só a senha pode ser montada, somente leitura")


def authelia_config_source(svc):
    mounts = [v for v in svc.get("volumes", []) if v.get("target") == "/config/configuration.yml"]
    return (mounts[0]["source"].replace("\\", "/"), mounts[0].get("read_only")) if len(mounts) == 1 else (None, None)


def check_authelia_backend(svc, cutover, errors):
    """Normal: configuration.yml (backend file), sem depender do LLDAP. Cutover (T09.3.7): configuration.ldap.yml,
    senha LDAP por arquivo e depends_on lldap saudável."""
    source, ro = authelia_config_source(svc)
    env = svc.get("environment", {})
    deps = svc.get("depends_on", {})
    if not ro:
        errors.append(f"authelia: configuração não montada uma única vez e somente leitura ({source})")
    if cutover:
        if not (source or "").endswith("/authelia/configuration.ldap.yml"):
            errors.append(f"authelia (cutover): configuração {source}, esperada authelia/configuration.ldap.yml")
        if env.get("AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD_FILE") != "/secrets/LDAP_PASSWORD":
            errors.append("authelia (cutover): senha LDAP deve vir de /secrets/LDAP_PASSWORD")
        if deps.get("lldap", {}).get("condition") != "service_healthy":
            errors.append(f"authelia (cutover): deve esperar o lldap saudável (depends_on={deps})")
    else:
        if not (source or "").endswith("/authelia/configuration.yml"):
            errors.append(f"authelia: configuração {source}; o deploy normal usa authelia/configuration.yml (backend file)")
        if "lldap" in deps or any(k.startswith("AUTHELIA_AUTHENTICATION_BACKEND_LDAP") for k in env):
            errors.append("authelia: o deploy normal não pode depender do LLDAP")
    if "AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD" in env:
        errors.append("authelia: senha LDAP em variável de ambiente")


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        config = json.load(f)
    services = config["services"]
    errors = []
    if "--lldap-only" in sys.argv[2:]:
        # Render do ambiente REAL (portas 80/443): só as regras do Authelia no LDAP e do LLDAP (authelia-backend.sh).
        if "lldap" in services:
            check_lldap(services["lldap"], errors)
        else:
            errors.append("lldap ausente do render (faltou --profile lldap)")
        check_authelia_backend(services["authelia"], True, errors)
        if errors:
            print("ERRO:\n  " + "\n  ".join(errors))
            return 1
        print("OK: Authelia no backend LDAP (configuration.ldap.yml ro, senha por arquivo, depende do lldap saudável); LLDAP sem portas")
        return 0
    cutover = "--expect-lldap-cutover" in sys.argv[2:]
    expect_lldap = cutover or "--expect-lldap" in sys.argv[2:]
    if expect_lldap:
        if "lldap" in services:
            check_lldap(services["lldap"], errors)
        else:
            errors.append("lldap ausente do render com --profile lldap")
    elif "lldap" in services:
        errors.append("lldap no render normal: o deploy o iniciaria (deve ficar só no perfil 'lldap')")
    check_authelia_backend(services["authelia"], cutover, errors)
    check_sessions(services, "--expect-redis" in sys.argv[2:], errors)

    caddy = services["caddy"]
    env = caddy.get("environment", {})
    if caddy.get("network_mode") != "host":
        errors.append("caddy deve usar network_mode host")
    expected_env = {"GATEWAY_HTTP_PORT": "18080", "GATEWAY_HTTPS_PORT": "18443", "GATEWAY_ADMIN_PORT": "2020",
                    "GATEWAY_DEFAULT_BIND": "default_bind 127.0.0.1", "GATEWAY_AUTHELIA_UPSTREAM": "127.0.0.1:19091"}
    for k, v in expected_env.items():
        if env.get(k) != v:
            errors.append(f"caddy {k}={env.get(k)!r}, esperado {v!r}")

    published = []
    public_certs = []
    for name, svc in services.items():
        if "@sha256:" not in svc.get("image", ""):
            errors.append(f"{name}: imagem não fixada por digest")
        for p in svc.get("ports", []):
            published.append((name, p.get("host_ip"), str(p.get("published")), p.get("target")))
        for v in svc.get("volumes", []):
            if v.get("type") != "bind":
                continue
            src = v["source"].replace("\\", "/")
            if not v.get("bind", {}).get("create_host_path") is False:
                errors.append(f"{name}: {src} sem create_host_path=false")
            if src.startswith(BLUE_PATHS):
                errors.append(f"{name}: caminho da Blue montado: {src} (read_only={v.get('read_only')})")
            if v.get("target") == PUBLIC_CERTS_TARGET:
                public_certs.append((src, v.get("read_only")))

    if len(public_certs) != 1 or not public_certs[0][0].endswith("/shared/public-certs") or not public_certs[0][1]:
        errors.append(f"raiz pública: esperada uma montagem .../shared/public-certs somente leitura em {PUBLIC_CERTS_TARGET}: {public_certs}")

    if published != [("authelia", "127.0.0.1", "19091", 9091)]:
        errors.append(f"portas publicadas inesperadas: {published}")

    if errors:
        print("ERRO:")
        for e in errors:
            print("  " + e)
        return 1
    print(f"OK: serviços {sorted(services)}; portas publicadas {published}; nenhuma montagem da Blue; public-certs ro")
    return 0


if __name__ == "__main__":
    sys.exit(main())
