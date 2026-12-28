#!/usr/bin/env bash
# T09.10.5 — Prepara a configuração operacional da API e do BFF do AccessGateway no Home Server (SEM iniciar nada):
#   - segredos individuais (senhas dos 4 papéis do PostgreSQL usados pela aplicação, segredo do cliente OIDC do BFF, chaves do CPF e da idempotência)
#   - api.env / bff.env (sem segredos) a partir de deploy/server/templates, com as URLs reais
#   - confiança TLS (CA do Caddy -> gateway-ca.pem) e validação da cadeia
#   - LOGIN somente para agw_api_ro, agw_api, agw_invite e agw_authz (agw_worker e agw_monitor permanecem NOLOGIN)
#   - material PREPARADO e não aplicado: cliente OIDC para o Authelia (+ digest) e site candidato do Caddy
# NÃO inicia API/BFF/worker, NÃO roda migrations, NÃO altera Authelia, LLDAP, Caddy, firewall nem outros projetos.
#
#   prepare-app-config.sh --check [--host H] [--authority URL]   valida entradas e mostra o plano (sem escrever)
#   sudo prepare-app-config.sh --apply  [--host H] [--authority URL]   prepara e valida (idempotente; nunca sobrescreve segredos)
#   sudo prepare-app-config.sh --rotate-bff-secret               novo segredo do cliente do BFF + novo digest (reaplicar no Authelia depois)
# Segredos dos contêineres: dono root, GRUPO 1654 (usuário não privilegiado "app" das imagens), modo 0640 e diretórios 0750 — não há como root:0600 ser lido
# por um processo não root. Segredos só do host (digest do Authelia): root:root 0600.
set -Eeuo pipefail
umask 077
[ "$(id -u)" != 0 ] || export PATH=/usr/sbin:/usr/bin:/sbin:/bin
MODE=${1:-}; shift || true
case "$MODE" in --check | --apply | --rotate-bff-secret) ;; *) echo "uso: prepare-app-config.sh --check | --apply | --rotate-bff-secret [--host H] [--authority URL]" >&2; exit 2 ;; esac
HOST=gateway.home.doublesilva.com; AUTHORITY=https://auth.home.doublesilva.com
while [ $# -gt 0 ]; do case "$1" in --host) HOST=$2; shift 2 ;; --authority) AUTHORITY=$2; shift 2 ;; *) echo "argumento inválido: $1" >&2; exit 2 ;; esac; done
[[ "$HOST" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { echo "host inválido" >&2; exit 2; }
[[ "$AUTHORITY" =~ ^https://[a-z0-9.-]+$ ]] || { echo "authority deve ser https://<host> sem caminho" >&2; exit 2; }
AUTH_HOST=${AUTHORITY#https://}

HERE="$(cd "$(dirname "$0")" && pwd)"
ETC=/etc/accessgateway; CONTAINER=accessgateway-postgres; NETWORK=accessgateway_app; APP_GID=1654; CA_SRC=/etc/accessgateway/ca/caddy-root.crt; LIVE_TLS=1
PG_IMAGE='postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24'
AUTHELIA_IMAGE='authelia/authelia@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54'   # 4.39.28 = produção
if [ "$(id -u)" != 0 ]; then   # só um processo NÃO root (laboratório) pode redirecionar
  ETC=${AGW_PREP_ETC:-$ETC}; CONTAINER=${AGW_DB_CONTAINER:-$CONTAINER}; NETWORK=${AGW_APP_NETWORK:-$NETWORK}; CA_SRC=${AGW_PREP_CA_SRC:-$CA_SRC}
  LIVE_TLS=${AGW_PREP_LIVE_TLS:-0}; PG_IMAGE=${AGW_PG_IMAGE:-$PG_IMAGE}; APP_GID=${AGW_PREP_GID:-$APP_GID}
fi
APP="$ETC/app"; SEC="$APP/secrets"; TLS="$APP/tls"
ROLES=(agw_api_ro:db-api-ro.pw agw_api:db-api.pw agw_invite:db-invite.pw agw_authz:db-authz.pw)
fail=0
ok() { printf '[ OK ] %s\n' "$1"; }
bad() { printf '[FALHA] %s\n' "$1"; fail=1; }
say() { printf '       %s\n' "$1"; }
op() { cygpath -m "$1" 2> /dev/null || printf '%s' "$1"; }   # openssl nativo no Windows (laboratório) precisa de caminho do Windows
NTFS=0; case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) NTFS=1 ;; esac
setmode() { chmod "$1" "${@:2}" 2> /dev/null || [ "$(id -u)" != 0 ]; }
own() { [ "$(id -u)" != 0 ] || chown "$1" "${@:2}"; }   # own <dono:grupo> arquivos...

for f in templates/api.env.template templates/bff.env.template caddy-accessgateway-app.caddy authelia-accessgateway-client.yml.example; do [ -f "$HERE/$f" ] && ok "arquivo presente: $f" || bad "arquivo ausente: $f"; done
command -v docker > /dev/null && command -v openssl > /dev/null && ok "docker e openssl disponíveis" || bad "docker/openssl ausentes"
docker image inspect "$PG_IMAGE" > /dev/null 2>&1 && ok "imagem do cliente PostgreSQL presente" || bad "imagem $PG_IMAGE ausente"
if [ "$MODE" != --check ]; then docker image inspect "$AUTHELIA_IMAGE" > /dev/null 2>&1 && ok "imagem do Authelia (CLI de digest) presente" || bad "imagem do Authelia ausente"; fi
[ "$(docker inspect -f '{{.State.Health.Status}}' "$CONTAINER" 2> /dev/null)" = healthy ] && ok "PostgreSQL $CONTAINER saudável" || bad "PostgreSQL $CONTAINER não está saudável (rode provision-postgres.sh antes)"
[ "$fail" = 0 ] || exit 1
if [ "$MODE" = --check ]; then
  say "plano (--apply): $SEC/{api,bff} (root:$APP_GID 0750) com db-*.pw x4, chaves do CPF/idempotência (API) e bff-client.secret (BFF); $APP/{api,bff}.env (0644, sem segredos);"
  say "$TLS/gateway-ca.pem (CA do Caddy validada); LOGIN em agw_api_ro, agw_api, agw_invite, agw_authz; $APP/authelia (cliente + digest, 0700) e $APP/caddy (candidato). Host: $HOST; issuer: $AUTHORITY."
  exit 0
fi
[ "$(id -u)" = 0 ] || [ -n "${AGW_PREP_ETC:-}" ] || { echo "execute com sudo" >&2; exit 1; }

mkd() { mkdir -p "$1"; setmode "$2" "$1"; own "${3:-root:root}" "$1"; }   # mkd dir modo dono:grupo
mkd "$APP" 0755; mkd "$SEC" 0700; mkd "$SEC/api" 0750 "root:$APP_GID"; mkd "$SEC/api/cpf-encryption" 0750 "root:$APP_GID"; mkd "$SEC/bff" 0750 "root:$APP_GID"
mkd "$TLS" 0755; mkd "$APP/authelia" 0700; mkd "$APP/caddy" 0755
ok "diretórios de configuração e segredos (api/bff separados)"

secret_file() { # caminho modo dono:grupo — escreve STDIN se o arquivo não existir; nunca sobrescreve
  if [ -s "$1" ]; then cat > /dev/null; return 1; fi   # esgota a entrada: sem SIGPIPE/bloqueio no gerador
  (umask 077; cat > "$1"); setmode "$2" "$1"; own "$3" "$1"; return 0
}
gen_hex() { openssl rand -hex 24; }
gen_b64() { openssl rand -base64 32; }
CG="root:$APP_GID"
for rp in "${ROLES[@]}"; do f="$SEC/api/${rp#*:}"; if gen_hex | secret_file "$f" 0640 "$CG"; then ok "senha gerada: ${f#"$ETC"/} (${rp%%:*})"; else ok "senha já existe (preservada): ${f#"$ETC"/}"; fi; done
KEY_ID="k$(date -u +%Y)a"
if [ -d "$SEC/api/cpf-encryption" ] && ls "$SEC/api/cpf-encryption"/*.key > /dev/null 2>&1; then KEY_ID=$(basename "$(ls "$SEC/api/cpf-encryption"/*.key | sort | tail -n 1)" .key); ok "chave de cifra do CPF já existe (preservada): $KEY_ID"
elif gen_b64 | secret_file "$SEC/api/cpf-encryption/$KEY_ID.key" 0640 "$CG"; then ok "chave de cifra do CPF gerada: $KEY_ID (32 bytes, base64)"; fi
if gen_b64 | secret_file "$SEC/api/cpf-hmac.key" 0640 "$CG"; then ok "chave HMAC de unicidade do CPF gerada"; else ok "chave HMAC do CPF já existe (preservada)"; fi
if gen_b64 | secret_file "$SEC/api/idempotency-hmac.key" 0640 "$CG"; then ok "chave HMAC da idempotência gerada (distinta da do CPF)"; else ok "chave da idempotência já existe (preservada)"; fi

# --- segredo do cliente OIDC do BFF + digest para o Authelia (sem imprimir; o digest nunca vai para argv) ---
new_bff_secret() {
  local out pw dg
  out=$(docker run --rm "$AUTHELIA_IMAGE" authelia crypto hash generate pbkdf2 --variant sha512 --random --random.length 64 --no-confirm 2> /dev/null)
  pw=$(printf '%s\n' "$out" | sed -n 's/^Random Password: //p' | tr -d '\r\n'); dg=$(printf '%s\n' "$out" | sed -n 's/^Digest: //p' | tr -d '\r\n')
  [ "${#pw}" -ge 64 ] && [[ "$dg" == '$pbkdf2-sha512$'* ]] || { echo "falha ao gerar o segredo do BFF" >&2; return 1; }
  rm -f "$SEC/bff/bff-client.secret" "$APP/authelia/gateway-admin-bff.digest"
  printf '%s' "$pw" | secret_file "$SEC/bff/bff-client.secret" 0640 "$CG"; printf '%s' "$dg" | secret_file "$APP/authelia/gateway-admin-bff.digest" 0600 root:root
}
if [ "$MODE" = --rotate-bff-secret ]; then
  new_bff_secret && ok "segredo do cliente do BFF rotacionado; novo digest em authelia/gateway-admin-bff.digest (reaplique no Authelia e reinicie o BFF)"; exit 0
fi
if [ -s "$SEC/bff/bff-client.secret" ] && [ -s "$APP/authelia/gateway-admin-bff.digest" ]; then ok "segredo do cliente do BFF e digest já existem (preservados)"
elif [ -s "$SEC/bff/bff-client.secret" ] || [ -s "$APP/authelia/gateway-admin-bff.digest" ]; then bad "segredo do BFF e digest inconsistentes: rode --rotate-bff-secret"
else new_bff_secret && ok "segredo do cliente do BFF gerado (bff-client.secret) com digest PBKDF2-SHA512 para o Authelia"; fi

# --- env (sem segredos) ---
render() { sed -e "s#@@AUTHORITY@@#$AUTHORITY#g" -e "s#@@PUBLIC_BASE_URL@@#https://$HOST#g" -e "s#@@CPF_KEY_ID@@#$KEY_ID#g" "$1" > "$2"; setmode 0644 "$2"; own root:root "$2"; }
render "$HERE/templates/api.env.template" "$APP/api.env"; render "$HERE/templates/bff.env.template" "$APP/bff.env"
! grep -q '@@' "$APP/api.env" "$APP/bff.env" && ok "api.env e bff.env gerados (sem marcadores pendentes)" || bad "marcadores @@ pendentes nos env"
leak=$(grep -hvE '^#|^$' "$APP/api.env" "$APP/bff.env" | cut -d= -f1 | grep -iE '(secret|password)' | grep -vE 'File$' || true)
[ -z "$leak" ] && ok "env sem valores secretos (apenas caminhos de arquivos)" || bad "possível segredo nos env"

# --- confiança TLS ---
cp -f "$CA_SRC" "$TLS/gateway-ca.pem"; setmode 0644 "$TLS/gateway-ca.pem"; own root:root "$TLS/gateway-ca.pem"
openssl x509 -in "$(op "$TLS/gateway-ca.pem")" -noout 2> /dev/null && ok "gateway-ca.pem é um certificado X.509 válido ($(openssl x509 -in "$(op "$TLS/gateway-ca.pem")" -noout -subject | sed 's/^subject= *//'))" || bad "gateway-ca.pem inválido"
openssl x509 -in "$(op "$TLS/gateway-ca.pem")" -noout -ext basicConstraints 2> /dev/null | grep -q 'CA:TRUE' && ok "é uma CA (basicConstraints CA:TRUE)" || bad "não é CA"
openssl x509 -in "$(op "$TLS/gateway-ca.pem")" -noout -checkend 2592000 > /dev/null && ok "validade restante > 30 dias" || bad "CA expira em menos de 30 dias"
[ "$(openssl x509 -in "$(op "$TLS/gateway-ca.pem")" -noout -subject_hash)" = "$(openssl x509 -in "$(op "$TLS/gateway-ca.pem")" -noout -issuer_hash)" ] && ok "autoassinada (raiz)" || bad "não é raiz"
say "SHA-256 da CA: $(openssl x509 -in "$(op "$TLS/gateway-ca.pem")" -noout -fingerprint -sha256 | cut -d= -f2)"
if [ "$LIVE_TLS" = 1 ]; then
  echo | openssl s_client -connect 127.0.0.1:443 -servername "$AUTH_HOST" -CAfile "$(op "$TLS/gateway-ca.pem")" -verify_hostname "$AUTH_HOST" -verify_return_error 2> /dev/null | grep -q 'Verification: OK' \
    && ok "cadeia do $AUTH_HOST verificada com gateway-ca.pem, com validação de nome (sem bypass)" || bad "cadeia/nome do $AUTH_HOST NÃO verificam"
fi
[ -f "$TLS/lldap-ca.pem" ] && ok "lldap-ca.pem presente" || say "PENDENTE: tls/lldap-ca.pem (o LLDAP de produção ainda não tem LDAPS; a definição de senha fica desabilitada)"

# --- LOGIN somente dos papéis necessários ---
sql() { docker exec -i "$CONTAINER" psql -U agw_admin -d postgres -v ON_ERROR_STOP=1 -q -X; }
{ for rp in "${ROLES[@]}"; do printf "\\\\set pw '%s'\nALTER ROLE %s LOGIN PASSWORD :'pw' CONNECTION LIMIT 12;\n" "$(tr -d '\r\n' < "$SEC/api/${rp#*:}")" "${rp%%:*}"; done; } | sql && ok "LOGIN habilitado para: agw_api_ro, agw_api, agw_invite, agw_authz (conexões limitadas a 12 cada)"
pgq() { docker exec "$CONTAINER" psql -U agw_admin -d postgres -X -At -c "$1"; }
[ "$(pgq "select count(*) from pg_roles where rolname in ('agw_worker','agw_monitor') and rolcanlogin")" = 0 ] && ok "agw_worker e agw_monitor permanecem NOLOGIN (worker desabilitado)" || bad "worker/monitor com login"
[ "$(pgq "select count(*) from pg_roles where rolname like 'agw\\_%' and rolname <> 'agw_admin' and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls)")" = 0 ] && ok "nenhum papel do módulo com atributos administrativos" || bad "papel com atributos administrativos"
probe() { # papel arquivo-de-senha -> saída do psql (stderr incluso)
  { printf '%s:%s:%s:%s:' accessgateway-postgres 5432 accessgateway "$1"; tr -d '\r\n' < "$2" | sed 's/[\\:]/\\&/g'; printf '\n'; } \
    | docker run --rm -i --network "$NETWORK" --user 0 --entrypoint sh "$PG_IMAGE" -c 'cat > /tmp/pgpass; chmod 600 /tmp/pgpass; PGPASSFILE=/tmp/pgpass exec psql "$@"' sh -h accessgateway-postgres -U "$1" -d accessgateway -X -At -c 'select 1' 2>&1 || true
}
for rp in "${ROLES[@]}"; do
  out=$(probe "${rp%%:*}" "$SEC/api/${rp#*:}")
  case "$out" in *"password authentication failed"*) bad "${rp%%:*}: senha rejeitada pelo PostgreSQL" ;; *"permission denied for database"*) ok "${rp%%:*}: autentica com o arquivo de senha (sem privilégios até identity-roles.sql, como previsto)" ;; 1) ok "${rp%%:*}: autentica e conecta (privilégios já concedidos)" ;; *) bad "${rp%%:*}: resposta inesperada: ${out:0:80}" ;; esac
done
wrong=$(printf 'accessgateway-postgres:5432:accessgateway:agw_api:senha-errada\n' | docker run --rm -i --network "$NETWORK" --user 0 --entrypoint sh "$PG_IMAGE" -c 'cat > /tmp/pgpass; chmod 600 /tmp/pgpass; PGPASSFILE=/tmp/pgpass exec psql "$@"' sh -h accessgateway-postgres -U agw_api -d accessgateway -X -At -c 'select 1' 2>&1 || true)
case "$wrong" in *"password authentication failed"*) ok "senha incorreta é rejeitada" ;; *) bad "senha incorreta não foi rejeitada" ;; esac

# --- material preparado (não aplicado) ---
sed "s#gateway.home.doublesilva.com#$HOST#g" "$HERE/caddy-accessgateway-app.caddy" > "$APP/caddy/accessgateway-app.caddy"; setmode 0644 "$APP/caddy/accessgateway-app.caddy"; own root:root "$APP/caddy/accessgateway-app.caddy"
sed -e "s#gateway.home.doublesilva.com#$HOST#g" "$HERE/authelia-accessgateway-client.yml.example" > "$APP/authelia/gateway-admin-bff.client.yml"; setmode 0600 "$APP/authelia/gateway-admin-bff.client.yml"; own root:root "$APP/authelia/gateway-admin-bff.client.yml"
ok "preparados (NÃO aplicados): $APP/caddy/accessgateway-app.caddy e $APP/authelia/gateway-admin-bff.client.yml"

# --- permissões e isolamento ---
if [ "$NTFS" = 1 ]; then say "NTFS (laboratório no Windows): verificação de modos/donos pulada; roda no servidor"; else
  for f in "$SEC"/api/*.pw "$SEC"/api/*.key "$SEC"/api/cpf-encryption/*.key "$SEC/bff/bff-client.secret"; do   # %g = gid numérico (o grupo 1654 não tem nome no host)
    m=$(stat -c '%a %g' "$f"); [ "$m" = "640 $APP_GID" ] || bad "modo/grupo inesperado em $f ($m)"
  done
  [ "$fail" != 0 ] || ok "segredos dos contêineres: root, grupo $APP_GID, modo 0640"
  m=$(stat -c %a "$APP/authelia/gateway-admin-bff.digest"); [ "$m" = 600 ] && ok "digest do Authelia 0600 root" || bad "digest com modo $m"
  [ "$(stat -c %a "$SEC")" = 700 ] && ok "$SEC 0700 root" || bad "modo de $SEC"
  [ -z "$(find "$ETC/app" -type f \( -name '*.pw' -o -name '*.key' -o -name '*.secret' -o -name '*.digest' \) -perm /007)" ] && ok "nenhum segredo legível por 'outros'" || bad "segredo legível por outros"
  [ "$(id -u)" != 0 ] || { [ -z "$(find "$ETC/app" -type f \( -name '*.pw' -o -name '*.key' -o -name '*.secret' -o -name '*.digest' \) ! -user root)" ] && ok "todos os segredos pertencem a root" || bad "segredo de outro dono"; }
fi
[ -z "$(find "$SEC/bff" -type f \( -name 'db-*' -o -name '*cpf*' -o -name '*idempotency*' -o -name '*ldap*' \))" ] && ok "o BFF não recebe nenhum segredo de banco, CPF, idempotência ou LDAP" || bad "segredo indevido no diretório do BFF"
[ "$(docker ps -a --filter name='^accessgateway-(api|bff|worker|identity-worker)' --format '{{.Names}}' | wc -l)" = 0 ] && ok "API, BFF e worker não existem/não estão em execução" || bad "serviço de aplicação presente"
[ "$fail" = 0 ] || { echo "RESULTADO: FALHAS"; exit 1; }
echo "RESULTADO: configuração da API e do BFF preparada e validada; nada foi iniciado, migrado ou aplicado no Authelia/Caddy."
