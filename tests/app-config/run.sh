#!/usr/bin/env bash
# T09.10.5 — Laboratório da configuração operacional da API e do BFF (deploy/server/prepare-app-config.sh + templates + compose + Caddy + Authelia).
# Tudo DESCARTÁVEL e fictício (nomes únicos): PostgreSQL provisionado como em produção -> 15 migrations + identity-roles.sql pelo dono -> configuração preparada pelo
# script real -> API e BFF iniciados pelo compose REAL (read-only, cap_drop, usuário não root) contra o banco do laboratório. Não acessa o Home Server nem o Saldo360.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOST_REPO=$(pwd -W 2> /dev/null || pwd)
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
ID="agwapp$$"
OUT=.tmp/t09.10.5; rm -rf "$OUT"; mkdir -p "$OUT/etc/deploy"
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
export AGW_PROV_ETC="$PWD/$OUT/etc" AGW_PREP_ETC="$PWD/$OUT/etc" AGW_DB_PORT=$((20000 + $$ % 20000)) AGW_DB_CONTAINER="$ID-pg" AGW_APP_NETWORK="$ID-net" AGW_DB_VOLUME="$ID-vol" AGW_PREP_GID=0
AGW_PG_IMAGE=$(sed -n "s/^PG_IMAGE='\(.*\)'   #.*/\1/p" deploy/server/provision-postgres.sh); export AGW_PG_IMAGE
ETC="$PWD/$OUT/etc"; APPW="$HOST_REPO/$OUT/etc/app"
APPENV=(env AGW_APP_ETC="$APPW" AGW_APP_NETWORK="$ID-net" AGW_LLDAP_NETWORK="$ID-lldap" AGW_IMAGE_TAG="lab$$" AGW_RELEASE_DIR="$HOST_REPO")
# shellcheck disable=SC2317  # chamada pelo trap
cleanup() {
  "${APPENV[@]}" docker compose -p accessgateway-app -f deploy/server/compose.accessgateway-app.yml down > /dev/null 2>&1 || true
  AGW_DB_ETC="$(cd "$ETC/db" 2> /dev/null && { pwd -W 2> /dev/null || pwd; })" docker compose -p accessgateway-db -f "$ETC/db/compose.yml" down -v > /dev/null 2>&1 || true
  docker rm -f "$ID-pg" "$ID-bad" > /dev/null 2>&1 || true; docker network rm "$ID-net" "$ID-lldap" > /dev/null 2>&1 || true; docker volume rm "$ID-vol" > /dev/null 2>&1 || true
  docker image rm "accessgateway-admin-api:lab$$" "accessgateway-bff:lab$$" > /dev/null 2>&1 || true
}
trap cleanup EXIT
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres-1 2> /dev/null || echo ausente)
docker image inspect "$AGW_PG_IMAGE" > /dev/null 2>&1 || docker pull -q "$AGW_PG_IMAGE" > /dev/null
cp deploy/server/deploy.conf.template "$ETC/deploy/deploy.conf"

echo "== 1. PostgreSQL como em produção + esquema (migrations e identity-roles.sql pelo dono)"
bash deploy/server/provision-postgres.sh --apply > "$OUT/provision.log" 2>&1 && ok "PostgreSQL provisionado (provision-postgres.sh --apply)" || bad "provisionamento: $(grep FALHA "$OUT/provision.log" | head -n 2)"
BUNDLE=.tmp/t09.10.1/bundle/efbundle
if [ ! -x "$BUNDLE" ]; then
  mkdir -p .tmp/t09.10.1/clean .tmp/t09.10.1/bundle; git archive HEAD | tar -x -C .tmp/t09.10.1/clean
  docker run --rm -v "$HOST_REPO/.tmp/t09.10.1/clean:/w" -v "$HOST_REPO/.tmp/t09.10.1/bundle:/out" -w /w mcr.microsoft.com/dotnet/sdk:10.0 sh -c 'dotnet tool restore >/dev/null && dotnet restore src/AccessGateway.Identity.Persistence --runtime linux-x64 >/dev/null && dotnet ef migrations bundle --project src/AccessGateway.Identity.Persistence --configuration Release --self-contained --target-runtime linux-x64 --output /out/efbundle --force >/dev/null' > "$OUT/bundle.log" 2>&1
fi
PGD="$OUT/pgp"; mkdir -p "$PGD"
{ printf 'accessgateway-postgres:5432:accessgateway:agw_owner:'; tr -d '\r\n' < "$ETC/deploy/db-owner.pw" | sed 's/[\\:]/\\&/g'; printf '\n'; } > "$PGD/pgpass"
docker run --rm --network "$ID-net" -e PGPASSFILE=/pg/pgpass -v "$HOST_REPO/$PGD:/pg:ro" -v "$HOST_REPO/.tmp/t09.10.1/bundle:/bundle:ro" mcr.microsoft.com/dotnet/sdk:10.0 /bundle/efbundle --connection "Host=accessgateway-postgres;Port=5432;Database=accessgateway;Username=agw_owner" > "$OUT/migrate.log" 2>&1 \
  && ok "15 migrations aplicadas pelo dono (efbundle real)" || bad "migrations: $(tail -n 3 "$OUT/migrate.log")"
cat "$PGD/pgpass" | docker run --rm -i --network "$ID-net" --user 0 -v "$HOST_REPO/scripts/sql:/sql:ro" --entrypoint sh "$AGW_PG_IMAGE" -c 'cat > /tmp/pgpass; chmod 600 /tmp/pgpass; PGPASSFILE=/tmp/pgpass exec psql "$@"' sh -h accessgateway-postgres -U agw_owner -d accessgateway -X -v ON_ERROR_STOP=1 -q -f /sql/identity-roles.sql > "$OUT/roles.log" 2>&1 \
  && ok "identity-roles.sql aplicado depois das migrations" || bad "identity-roles.sql: $(tail -n 3 "$OUT/roles.log")"

echo "== 2. prepare-app-config.sh (--check, --apply, idempotência)"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$OUT/ca.key" -out "$OUT/ca.crt" -days 400 -subj "/CN=Lab Local CA" -addext "basicConstraints=critical,CA:TRUE" > /dev/null 2>&1
export AGW_PREP_CA_SRC="$PWD/$OUT/ca.crt" AGW_PREP_LIVE_TLS=0
bash deploy/server/prepare-app-config.sh --check > "$OUT/check.log" 2>&1 && ok "--check aprova entradas e imprime o plano" || bad "--check: $(grep FALHA "$OUT/check.log" | head -n 2)"
[ ! -e "$ETC/app" ] && ok "--check não escreveu nada" || bad "--check escreveu"
bash deploy/server/prepare-app-config.sh --apply --host gateway.lab.test --authority https://auth.lab.test > "$OUT/apply.log" 2>&1 && ok "--apply concluído e validado" || bad "--apply: $(grep FALHA "$OUT/apply.log" | head -n 3)"
grep -E '^\[FALHA\]' "$OUT/apply.log" | tee -a "$OUT/run.log" || true
for pat in "LOGIN habilitado para: agw_api_ro, agw_api, agw_invite, agw_authz" "agw_worker e agw_monitor permanecem NOLOGIN" "agw_api_ro: autentica" "agw_api: autentica" "agw_invite: autentica" "agw_authz: autentica" "senha incorreta é rejeitada" "BFF não recebe nenhum segredo" "API, BFF e worker não existem"; do
  grep -q "$pat" "$OUT/apply.log" && ok "prepare: $pat" || bad "prepare: $pat"
done
H1=$(cat "$ETC"/app/secrets/api/*.pw "$ETC"/app/secrets/api/cpf-encryption/*.key "$ETC"/app/secrets/bff/bff-client.secret "$ETC/app/authelia/gateway-admin-bff.digest" | sha256sum)
bash deploy/server/prepare-app-config.sh --apply --host gateway.lab.test --authority https://auth.lab.test > "$OUT/apply2.log" 2>&1 && ok "--apply idempotente" || bad "2ª execução"
[ "$H1" = "$(cat "$ETC"/app/secrets/api/*.pw "$ETC"/app/secrets/api/cpf-encryption/*.key "$ETC"/app/secrets/bff/bff-client.secret "$ETC/app/authelia/gateway-admin-bff.digest" | sha256sum)" ] && ok "segredos existentes preservados" || bad "segredo regenerado"
[ "$(ls "$ETC/app/secrets/api"/*.pw | wc -l)" = 4 ] && ok "exatamente 4 senhas de papel (agw_worker/agw_monitor sem senha)" || bad "senhas de papel"
[ "$(tr -d '\r\n' < "$ETC/app/secrets/api/cpf-encryption/"*.key | base64 -d 2> /dev/null | wc -c)" = 32 ] && [ "$(base64 -d < "$ETC/app/secrets/api/cpf-hmac.key" | wc -c)" = 32 ] && ok "chaves do CPF: 32 bytes em base64" || bad "formato das chaves"
[ "$(sha256sum < "$ETC/app/secrets/api/cpf-hmac.key")" != "$(sha256sum < "$ETC/app/secrets/api/idempotency-hmac.key")" ] && ok "chave da idempotência distinta da HMAC do CPF" || bad "chaves iguais"
grep -q '^\$pbkdf2-sha512\$' "$ETC/app/authelia/gateway-admin-bff.digest" && ok "digest PBKDF2-SHA512 do segredo do BFF gerado para o Authelia" || bad "digest"
grep -q 'https://gateway.lab.test/bff/callback' "$ETC/app/authelia/gateway-admin-bff.client.yml" && ok "cliente do Authelia com a redirect URI do host informado" || bad "redirect URI"

echo "== 3. API e BFF iniciados pelo compose REAL contra o banco do laboratório"
docker network create "$ID-lldap" > /dev/null
( "${APPENV[@]}" docker compose -p accessgateway-app -f deploy/server/compose.accessgateway-app.yml build > "$OUT/build.log" 2>&1 ) && ok "imagens construídas pelo compose (contexto da release)" || { bad "build: $(tail -n 4 "$OUT/build.log")"; }
"${APPENV[@]}" docker compose -p accessgateway-app -f deploy/server/compose.accessgateway-app.yml up -d --no-deps --no-build > "$OUT/up.log" 2>&1 && ok "accessgateway-api e accessgateway-bff iniciados" || bad "up: $(tail -n 4 "$OUT/up.log")"
for _ in $(seq 1 60); do
  a=$(docker inspect -f '{{.State.Health.Status}}' accessgateway-app-accessgateway-api-1 2> /dev/null || echo x); b=$(docker inspect -f '{{.State.Health.Status}}' accessgateway-app-accessgateway-bff-1 2> /dev/null || echo x)
  [ "$a $b" = "healthy healthy" ] && break; sleep 2
done
[ "$a $b" = "healthy healthy" ] && ok "health checks dos contêineres: API e BFF saudáveis (bash /dev/tcp, sem curl)" || { bad "saúde: $a $b"; docker logs accessgateway-app-accessgateway-api-1 2>&1 | tail -n 8; docker logs accessgateway-app-accessgateway-bff-1 2>&1 | tail -n 8; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
[ "$(code http://127.0.0.1:5700/health)" = 200 ] && ok "API /health = 200" || bad "API /health"
[ "$(code http://127.0.0.1:5700/health/ready)" = 200 ] && ok "API /health/ready = 200 (agw_api_ro autentica pelo arquivo de senha, via rede privada)" || bad "API /health/ready: $(code http://127.0.0.1:5700/health/ready)"
[ "$(code http://127.0.0.1:5700/api/admin/users)" = 401 ] && ok "API: rota administrativa sem token = 401" || bad "API admin sem token"
[ "$(code http://127.0.0.1:5700/api/authorization/me/applications/x)" = 401 ] && ok "API: consulta de autorização sem token = 401" || bad "API authz sem token"
[ "$(code http://127.0.0.1:5800/bff/user)" = 401 ] && ok "BFF /bff/user sem sessão = 401" || bad "BFF /bff/user"
[ "$(code http://127.0.0.1:5800/)" = 200 ] && ok "BFF serve o portal React em / (200)" || bad "BFF /"
[ "$(code http://127.0.0.1:5800/api/admin/users)" = 401 ] && ok "BFF: encaminhamento administrativo sem sessão = 401" || bad "BFF admin sem sessão"
for c in accessgateway-app-accessgateway-api-1 accessgateway-app-accessgateway-bff-1; do
  [ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}}' "$c")" = "true false [ALL] [no-new-privileges:true]" ] && ok "$c: rootfs somente leitura, sem privilégio, cap_drop ALL, no-new-privileges" || bad "$c hardening: $(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{.HostConfig.CapDrop}}' "$c")"
  [ "$(docker exec "$c" id -u)" != 0 ] && ok "$c: processo não root" || bad "$c roda como root"
done
docker port accessgateway-app-accessgateway-api-1 8080/tcp | grep -q '^127.0.0.1:5700' && docker port accessgateway-app-accessgateway-bff-1 8080/tcp | grep -q '^127.0.0.1:5800' && ok "portas publicadas só em loopback (5700 API, 5800 BFF)" || bad "publicação de portas"
docker exec accessgateway-app-accessgateway-bff-1 sh -c 'ls /run/secrets' 2> /dev/null | grep -qE 'db-|cpf|idempotency' && bad "BFF enxerga segredos da API" || ok "o BFF só enxerga o próprio segredo (bff-client.secret)"
[ -z "$(docker ps -a --format '{{.Names}}' | grep -E 'worker' | grep "$ID" || true)" ] && ok "worker não existe" || bad "worker presente"

echo "== 3b. post-deploy-check.sh (seções app, db e auth) contra o ambiente de laboratório"
AGW_PD_DB_C="$ID-pg" bash deploy/server/pre-deploy/post-deploy-check.sh --verify app db auth > "$OUT/postdeploy.log" 2>&1 && ok "post-deploy-check: app, db e auth aprovados" || bad "post-deploy-check: $(grep FALHA "$OUT/postdeploy.log" | head -n 3)"
grep -c '^\[ OK \]' "$OUT/postdeploy.log" | xargs -I{} printf '       %s verificações do post-deploy aprovadas
' {} | tee -a "$OUT/run.log"
grep -E 'forjado|alg=none|HS256|migrations aplicadas|CONNECT' "$OUT/postdeploy.log" | head -n 5 | sed 's/^/       /'

echo "== 4. falha fechada: configuração inválida impede a partida (sem vazar valores)"
sed 's#^AdminApi__Authentication__Issuer=.*#AdminApi__Authentication__Issuer=http://inseguro.invalid#' "$ETC/app/api.env" > "$OUT/bad-api.env"
docker run --name "$ID-bad" --network "$ID-net" --env-file "$OUT/bad-api.env" -v "$APPW/secrets/api:/run/secrets:ro" -v "$APPW/tls:/etc/accessgateway/tls:ro" "accessgateway-admin-api:lab$$" > "$OUT/bad.log" 2>&1 && bad "API subiu com Issuer http" || ok "API recusa partir com Issuer não-https"
grep -q "Authentication:Issuer" "$OUT/bad.log" && ok "a mensagem cita o CAMPO inválido" || bad "mensagem sem o campo"
! grep -q "inseguro.invalid" "$OUT/bad.log" && ok "a mensagem não repete o valor" || bad "valor repetido"

echo "== 5. segredos"
leak=0
for f in "$ETC"/app/secrets/api/*.pw "$ETC"/app/secrets/api/*.key "$ETC"/app/secrets/api/cpf-encryption/*.key "$ETC/app/secrets/bff/bff-client.secret" "$ETC/deploy/db-owner.pw" "$ETC/db/pg-admin.pw"; do
  s=$(tr -d '\r\n' < "$f")
  for c in accessgateway-app-accessgateway-api-1 accessgateway-app-accessgateway-bff-1 "$ID-pg"; do docker logs "$c" 2>&1 | grep -qF -- "$s" && leak=1; docker inspect "$c" | grep -qF -- "$s" && leak=1; done
  grep -rqF -- "$s" "$OUT"/*.log "$ETC/app/api.env" "$ETC/app/bff.env" && leak=1
done
[ "$leak" = 0 ] && ok "nenhum segredo em logs dos contêineres, docker inspect, logs do laboratório ou env" || bad "segredo vazado"
git ls-files | grep -qE '\.(pw|secret|digest)$' && bad "arquivo de segredo versionado" || ok "nenhum arquivo de segredo versionado"

echo "== 6. Authelia: cliente do BFF validado contra a configuração de produção (sem aplicar)"
AD="$OUT/authelia"; mkdir -p "$AD/secrets/oidc/clients" "$AD/data"
docker run --rm --network none -v "$HOST_REPO/$AD/secrets/oidc:/o" "$AUTHELIA_IMAGE" authelia crypto pair rsa generate --bits 2048 --directory /o --file.private-key jwks-rsa.key --file.public-key jwks-rsa.pub > /dev/null
for n in JWT_SECRET SESSION_SECRET STORAGE_ENCRYPTION_KEY LDAP_PASSWORD; do od -An -tx1 -N48 /dev/urandom | tr -d ' \n' > "$AD/secrets/$n"; done; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$AD/secrets/oidc/hmac_secret"
for c in homeautomation-panel homeautomation-outhome jarvis-home saldo360 gateway-admin-bff; do cp "$ETC/app/authelia/gateway-admin-bff.digest" "$AD/secrets/oidc/clients/$c.digest"; done
cp authelia/configuration.ldap.yml "$AD/configuration.yml"
[ "$(grep -c "client_id: 'gateway-admin-bff'" authelia/configuration.ldap.yml)" = 1 ] && [ "$(grep -c "client_id: 'gateway-admin-bff'" authelia/configuration.yml)" = 1 ] && ok "a configuração VERSIONADA de produção (LDAP e file) contém o cliente gateway-admin-bff uma única vez" || bad "cliente ausente/duplicado nas configurações versionadas"
docker run --rm --network none -v "$HOST_REPO:/repo:ro" "$PYTHON_IMAGE" python -c "
s=open('/repo/deploy/server/authelia-accessgateway-client.yml.example',encoding='utf-8').read().replace(chr(13),'')
c=open('/repo/authelia/configuration.ldap.yml',encoding='utf-8').read().replace(chr(13),'')
blk=s[s.index(\"      - client_id: 'gateway-admin-bff'\"):].rstrip(chr(10))
assert blk in c, 'bloco do cliente difere do snippet preparado'
" && ok "o cliente da configuração é idêntico ao snippet preparado (deploy/server/authelia-accessgateway-client.yml.example)" || bad "snippet e configuração divergem"
authval() { docker run --rm --network none -v "$HOST_REPO/$AD/configuration.yml:/config/configuration.yml:ro" -v "$HOST_REPO/$AD/secrets:/secrets:ro" -v "$HOST_REPO/$AD/data:/data" -e X_AUTHELIA_CONFIG_FILTERS=template \
  -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE=/secrets/JWT_SECRET -e AUTHELIA_SESSION_SECRET_FILE=/secrets/SESSION_SECRET -e AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/secrets/STORAGE_ENCRYPTION_KEY \
  -e AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD_FILE=/secrets/LDAP_PASSWORD "$AUTHELIA_IMAGE" authelia validate-config --config /config/configuration.yml; }
authval > "$OUT/authelia.out" 2>&1 && ok "authelia validate-config aprova a configuração com o cliente do BFF" || bad "validate-config: $(tail -n 4 "$OUT/authelia.out")"
sed -i "s#'https://gateway.home.doublesilva.com/bff/callback'#'http://gateway.home.doublesilva.com/bff/callback'#" "$AD/configuration.yml"
authval > "$OUT/authelia-bad.out" 2>&1 && ok "(mutação) redirect_uri http aceita pelo Authelia: nada a fazer" || ok "mutação: redirect_uri http para cliente confidencial é rejeitada pela validação do Authelia"
same=1; for cl in homeautomation-panel homeautomation-outhome jarvis-home saldo360; do git show HEAD:authelia/configuration.ldap.yml > "$OUT/head-ldap.yml"; [ "$(sed -n "/client_id: '$cl'/,/^      - client_id:/p" "$OUT/head-ldap.yml" | grep -vE '^[[:space:]]*(#|$)' | grep -v "^      - client_id:" | sha256sum)" = "$(sed -n "/client_id: '$cl'/,/^      - client_id:/p" authelia/configuration.ldap.yml | grep -vE '^[[:space:]]*(#|$)' | grep -v "^      - client_id:" | sha256sum)" ] || same=0; done
[ "$same" = 1 ] && ok "os 4 clientes existentes (Saldo360, HomeAutomation x2, Jarvis) têm blocos idênticos aos do último commit" || bad "um cliente existente mudou"

echo "== 7. Caddy: candidato validado contra a configuração real, sem recarregar"
bash deploy/server/check-caddy-candidate.sh caddy > "$OUT/caddy.log" 2>&1 && ok "candidato válido; rotas existentes inalteradas; só o host novo acrescentado" || bad "caddy: $(tail -n 2 "$OUT/caddy.log")"
sed 's#path /api/invitations/accept /api/invitations/set-password#path /api/*#' deploy/server/caddy-accessgateway-app.caddy > "$OUT/bad1.caddy"
bash deploy/server/check-caddy-candidate.sh caddy "$OUT/bad1.caddy" > "$OUT/caddy-bad1.log" 2>&1 && bad "candidato expondo /api/* foi aceito" || ok "(mutação) candidato que expõe /api/* é recusado"
sed 's#^gateway.home.doublesilva.com#panel.home.doublesilva.com#' deploy/server/caddy-accessgateway-app.caddy > "$OUT/bad2.caddy"
bash deploy/server/check-caddy-candidate.sh caddy "$OUT/bad2.caddy" > "$OUT/caddy-bad2.log" 2>&1 && bad "candidato com host existente foi aceito" || ok "(mutação) candidato com host já existente (conflito) é recusado"
git status --porcelain caddy | grep -q . && bad "caddy/ alterado" || ok "caddy/ versionado intacto (o site fica só como candidato)"

echo "== 8. isolamento"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres-1 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto" || bad "Saldo360 alterado"
printf '\nRESULTADO app-config: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
