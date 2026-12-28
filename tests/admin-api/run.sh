#!/usr/bin/env bash
# T09.6.5 (sobre T09.6.1–T09.6.4) — API administrativa: consulta segregada (agw_api_ro), cadastro, edição, status, listagem, estado de provisionamento, auditoria, histórico, limite de frequência, idempotência do cadastro, convites e aceitação pública (agw_api + chaves de CPF fictícias): testes em processo contra PostgreSQL 17 (papel agw_api_ro) e Authelia 4.39.28 (OIDC, fluxo authorization code + PKCE) DESCARTÁVEIS.
# Rede Docker interna sem saída, segredos por ARQUIVO, só dados fictícios. Não acessa o Home Server, a produção, o LLDAP real, o Authelia real nem o PostgreSQL do Saldo360.
#   1 build com -warnaserror (API e testes); 2 laboratório; 3 xUnit da API (0 ignorados); 4 segredos nos logs/inspect e arquivos protegidos intocados
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
HOST_REPO=$(pwd -W 2>/dev/null || pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0
PG=postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24   # postgres:17-alpine
ID="agwapi-$$"
OUT=.tmp/t09.9.2; mkdir -p "$OUT"; rm -f "${OUT:?}"/*.log
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-pg" "$ID-authelia" "$ID-lldap" "$ID-lldap-expired" "$ID-lldap-wrong" "$ID-lldap-rogue" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-work" "$ID-sec" "$ID-cfg" "$ID-data" "$ID-certs" "$ID-lsec" "$ID-ldata" "$ID-root" > /dev/null 2>&1 || true
  docker image rm "$ID-runner" "$ID-sdk-ldap" > /dev/null 2>&1 || true
}
trap cleanup EXIT
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)

for v in work sec cfg data; do docker volume create "$ID-$v" > /dev/null; done
printf 'FROM docker:cli\nRUN apk add --no-cache bash coreutils > /dev/null\n' | docker build -q -t "$ID-runner" - > /dev/null
docker network create --internal "$ID" > /dev/null
ADMIN_USER_PW="Lab!$(rnd)"; OWNER_PW="Lab!$(rnd)"; BFF_SECRET="$(rnd)"
docker run --rm -v "$ID-sec:/s" -e A="$(rnd)" -e B="$(rnd)" -e C="$(rnd)" -e D="$(rnd)" -e E="$(rnd)" -e F="$BFF_SECRET" --entrypoint sh "$SDK" -c '
  printf %s "$A" > /s/pg.pw; printf %s "$B" > /s/SESSION_SECRET; printf %s "$C" > /s/STORAGE_KEY; printf %s "$D" > /s/RESET_JWT; printf %s "$E" > /s/HMAC; printf %s "$F" > /s/bff.secret
  chmod 444 /s/*; chmod 777 /s' > /dev/null
docker run --rm -v "$ID-data:/d" --entrypoint sh "$SDK" -c 'chmod 777 /d'

echo "== 1. build"
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj .config src/AccessGateway.Identity src/AccessGateway.Identity.Persistence src/AccessGateway.Identity.Protection src/AccessGateway.Identity.Application src/AccessGateway.Identity.Provisioning src/AccessGateway.Lldap src/AccessGateway.Admin.Api src/AccessGateway.Web.Bff tests/AccessGateway.Admin.Api.Tests tests/AccessGateway.Identity.Persistence.Tests tests/AccessGateway.Identity.Application.Tests scripts/sql | tar xf - -C /w &&
  cd /w && for t in AccessGateway.Admin.Api.Tests AccessGateway.Identity.Persistence.Tests AccessGateway.Identity.Application.Tests; do dotnet build tests/$t -c Release --nologo -v q -warnaserror || exit 1; done' > "$OUT/build.log" 2>&1 \
  && ok "build com -warnaserror (API, testes da API e afetados)" || { bad "build"; tail -15 "$OUT/build.log"; exit 1; }

echo "== 2. laboratório"
docker run -d --name "$ID-pg" --network "$ID" --tmpfs /var/lib/postgresql/data -v "$ID-sec:/s:ro" -e POSTGRES_PASSWORD_FILE=/s/pg.pw "$PG" -c fsync=off > /dev/null
# chave de assinatura do laboratório (a MESMA publicada no JWKS, para os testes forjarem um defeito por vez) e resumos das senhas: só no volume do laboratório
docker run --rm --network none -v "$ID-sec:/secrets" -v "$ID-data:/data" -e P1="$ADMIN_USER_PW" -e P2="$OWNER_PW" -e P3="$BFF_SECRET" --user 0 --entrypoint sh "$AUTHELIA_IMAGE" -c '
  authelia crypto pair rsa generate --bits 2048 --directory /secrets --file.private-key jwks.key --file.public-key jwks.pub > /dev/null &&
  d1=$(authelia crypto hash generate argon2 --password "$P1" | sed -n "s/^Digest: //p") &&
  d2=$(authelia crypto hash generate argon2 --password "$P2" | sed -n "s/^Digest: //p") &&
  authelia crypto hash generate pbkdf2 --variant sha512 --password "$P3" | sed -n "s/^Digest: //p" | tr -d "\n" > /secrets/bff.digest &&
  printf "users:\n  gateway-admin:\n    disabled: false\n    displayname: \"Gateway Admin\"\n    password: \"%s\"\n    email: gateway-admin@example.test\n    groups:\n      - gateway-admin\n  family-owner:\n    disabled: false\n    displayname: \"Family Owner\"\n    password: \"%s\"\n    email: owner@example.test\n    groups:\n      - home-admin\n      - home-user\n" "$d1" "$d2" > /data/users_database.yml &&
  chmod 444 /secrets/jwks.key /secrets/jwks.pub /secrets/bff.digest /data/users_database.yml' > /dev/null
cat > "$OUT/authelia.yml" << 'YML'
server:
  address: 'tcp://0.0.0.0:9091/'
log:
  level: 'info'
authentication_backend:
  password_reset:
    disable: true
  file:
    path: '/data/users_database.yml'
    watch: false
access_control:
  default_policy: 'one_factor'
session:
  cookies:
    - domain: 'example.test'
      authelia_url: 'https://auth.example.test'
regulation:
  max_retries: 1000
storage:
  local:
    path: '/data/db.sqlite3'
notifier:
  filesystem:
    filename: '/data/notification.txt'
identity_providers:
  oidc:
    jwks:
      - algorithm: 'RS256'
        use: 'sig'
        key: {{ secret "/secrets/jwks.key" | mindent 10 "|" | msquote }}
    claims_policies:
      groups-in-access-token:
        access_token:
          - 'groups'
    clients:
      - client_id: 'gateway-admin-portal'
        client_name: 'Gateway Admin Portal (lab)'
        public: true
        authorization_policy: 'one_factor'
        consent_mode: 'implicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://app.example.test/cb'
        scopes: ['openid', 'profile', 'groups']
        grant_types: ['authorization_code']
        response_types: ['code']
        response_modes: ['query']
        token_endpoint_auth_method: 'none'
        claims_policy: 'groups-in-access-token'
        audience: ['accessgateway-admin-api']
        requested_audience_mode: 'implicit'
        access_token_signed_response_alg: 'RS256'
        id_token_signed_response_alg: 'RS256'
      - client_id: 'other-app'
        client_name: 'Other App (lab)'
        public: true
        authorization_policy: 'one_factor'
        consent_mode: 'implicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://app.example.test/cb'
        scopes: ['openid', 'profile', 'groups']
        grant_types: ['authorization_code']
        response_types: ['code']
        response_modes: ['query']
        token_endpoint_auth_method: 'none'
        claims_policy: 'groups-in-access-token'
        audience: ['other-api']
        requested_audience_mode: 'implicit'
        access_token_signed_response_alg: 'RS256'
        id_token_signed_response_alg: 'RS256'
      - client_id: 'gateway-admin-bff'
        client_name: 'Gateway Admin BFF (lab)'
        public: false
        client_secret: {{ secret "/secrets/bff.digest" | msquote }}
        authorization_policy: 'one_factor'
        consent_mode: 'implicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://admin.example.test/bff/callback'
        scopes: ['openid', 'profile', 'email', 'groups']
        grant_types: ['authorization_code']
        response_types: ['code']
        response_modes: ['query']
        token_endpoint_auth_method: 'client_secret_post'
        claims_policy: 'groups-in-access-token'
        audience: ['accessgateway-admin-api', 'accessgateway-profile']
        requested_audience_mode: 'implicit'
        access_token_signed_response_alg: 'RS256'
        id_token_signed_response_alg: 'RS256'
      - client_id: 'lab-consumer'
        client_name: 'Lab Consumer (lab)'
        public: true
        authorization_policy: 'one_factor'
        consent_mode: 'implicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://app.example.test/cb'
        scopes: ['openid', 'profile', 'groups']
        grant_types: ['authorization_code']
        response_types: ['code']
        response_modes: ['query']
        token_endpoint_auth_method: 'none'
        claims_policy: 'groups-in-access-token'
        audience: ['accessgateway-authorization']
        requested_audience_mode: 'implicit'
        access_token_signed_response_alg: 'RS256'
        id_token_signed_response_alg: 'RS256'
      - client_id: 'lab-other-consumer'
        client_name: 'Lab Other Consumer (lab)'
        public: true
        authorization_policy: 'one_factor'
        consent_mode: 'implicit'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://app.example.test/cb'
        scopes: ['openid', 'profile', 'groups']
        grant_types: ['authorization_code']
        response_types: ['code']
        response_modes: ['query']
        token_endpoint_auth_method: 'none'
        claims_policy: 'groups-in-access-token'
        audience: ['accessgateway-authorization']
        requested_audience_mode: 'implicit'
        access_token_signed_response_alg: 'RS256'
        id_token_signed_response_alg: 'RS256'
YML
docker run --rm -i -v "$ID-cfg:/cfg" --entrypoint sh "$SDK" -c 'cat > /cfg/configuration.yml && chmod 444 /cfg/configuration.yml' < "$OUT/authelia.yml"
docker run -d --name "$ID-authelia" --network "$ID" --network-alias authelia -v "$ID-cfg:/config" -v "$ID-sec:/secrets:ro" -v "$ID-data:/data" \
  -e X_AUTHELIA_CONFIG_FILTERS=template \
  -e AUTHELIA_SESSION_SECRET_FILE=/secrets/SESSION_SECRET -e AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/secrets/STORAGE_KEY \
  -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE=/secrets/RESET_JWT -e AUTHELIA_IDENTITY_PROVIDERS_OIDC_HMAC_SECRET_FILE=/secrets/HMAC "$AUTHELIA_IMAGE" > /dev/null
aready=0
for _ in $(seq 1 60); do docker exec "$ID-authelia" wget -q -O- http://localhost:9091/api/health 2> /dev/null | grep -q OK && { aready=1; break; }; sleep 1; done
[ "$aready" = 1 ] && ok "Authelia 4.39.28 pronto (OIDC descartável: 2 clientes públicos com PKCE, audiências distintas)" || { bad "Authelia"; docker logs "$ID-authelia" 2>&1 | tail -15; exit 1; }
for _ in $(seq 1 60); do docker exec "$ID-pg" pg_isready -U postgres -q && break; sleep 1; done
sleep 2; docker exec "$ID-pg" pg_isready -U postgres -q && ok "PostgreSQL ($(docker exec "$ID-pg" postgres --version | cut -d' ' -f3)) pronto" || { bad "PostgreSQL"; exit 1; }
for c in pg authelia; do [ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$ID-$c")" = '{}' ] || bad "porta publicada em $c"; done
ok "nenhuma porta publicada"

echo "== 2b. LLDAP 0.6.3 com LDAPS (T09.7.3): CA de laboratório, contas técnicas pelos scripts reais, servidores com certificado ruim"
LDAP_BASE=dc=example,dc=test
for v in certs lsec ldata root; do docker volume create "$ID-$v" > /dev/null; done
docker run --rm -v "$ID-certs:/certs" -v "$HOST_REPO/tests/admin-api:/g:ro" "$SDK" sh /g/gen-ldaps-certs.sh /certs
LLDAP_ADMIN_PW=$(rnd); LLDAP_JWT=$(rnd); LLDAP_SEED=$(rnd)
printf %s "$LLDAP_ADMIN_PW" | docker run --rm -i -v "$ID-lsec:/s" --entrypoint sh "$SDK" -c '
  cat > /s/ADMIN_PASSWORD; printf %s "'"$LLDAP_JWT"'" > /s/JWT_SECRET; printf %s "'"$LLDAP_SEED"'" > /s/KEY_SEED; chmod 444 /s/*'
docker run --rm -v "$ID-ldata:/data" --entrypoint sh "$SDK" -c 'chmod 777 /data'
start_lldap() { # nome alias caso [opções do docker run...]
  local name=$1 alias=$2 cert=$3; shift 3
  docker run -d --name "$ID-$name" --network "$ID" --network-alias "$alias" \
    --health-cmd "/app/lldap healthcheck" --health-interval 3s --health-retries 20 --health-start-period 3s "$@" \
    -v "$ID-lsec:/secrets:ro" -v "$ID-certs:/certs:ro" \
    -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
    -e LLDAP_LDAP_BASE_DN="$LDAP_BASE" -e LLDAP_LDAPS_OPTIONS__ENABLED=true -e LLDAP_LDAPS_OPTIONS__PORT=6360 \
    -e LLDAP_LDAPS_OPTIONS__CERT_FILE="/certs/$cert/cert.pem" -e LLDAP_LDAPS_OPTIONS__KEY_FILE="/certs/$cert/key.pem" "$LLDAP_IMAGE" > /dev/null
}
start_lldap lldap lldap valid -v "$ID-ldata:/data"
start_lldap lldap-expired lldap-expired expired --tmpfs /data:mode=1777
start_lldap lldap-wrong lldap-wrong wrongname --tmpfs /data:mode=1777
start_lldap lldap-rogue lldap-rogue rogue --tmpfs /data:mode=1777
lready=1
for c in lldap lldap-expired lldap-wrong lldap-rogue; do
  h=0; for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-$c")" = healthy ] && { h=1; break; }; sleep 2; done
  [ "$h" = 1 ] || { lready=0; docker logs "$ID-$c" 2>&1 | tail -8; }
done
[ "$lready" = 1 ] && ok "LLDAP 0.6.3 pronto com LDAPS (um servidor válido e três com certificado expirado, nome errado e CA desconhecida)" || { bad "LLDAP"; exit 1; }
for c in lldap lldap-expired lldap-wrong lldap-rogue; do [ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$ID-$c")" = '{}' ] || bad "porta publicada em $c"; done
printf 'GATEWAY_MODE=lab\n' | docker run --rm -i -v "$ID-root:/srv" --entrypoint sh "$SDK" -c 'cat > /srv/accessgateway.env; mkdir -p /srv/secrets/authelia'
script() { local s=$1; shift
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOST_REPO:/repo:ro" -v "$ID-root:/srv" -e GATEWAY_ROOT=/srv -e GREEN_LLDAP="$ID-lldap" \
    -e LLDAP_BASE_DN="$LDAP_BASE" -e LLDAP_SERVICE_MAIL_DOMAIN=example.test "$ID-runner" bash "/repo/scripts/$s" "$@" 2>&1; }
script lldap-service-account.sh apply > "$OUT/p1.log" && script lldap-service-group.sh apply > "$OUT/p2.log" && script lldap-gateway-accounts.sh apply > "$OUT/p3.log" \
  && ok "contas authelia, gateway-api e gateway-pw provisionadas pelos scripts reais (gateway-pw ∈ lldap_password_manager)" || { bad "provisionamento das contas técnicas"; exit 1; }
gq() { # mutação GraphQL (como admin, dentro do LLDAP descartável)
  printf '{"query":"%s"}' "$1" | docker exec -i "$ID-lldap" sh -c '
    Q=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql'
}
# contas de destino pré-criadas (o provisionamento real é simulado pelo teste: o que se prova aqui é a definição da senha, não o worker)
made=0; for n in $(seq -w 1 30); do gq "mutation{createUser(user:{id:\\\"labldap$n\\\",email:\\\"labldap$n@example.test\\\",displayName:\\\"Lab $n\\\"}){id}}" | grep -q '"id"' && made=$((made + 1)); done
[ "$made" = 30 ] && ok "30 usuários de destino criados no LLDAP descartável (sem senha)" || { bad "usuários de destino ($made/30)"; exit 1; }
docker run --rm -v "$ID-root:/srv:ro" -v "$ID-sec:/s" --entrypoint sh "$SDK" -c 'cp /srv/secrets/gateway-pw/LDAP_PASSWORD /s/gw-pw.pw && chmod 444 /s/gw-pw.pw'
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libldap2 && rm -rf /var/lib/apt/lists/*\n' "$SDK" | docker build -q -t "$ID-sdk-ldap" - > /dev/null \
  && ok "imagem de testes com libldap2 (necessária ao LDAPS do cliente)" || { bad "imagem com libldap2"; exit 1; }
TESTIMG="$ID-sdk-ldap"

echo "== 3. xUnit da API administrativa"
# (projeto, filtro): API completa; persistência completa (visão/migration/leitor); só a classe de papéis do Application (script de privilégios alterado). Sem suíte geral.
run_tests() {
  local T=$1 FILTER=${2:-}
  local args=(--logger:"console;verbosity=normal"); [ -z "$FILTER" ] || args+=(--TestCaseFilter:"$FILTER")
  docker run --rm --network "$ID" -v "$ID-work:/w" -v "$ID-sec:/secrets:ro" -v "$ID-certs:/certs:ro" \
    -e LAB_BFF_SECRET_FILE=/secrets/bff.secret -e LAB_LDAPS_HOST=lldap -e LAB_LDAPS_PORT=6360 -e LAB_LDAPS_BASEDN="$LDAP_BASE" -e LAB_LDAPS_PW_FILE=/secrets/gw-pw.pw -e LAB_LDAPS_ADMIN_PW="$LLDAP_ADMIN_PW" -e LDAPTLS_CACERT=/certs/ca.pem \
    -e AUTHELIA_URL=http://authelia:9091 -e LAB_JWKS_KEY_FILE=/secrets/jwks.key -e LAB_GATEWAY_ADMIN_PW="$ADMIN_USER_PW" -e LAB_FAMILY_OWNER_PW="$OWNER_PW" \
    -e IDENTITY_PG_HOST="$ID-pg" -e IDENTITY_PG_PASSWORD_FILE=/secrets/pg.pw \
    "$TESTIMG" dotnet vstest "/w/tests/$T/bin/Release/net10.0/$T.dll" "${args[@]}" > "$OUT/tests-$T.log" 2>&1 || true
  echo "-- $T: $(grep -E 'Total tests|Passed:|Failed:|Skipped:' "$OUT/tests-$T.log" | tr -s ' ' | paste -sd' ' -)" | tee -a "$OUT/run.log"
  if grep -qE "^\s+Failed " "$OUT/tests-$T.log"; then bad "$T com falha"; grep -E "^\s+Failed " -A10 "$OUT/tests-$T.log" | head -80; else ok "$T sem falhas"; fi
  if grep -qE "^\s+Skipped " "$OUT/tests-$T.log"; then bad "$T tem testes ignorados (o laboratório não foi usado)"; else ok "$T sem testes ignorados"; fi
  if grep -qE "Passed: +[1-9]" "$OUT/tests-$T.log"; then ok "$T executou testes"; else bad "$T não executou testes"; fi
}
run_tests AccessGateway.Admin.Api.Tests "${API_FILTER:-}"
grep -qE "Passed: +(1[0-9]|[2-9][0-9])" "$OUT/tests-AccessGateway.Admin.Api.Tests.log" && ok "pelo menos 10 testes da API executados" || bad "poucos testes da API executados"
[ -n "${ONLY_API:-}" ] || run_tests AccessGateway.Identity.Persistence.Tests
[ -n "${ONLY_API:-}" ] || run_tests AccessGateway.Identity.Application.Tests
docker exec "$ID-pg" psql -U postgres -Atc "SELECT count(*) FROM pg_database WHERE datname ~ '^adminapi_'" | grep -qx 0 && ok "bases de teste removidas ao final" || bad "bases de teste restantes"

echo "== 4. segredos e proteção"
docker logs "$ID-authelia" > "$OUT/authelia.log" 2>&1 || true
docker logs "$ID-pg" > "$OUT/pg.log" 2>&1 || true
for c in lldap lldap-expired lldap-wrong lldap-rogue; do docker logs "$ID-$c" > "$OUT/$c.log" 2>&1 || true; done
LEAK=0; N=0
while IFS= read -r s; do
  [ -n "$s" ] || continue
  N=$((N + 1))
  for f in "$OUT"/authelia.log "$OUT"/pg.log "$OUT"/lldap*.log "$OUT"/p?.log "$OUT"/tests-*.log "$OUT"/build.log; do grep -qF -- "$s" "$f" && { LEAK=$((LEAK + 1)); echo "vazamento em $f"; }; done
  for c in authelia pg lldap; do docker inspect "$ID-$c" | grep -qF -- "$s" && { LEAK=$((LEAK + 1)); echo "vazamento no inspect de $c"; }; done
done < <( { printf '%s\n%s\n%s\n%s\n%s\n%s\n' "$ADMIN_USER_PW" "$OWNER_PW" "$LLDAP_ADMIN_PW" "$LLDAP_JWT" "$LLDAP_SEED" "$BFF_SECRET"; docker run --rm -v "$ID-sec:/s:ro" --entrypoint sh "$SDK" -c 'cat /s/gw-pw.pw; echo'; docker run --rm -v "$ID-sec:/s:ro" --entrypoint sh "$SDK" -c 'cat /s/pg.pw; echo; cat /s/SESSION_SECRET; echo; cat /s/STORAGE_KEY; echo; cat /s/HMAC; echo'; } )
[ "$LEAK" = 0 ] && [ "$N" -gt 0 ] && ok "$N segredos de laboratório: nenhum nos logs (Authelia, PostgreSQL, testes, build) nem no docker inspect" || bad "segredos vazaram ($LEAK) ou não havia segredos ($N)"
grep -qE "Lab-Initial-Pw|Senha-Sigilosa|Senha-Concorrente|Senha-Corrida|agwp_[A-Za-z0-9_-]{43}" "$OUT"/tests-*.log "$OUT"/authelia.log "$OUT"/pg.log "$OUT"/lldap*.log && bad "senha ou credencial de teste na saída" || ok "nenhuma senha ou credencial de senha (agwp_) nos logs de testes, Authelia, PostgreSQL e LLDAP"
grep -q "52998224725" "$OUT"/tests-*.log "$OUT"/authelia.log "$OUT"/pg.log && bad "CPF de teste na saída" || ok "nenhum CPF na saída dos testes, do Authelia nem do PostgreSQL"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto (outro contêiner, outra rede)" || bad "Saldo360 mudou"
[ -z "$(git status --porcelain -- compose.yml compose.lldap.yml authelia caddy lldap scripts ':!scripts/sql/identity-roles.sql' src/AccessGateway.Lldap src/AccessGateway.Identity.Worker src/AccessGateway.Identity.Provisioning src/AccessGateway.Identity.Provisioning.Lldap)" ] && ok "produção, compose, Authelia, Caddy, LLDAP, scripts, worker e provisionamento: nenhuma alteração" || bad "arquivos protegidos alterados"
printf '\nRESULTADO admin-api: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
