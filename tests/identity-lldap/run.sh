#!/usr/bin/env bash
# T09.5.10 — Adaptadores IDirectoryWriter/IDirectoryReader sobre AccessGateway.Lldap contra um LLDAP 0.6.3, um Authelia 4.39.28 e um PostgreSQL 17
# DESCARTÁVEIS (imagens da produção, por digest), em rede Docker interna sem saída, com segredos por ARQUIVO e só dados fictícios.
# Não acessa o Home Server, a produção, o PostgreSQL do Saldo360 nem nenhum LLDAP/Authelia reais.
#   1 build com -warnaserror dos projetos afetados
#   2 LLDAP (base DN de produção) + Authelia com o MESMO users_filter da produção + PostgreSQL
#   3 xUnit: Lldap.Tests (adaptadores, Authelia, fluxo), Application.Tests e Persistence.Tests (afetados); 0 ignorados
#   4 varredura de segredos nos logs e no docker inspect; Saldo360 e arquivos protegidos intocados
# Transporte: HTTP/LDAP em texto claro SÓ dentro da rede interna do laboratório (AllowInsecureTransport); HTTPS/LDAPS foram homologados nas T09.4.6–T09.4.8.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
HOST_REPO=$(pwd -W 2>/dev/null || pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0
PG=postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24   # postgres:17-alpine
ID="agidl-$$"
OUT=.tmp/t09.5.10; mkdir -p "$OUT"; rm -f "$OUT"/*.log
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-pg" "$ID-lldap" "$ID-authelia" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-work" "$ID-sec" "$ID-state" "$ID-lldapdata" "$ID-cfg" "$ID-autheliadata" > /dev/null 2>&1 || true
}
trap cleanup EXIT
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)

for v in work sec state lldapdata cfg autheliadata; do docker volume create "$ID-$v" > /dev/null; done
docker network create --internal "$ID" > /dev/null
# segredos do laboratório: um arquivo por segredo (nada em argumento nem em variável de ambiente)
docker run --rm -v "$ID-sec:/s" -e A="$(rnd)" -e B="$(rnd)" -e C="$(rnd)" -e D="$(rnd)" -e E="$(rnd)" -e F="$(rnd)" -e G="$(rnd)" --entrypoint sh "$SDK" -c '
  printf %s "$A" > /s/pg.pw; printf %s "$B" > /s/admin.pw; cp /s/admin.pw /s/ADMIN_PASSWORD
  printf %s "$C" > /s/JWT_SECRET; printf %s "$D" > /s/KEY_SEED
  printf %s "$E" > /s/SESSION_SECRET; printf %s "$F" > /s/STORAGE_KEY; printf %s "$G" > /s/RESET_JWT
  chmod 444 /s/*; chmod 777 /s' > /dev/null
docker run --rm -v "$ID-state:/state" -v "$ID-lldapdata:/data" -v "$ID-autheliadata:/ad" --entrypoint sh "$SDK" -c 'chmod 777 /state /data /ad'

echo "== 1. build"
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj .config src/AccessGateway.Identity src/AccessGateway.Identity.Persistence src/AccessGateway.Identity.Protection src/AccessGateway.Identity.Application src/AccessGateway.Identity.Provisioning src/AccessGateway.Identity.Provisioning.Lldap src/AccessGateway.Lldap tests/AccessGateway.Identity.Lldap.Tests tests/AccessGateway.Identity.Application.Tests tests/AccessGateway.Identity.Persistence.Tests scripts/sql | tar xf - -C /w &&
  cd /w && dotnet tool restore > /dev/null &&
  for t in AccessGateway.Identity.Lldap.Tests AccessGateway.Identity.Application.Tests AccessGateway.Identity.Persistence.Tests; do dotnet build tests/$t -c Release --nologo -v q -warnaserror || exit 1; done &&
  dotnet ef migrations has-pending-model-changes --project src/AccessGateway.Identity.Persistence --no-build --configuration Release' > "$OUT/build.log" 2>&1 \
  && ok "build com -warnaserror (adaptadores, testes de LLDAP, Application e Persistence); modelo sem mudanças pendentes" || { bad "build"; tail -15 "$OUT/build.log"; exit 1; }

echo "== 2. laboratório"
docker run -d --name "$ID-pg" --network "$ID" --tmpfs /var/lib/postgresql/data -v "$ID-sec:/s:ro" -e POSTGRES_PASSWORD_FILE=/s/pg.pw "$PG" -c fsync=off > /dev/null
docker run -d --name "$ID-lldap" --network "$ID" --network-alias lldap -v "$ID-lldapdata:/data" -v "$ID-sec:/secrets:ro" \
  -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
  -e LLDAP_LDAP_BASE_DN=dc=home,dc=doublesilva,dc=com "$LLDAP_IMAGE" > /dev/null
ready=0
for _ in $(seq 1 60); do docker exec "$ID-lldap" curl -sf http://localhost:17170/health > /dev/null 2>&1 && { ready=1; break; }; sleep 1; done
[ "$ready" = 1 ] && ok "LLDAP 0.6.3 pronto (base DN de produção, sem portas publicadas)" || { bad "LLDAP"; docker logs "$ID-lldap" 2>&1 | tail -10; exit 1; }
for _ in $(seq 1 60); do docker exec "$ID-pg" pg_isready -U postgres -q && break; sleep 1; done
sleep 2; docker exec "$ID-pg" pg_isready -U postgres -q && ok "PostgreSQL ($(docker exec "$ID-pg" postgres --version | cut -d' ' -f3)) pronto" || { bad "PostgreSQL"; exit 1; }

# Authelia: configuração mínima de laboratório, com o users_filter COPIADO da configuração real (authelia/configuration.ldap.yml)
FILTER=$(grep -E "^[[:space:]]+users_filter:" authelia/configuration.ldap.yml | head -1 | sed -E "s/^[[:space:]]+users_filter:[[:space:]]*//")
[ -n "$FILTER" ] || { bad "users_filter real não encontrado"; exit 1; }
grep -q "gateway-disabled" <<< "$FILTER" && grep -q "service-accounts" <<< "$FILTER" && ok "users_filter real exclui gateway-disabled e service-accounts" || { bad "users_filter inesperado"; exit 1; }
{
  cat <<'YML'
server:
  address: 'tcp://0.0.0.0:9091/'
log:
  level: 'info'
authentication_backend:
  password_reset:
    disable: true
  refresh_interval: 'always'
  ldap:
    implementation: 'lldap'
    address: 'ldap://lldap:3890'
    timeout: '2s'
    base_dn: 'dc=home,dc=doublesilva,dc=com'
YML
  printf '    users_filter: %s\n' "$FILTER"
  # bind do laboratório com a conta admin do LLDAP descartável (a produção usa a conta "authelia"); ela não passa pelo users_filter
  cat <<'YML'
    user: 'uid=admin,ou=people,dc=home,dc=doublesilva,dc=com'
access_control:
  default_policy: 'deny'
  rules:
    - domain: 'app.home.doublesilva.com'
      subject:
        - 'group:home-user'
      policy: 'one_factor'
session:
  cookies:
    - domain: 'home.doublesilva.com'
      authelia_url: 'https://auth.home.doublesilva.com'
regulation:
  max_retries: 1000
storage:
  local:
    path: '/data/db.sqlite3'
notifier:
  filesystem:
    filename: '/data/notification.txt'
YML
} | docker run --rm -i -v "$ID-cfg:/cfg" --entrypoint sh "$SDK" -c 'cat > /cfg/configuration.yml && chmod 444 /cfg/configuration.yml'
docker run -d --name "$ID-authelia" --network "$ID" --network-alias authelia -v "$ID-cfg:/config" -v "$ID-sec:/secrets:ro" -v "$ID-autheliadata:/data" \
  -e AUTHELIA_SESSION_SECRET_FILE=/secrets/SESSION_SECRET -e AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/secrets/STORAGE_KEY \
  -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE=/secrets/RESET_JWT \
  -e AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD_FILE=/secrets/ADMIN_PASSWORD "$AUTHELIA_IMAGE" > /dev/null
aready=0
for _ in $(seq 1 60); do docker exec "$ID-authelia" wget -q -O- http://localhost:9091/api/health 2> /dev/null | grep -q OK && { aready=1; break; }; sleep 1; done
[ "$aready" = 1 ] && ok "Authelia 4.39.28 pronto (LDAP no LLDAP descartável)" || { bad "Authelia"; docker logs "$ID-authelia" 2>&1 | tail -10; exit 1; }
for c in pg lldap authelia; do [ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$ID-$c")" = '{}' ] || bad "porta publicada em $c"; done
ok "nenhuma porta publicada"

echo "== 3. xUnit"
for T in AccessGateway.Identity.Lldap.Tests AccessGateway.Identity.Application.Tests AccessGateway.Identity.Persistence.Tests; do
  docker run --rm --network "$ID" -v "$ID-work:/w" -v "$ID-sec:/secrets:ro" -v "$ID-state:/state" \
    -e LLDAP_HOST=lldap -e AUTHELIA_URL=http://authelia:9091 -e IDENTITY_PG_HOST="$ID-pg" -e IDENTITY_PG_PASSWORD_FILE=/secrets/pg.pw \
    "$SDK" dotnet vstest "/w/tests/$T/bin/Release/net10.0/$T.dll" --logger:"console;verbosity=normal" > "$OUT/tests-$T.log" 2>&1 || true
  echo "-- $T: $(grep -E 'Total tests|Passed:|Failed:|Skipped:' "$OUT/tests-$T.log" | tr -s ' ' | paste -sd' ' -)" | tee -a "$OUT/run.log"
  if grep -qE "^\s+Failed " "$OUT/tests-$T.log"; then bad "$T com falha"; grep -E "^\s+Failed " -A8 "$OUT/tests-$T.log" | head -60; else ok "$T sem falhas"; fi
  grep -qE "^\s+Skipped " "$OUT/tests-$T.log" && bad "$T tem testes ignorados (o laboratório não foi usado)" || ok "$T sem testes ignorados"
done
docker exec "$ID-pg" psql -U postgres -Atc "SELECT count(*) FROM pg_database WHERE datname ~ '^(ident|app|lldap)_'" | grep -qx 0 && ok "bases de teste removidas ao final" || bad "bases de teste restantes"

echo "== 4. segredos e proteção"
docker logs "$ID-lldap" > "$OUT/lldap.log" 2>&1 || true
docker logs "$ID-authelia" > "$OUT/authelia.log" 2>&1 || true
docker logs "$ID-pg" > "$OUT/pg.log" 2>&1 || true
SECRETS=$( { docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK" /state/passwords.txt; docker run --rm -v "$ID-sec:/s:ro" --entrypoint sh "$SDK" -c 'cat /s/pg.pw; echo; cat /s/admin.pw; echo; cat /s/SESSION_SECRET; echo; cat /s/STORAGE_KEY; echo'; } | grep -c . || true)
LEAK=0
while IFS= read -r s; do
  [ -n "$s" ] || continue
  for f in "$OUT"/lldap.log "$OUT"/authelia.log "$OUT"/pg.log "$OUT"/tests-*.log "$OUT"/build.log; do grep -qF -- "$s" "$f" && { LEAK=$((LEAK + 1)); echo "vazamento em $f"; }; done
  for c in lldap authelia pg; do docker inspect "$ID-$c" | grep -qF -- "$s" && { LEAK=$((LEAK + 1)); echo "vazamento no inspect de $c"; }; done
done < <( { docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK" /state/passwords.txt; docker run --rm -v "$ID-sec:/s:ro" --entrypoint sh "$SDK" -c 'cat /s/pg.pw; echo; cat /s/admin.pw; echo; cat /s/SESSION_SECRET; echo; cat /s/STORAGE_KEY; echo'; } )
[ "$LEAK" = 0 ] && [ "$SECRETS" -gt 0 ] && ok "$SECRETS segredos de laboratório: nenhum nos logs (LLDAP, Authelia, PostgreSQL, testes, build) nem no docker inspect" || bad "segredos vazaram ($LEAK) ou não havia segredos ($SECRETS)"
grep -qiE "12345678901|cpf=" "$OUT"/tests-*.log && bad "padrão de CPF na saída dos testes" || ok "nenhum CPF na saída dos testes"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto (outro contêiner, outra rede)" || bad "Saldo360 mudou"
[ -z "$(git status --porcelain -- compose.yml compose.lldap.yml authelia caddy lldap scripts/lldap-service-group.sh scripts/lldap-gateway-accounts.sh scripts/authelia-backend.sh src/AccessGateway.Lldap)" ] && ok "produção, compose, Authelia, Caddy, LLDAP e AccessGateway.Lldap: nenhuma alteração" || bad "arquivos protegidos alterados"
printf '\nRESULTADO identity-lldap: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
