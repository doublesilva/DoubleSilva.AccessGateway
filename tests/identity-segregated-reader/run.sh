#!/usr/bin/env bash
# T09.5.16 — Leitor segregado de identidades (visão sem CPF), papéis de menor privilégio e independência criptográfica do worker (persistência + aplicação, os afetados) contra um PostgreSQL REAL e DESCARTÁVEL (postgres:17-alpine por digest),
# em rede Docker interna, com senha por ARQUIVO e só dados fictícios. NÃO usa nem enxerga o PostgreSQL do Saldo360 (outro contêiner, outra rede).
#   1 build (restore do NuGet, rede padrão) e conferência modelo × migration (has-pending-model-changes)
#   2 script SQL idempotente gerado pelo EF aplicado com psql numa base à parte
#   3 xUnit de domínio, proteção, persistência e aplicação (os afetados) numa rede sem saída; 0 ignorados
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOST_REPO=$(pwd -W 2>/dev/null || pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0
PG=postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24   # postgres:17-alpine
ID="agida-$$"
OUT=.tmp/t09.5.16; mkdir -p "$OUT"; rm -f "$OUT"/*.log
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-pg" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-work" "$ID-sec" > /dev/null 2>&1 || true
}
trap cleanup EXIT
SALDO_BEFORE=$(docker ps -a --filter name=saldo360-postgres --format '{{.ID}} {{.StartedAt}}' 2> /dev/null || true)
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)

docker volume create "$ID-work" > /dev/null; docker volume create "$ID-sec" > /dev/null
docker network create --internal "$ID" > /dev/null
od -An -tx1 -N24 /dev/urandom | tr -d ' \n' | docker run --rm -i -v "$ID-sec:/s" --entrypoint sh "$SDK" -c 'cat > /s/pg.pw; chmod 444 /s/pg.pw'

echo "== 1. build e conferência do modelo"
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj .config src/AccessGateway.Identity src/AccessGateway.Identity.Persistence src/AccessGateway.Identity.Protection src/AccessGateway.Identity.Application src/AccessGateway.Identity.Provisioning tests/AccessGateway.Identity.Tests tests/AccessGateway.Identity.Protection.Tests tests/AccessGateway.Identity.Persistence.Tests tests/AccessGateway.Identity.Application.Tests tests/AccessGateway.Identity.WorkerComposition.Tests src/AccessGateway.Identity.Provisioning.Lldap src/AccessGateway.Lldap scripts/sql | tar xf - -C /w &&
  cd /w && dotnet tool restore > /dev/null &&
  for t in AccessGateway.Identity.Persistence.Tests AccessGateway.Identity.Application.Tests AccessGateway.Identity.WorkerComposition.Tests; do dotnet build tests/$t -c Release --nologo -v q -warnaserror || exit 1; done &&
  dotnet ef migrations has-pending-model-changes --project src/AccessGateway.Identity.Persistence --no-build --configuration Release &&
  dotnet ef migrations script --idempotent --project src/AccessGateway.Identity.Persistence --no-build --configuration Release -o /w/identity.sql' > "$OUT/build.log" 2>&1 \
  && ok "build com -warnaserror; o modelo corresponde à migration (sem mudanças pendentes); script SQL idempotente gerado" || { bad "build/modelo"; tail -15 "$OUT/build.log"; exit 1; }

echo "== PostgreSQL descartável"
docker run -d --name "$ID-pg" --network "$ID" --tmpfs /var/lib/postgresql/data -v "$ID-sec:/s:ro" -e POSTGRES_PASSWORD_FILE=/s/pg.pw "$PG" -c fsync=off > /dev/null
for _ in $(seq 1 60); do docker exec "$ID-pg" pg_isready -U postgres -q && break; sleep 1; done
sleep 2; docker exec "$ID-pg" pg_isready -U postgres -q && ok "PostgreSQL ($(docker exec "$ID-pg" postgres --version | cut -d' ' -f3)) pronto, sem portas publicadas" || { bad "PostgreSQL"; exit 1; }
[ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$ID-pg")" = '{}' ] && ok "nenhuma porta publicada" || bad "porta publicada"

echo "== 2. script SQL idempotente (EF) aplicado com psql"
docker exec "$ID-pg" psql -U postgres -q -c 'CREATE DATABASE scripted' > /dev/null
docker run --rm -v "$ID-work:/w:ro" --entrypoint cat "$SDK" /w/identity.sql | docker exec -i "$ID-pg" psql -U postgres -d scripted -q -v ON_ERROR_STOP=1 > "$OUT/script.log" 2>&1 && ok "script aplicado sem erro" || bad "script: $(tail -3 "$OUT/script.log")"
docker run --rm -v "$ID-work:/w:ro" --entrypoint cat "$SDK" /w/identity.sql | docker exec -i "$ID-pg" psql -U postgres -d scripted -q -v ON_ERROR_STOP=1 > "$OUT/script2.log" 2>&1 && ok "script reaplicado: idempotente" || bad "script 2: $(tail -3 "$OUT/script2.log")"
Q="SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name IN ('identities','username_reservations','provisioning_operations'))||' tabelas, '||(SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN ('identity.identities'::regclass,'identity.username_reservations'::regclass,'identity.provisioning_operations'::regclass))||' gatilhos, '||(SELECT count(*) FROM pg_constraint WHERE contype='c' AND conrelid IN ('identity.identities'::regclass,'identity.username_reservations'::regclass,'identity.provisioning_operations'::regclass))||' checks, '||(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity')||' funções'"
[ "$(docker exec "$ID-pg" psql -U postgres -d scripted -Atc "$Q")" = "3 tabelas, 8 gatilhos, 17 checks, 4 funções" ] && ok "estrutura do script: 3 tabelas, 8 gatilhos, 17 checks, 4 funções" || bad "estrutura: $(docker exec "$ID-pg" psql -U postgres -d scripted -Atc "$Q")"

echo "== 3. xUnit (unitários + banco)"
for T in AccessGateway.Identity.Persistence.Tests AccessGateway.Identity.Application.Tests AccessGateway.Identity.WorkerComposition.Tests; do
  docker run --rm --network "$ID" -v "$ID-work:/w" -v "$ID-sec:/s:ro" -e IDENTITY_PG_HOST="$ID-pg" -e IDENTITY_PG_PASSWORD_FILE=/s/pg.pw "$SDK"     dotnet vstest "/w/tests/$T/bin/Release/net10.0/$T.dll" --logger:"console;verbosity=normal" > "$OUT/tests-$T.log" 2>&1 || true
  echo "-- $T: $(grep -E 'Total tests|Passed:|Failed:|Skipped:' "$OUT/tests-$T.log" | tr -s ' ' | paste -sd' ' -)" | tee -a "$OUT/run.log"
  if grep -qE "^\s+Failed " "$OUT/tests-$T.log"; then bad "$T com falha"; grep -E "^\s+Failed " -A6 "$OUT/tests-$T.log" | head -40; else ok "$T sem falhas"; fi
  grep -qE "^\s+Skipped " "$OUT/tests-$T.log" && bad "$T tem testes ignorados (o banco não foi usado)" || ok "$T sem testes ignorados"
done
docker exec "$ID-pg" psql -U postgres -Atc "SELECT count(*) FROM pg_database WHERE datname ~ '^(ident|app)_'" | grep -qx 0 && ok "bases de teste removidas ao final" || bad "bases de teste restantes"

echo "== segredos e Saldo360"
PW=$(docker run --rm -v "$ID-sec:/s:ro" --entrypoint cat "$SDK" /s/pg.pw)
grep -qF -- "$PW" "$OUT"/build.log "$OUT"/tests-*.log "$OUT"/script.log 2> /dev/null && bad "senha do PostgreSQL nos logs" || ok "senha do PostgreSQL (arquivo) ausente dos logs dos testes e do build"
docker logs "$ID-pg" 2>&1 | grep -qF -- "$PW" && bad "senha no log do PostgreSQL" || ok "senha ausente do log do PostgreSQL"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto (mesmo contêiner e início; rede separada)" || bad "Saldo360 mudou"
[ -z "$(git status --porcelain -- compose.yml compose.lldap.yml authelia caddy lldap scripts/lldap-service-group.sh scripts/lldap-gateway-accounts.sh scripts/authelia-backend.sh src/AccessGateway.Lldap src/AccessGateway.Identity)" ] && ok "produção, LLDAP, Authelia, Caddy e o domínio: nenhuma alteração" || bad "arquivos protegidos alterados"
printf '\nRESULTADO identity-segregated-reader: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
