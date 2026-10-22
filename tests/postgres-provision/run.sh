#!/usr/bin/env bash
# T09.10.4 — Laboratório do provisionamento do PostgreSQL do AccessGateway (deploy/server/provision-postgres.sh): contêineres e volumes DESCARTÁVEIS
# (nomes únicos), diretório /etc de ensaio em .tmp, segredos fictícios gerados pelo próprio script. Prova também que o dono SEM CREATEROLE/SUPERUSER aplica as
# 15 migrations (efbundle real) e depois identity-roles.sql com os papéis pré-criados. Não acessa o Home Server nem o PostgreSQL do Saldo360.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOST_REPO=$(pwd -W 2> /dev/null || pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0
ID="agwprov$$"
OUT=.tmp/t09.10.4; rm -rf "$OUT"; mkdir -p "$OUT/etc/deploy"
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
export AGW_PROV_ETC="$PWD/$OUT/etc" AGW_DB_PORT=$((20000 + $$ % 20000)) AGW_DB_CONTAINER="$ID-pg" AGW_APP_NETWORK="$ID-net" AGW_DB_VOLUME="$ID-vol"
# shellcheck disable=SC2317  # chamada pelo trap
cleanup() {
  AGW_DB_ETC="$(cd "$AGW_PROV_ETC/db" 2> /dev/null && { pwd -W 2> /dev/null || pwd; })" docker compose -p accessgateway-db -f "$AGW_PROV_ETC/db/compose.yml" down -v > /dev/null 2>&1 || true
  docker rm -f "$ID-pg" > /dev/null 2>&1 || true; docker network rm "$ID-net" > /dev/null 2>&1 || true; docker volume rm "$ID-vol" > /dev/null 2>&1 || true
}
trap cleanup EXIT
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres-1 2> /dev/null || echo ausente)
. scripts/lib/images.sh
PG=$(sed -n "s/^PG_IMAGE='\(.*\)'   #.*/\1/p" deploy/server/provision-postgres.sh)
docker image inspect "$PG" > /dev/null 2>&1 || docker pull -q "$PG" > /dev/null
sed -e 's/^#DB_HOST=127.0.0.1/#DB_HOST=127.0.0.1/' deploy/server/deploy.conf.template > "$OUT/etc/deploy/deploy.conf"; chmod 644 "$OUT/etc/deploy/deploy.conf"

echo "== 1. --check (sem escrever)"
bash deploy/server/provision-postgres.sh --check > "$OUT/check.log" 2>&1 && ok "--check aprova entradas e imprime o plano" || bad "--check: $(tail -n 3 "$OUT/check.log")"
[ ! -e "$AGW_PROV_ETC/db" ] && ok "--check não escreveu nada" || bad "--check escreveu"

echo "== 2. --apply"
bash deploy/server/provision-postgres.sh --apply > "$OUT/apply.log" 2>&1 && ok "--apply concluído e validado" || bad "--apply: $(grep FALHA "$OUT/apply.log" | head -n 3)"
grep -E '^\[FALHA\]' "$OUT/apply.log" | tee -a "$OUT/run.log" || true
grep -q "RESULTADO: PostgreSQL do AccessGateway provisionado" "$OUT/apply.log" && ok "relatório final do provisionador" || bad "sem relatório final"
bash deploy/server/provision-postgres.sh --apply > "$OUT/apply2.log" 2>&1 && ok "--apply idempotente (2ª execução)" || bad "2ª execução: $(grep FALHA "$OUT/apply2.log" | head -n 3)"
ADMIN_BEFORE=$(sha256sum "$AGW_PROV_ETC/db/pg-admin.pw" | cut -c1-16); OWNER_BEFORE=$(sha256sum "$AGW_PROV_ETC/deploy/db-owner.pw" | cut -c1-16)
bash deploy/server/provision-postgres.sh --apply > /dev/null 2>&1
[ "$ADMIN_BEFORE $OWNER_BEFORE" = "$(sha256sum "$AGW_PROV_ETC/db/pg-admin.pw" | cut -c1-16) $(sha256sum "$AGW_PROV_ETC/deploy/db-owner.pw" | cut -c1-16)" ] && ok "senhas existentes preservadas entre execuções" || bad "senha regenerada"

grep -q "nenhum esquema funcional criado" "$OUT/apply.log" && grep -q "nenhuma tabela criada" "$OUT/apply.log" && ok "1º --apply: nenhum esquema funcional nem tabela criados antecipadamente" || bad "esquema/tabelas antecipados"
grep -q "superusuário de bootstrap rejeitado por TCP" "$OUT/apply.log" && grep -q "senha incorreta rejeitada" "$OUT/apply.log" && grep -q "PUBLIC sem CONNECT" "$OUT/apply.log" && grep -q "porta publicada somente em loopback" "$OUT/apply.log" && ok "validações do provisionador: bootstrap rejeitado por TCP, senha errada, PUBLIC sem CONNECT, loopback" || bad "validações de segurança"
echo "== 3. deploy.conf"
C="$AGW_PROV_ETC/deploy/deploy.conf"
for kv in "DB_HOST=127.0.0.1" "DB_PORT=$AGW_DB_PORT" "DB_NAME=accessgateway" "DB_OWNER=agw_owner" "DB_OWNER_PASSWORD_FILE=$AGW_PROV_ETC/deploy/db-owner.pw" "COMPOSE_FILE=/etc/accessgateway/deploy/compose.yml" "API_HEALTH_URL=http://127.0.0.1:5700/health/ready" "BACKUP_DIR=/var/backups/accessgateway-db"; do
  [ "$(grep -c "^${kv%%=*}=" "$C")" = 1 ] && grep -qxF "$kv" "$C" && ok "deploy.conf: $kv" || bad "deploy.conf: $kv ($(grep "^${kv%%=*}=" "$C"))"
done
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) echo "[SKIP] modos de arquivo (NTFS): verificados no Linux/servidor" ;; *) [ "$(stat -c %a "$C")" = 600 ] && ok "deploy.conf 0600" || bad "modo do deploy.conf" ;; esac

echo "== 4. migrations + identity-roles.sql pelo dono sem privilégios globais (rede interna)"
echo "== 3a. dump e restauração do banco INICIAL (provisionado, ainda SEM esquema nem histórico de migrations) — o estado de produção antes do primeiro Deploy"
export AGW_BACKUP_DIR="$PWD/$OUT/backups-inicial"
bash deploy/server/accessgateway-db-dump --dump > "$OUT/dump0.log" 2>&1 && ok "dump do banco inicial gerado e verificado" || bad "dump inicial: $(tail -n 2 "$OUT/dump0.log")"
bash deploy/server/accessgateway-db-dump --restore-test > "$OUT/restore0.log" 2>&1 && ok "restauração do banco inicial concluída (sem erro)" || bad "restore-test inicial: $(tail -n 3 "$OUT/restore0.log")"
grep -q "banco INICIAL vazio" "$OUT/restore0.log" && grep -q "sem histórico de migrations nos dois lados: banco inicial vazio, estado válido" "$OUT/restore0.log" && ok "banco inicial vazio e ausência do histórico de migrations tratados como estado VÁLIDO" || bad "relatório do banco inicial: $(cat "$OUT/restore0.log")"
BUNDLE=.tmp/t09.10.1/bundle/efbundle
if [ ! -x "$BUNDLE" ]; then
  mkdir -p .tmp/t09.10.1/clean .tmp/t09.10.1/bundle; git archive HEAD | tar -x -C .tmp/t09.10.1/clean
  docker run --rm -v "$HOST_REPO/.tmp/t09.10.1/clean:/w" -v "$HOST_REPO/.tmp/t09.10.1/bundle:/out" -w /w "$SDK" sh -c 'dotnet tool restore >/dev/null && dotnet restore src/AccessGateway.Identity.Persistence --runtime linux-x64 >/dev/null && dotnet ef migrations bundle --project src/AccessGateway.Identity.Persistence --configuration Release --self-contained --target-runtime linux-x64 --output /out/efbundle --force >/dev/null' > "$OUT/bundle.log" 2>&1
fi
PGPASS_DIR="$OUT/pgp"; mkdir -p "$PGPASS_DIR"
{ printf 'accessgateway-postgres:5432:accessgateway:agw_owner:'; tr -d '\r\n' < "$AGW_PROV_ETC/deploy/db-owner.pw" | sed 's/[\\:]/\\&/g'; printf '\n'; } > "$PGPASS_DIR/pgpass"; chmod 600 "$PGPASS_DIR/pgpass"
docker run --rm --network "$ID-net" -e PGPASSFILE=/pg/pgpass -v "$HOST_REPO/$PGPASS_DIR:/pg:ro" -v "$HOST_REPO/.tmp/t09.10.1/bundle:/bundle:ro" "$SDK" /bundle/efbundle --connection "Host=accessgateway-postgres;Port=5432;Database=accessgateway;Username=agw_owner" > "$OUT/migrate.log" 2>&1 \
  && ok "efbundle (15 migrations) aplicado pelo dono NOSUPERUSER/NOCREATEROLE, autenticado por PGPASSFILE" || bad "efbundle: $(tail -n 4 "$OUT/migrate.log")"
ownerpsql() { cat "$PGPASS_DIR/pgpass" | docker run --rm -i --network "$ID-net" --user 0 -v "$HOST_REPO/scripts/sql:/sql:ro" --entrypoint sh "$PG" -c 'cat > /tmp/pgpass; chmod 600 /tmp/pgpass; PGPASSFILE=/tmp/pgpass exec psql "$@"' sh -h accessgateway-postgres -U agw_owner -d accessgateway -X "$@"; }
ownerpsql -v ON_ERROR_STOP=1 -q -f /sql/identity-roles.sql > "$OUT/roles.log" 2>&1   && ok "identity-roles.sql aplicado DEPOIS das migrations, pelo dono, com os papéis pré-criados (sem CREATEROLE)" || bad "identity-roles.sql: $(tail -n 3 "$OUT/roles.log")"
ownerpsql -v ON_ERROR_STOP=1 -q -f /sql/identity-roles.sql > /dev/null 2>&1 && ok "identity-roles.sql idempotente" || bad "identity-roles.sql não idempotente"
q() { ownerpsql -At -c "$1"; }
[ "$(q "select count(*) from pg_roles where rolname like 'agw\_%' and rolname <> 'agw_owner' and rolname <> 'agw_admin' and not rolcanlogin")" = 6 ] && ok "6 papéis do módulo continuam NOLOGIN (login é habilitado depois, com senha de arquivo)" || bad "papéis"
[ "$(q "select concat(has_table_privilege('agw_authz','identity.authorization_decision_source','SELECT')::int, has_table_privilege('agw_authz','identity.identities','SELECT')::int)")" = 10 ] && ok "agw_authz: SELECT só na visão de decisão (privilégio mínimo preservado)" || bad "agw_authz"
[ "$(q "select has_table_privilege('agw_api_ro','identity.identities','SELECT')::int")" = 0 ] && ok "agw_api_ro sem acesso à tabela de identidades" || bad "agw_api_ro"
[ "$(q "select rolsuper::int + rolcreaterole::int from pg_roles where rolname = current_user")" = 0 ] && ok "dono continua sem SUPERUSER e CREATEROLE depois do esquema criado" || bad "dono"

echo "== 4b. backup consistente e teste de restauração (accessgateway-db-dump)"
export AGW_BACKUP_DIR="$PWD/$OUT/backups"
bash deploy/server/accessgateway-db-dump --dump > "$OUT/dump1.log" 2>&1 && ok "dump consistente gravado e verificado (pg_restore --list)" || bad "dump: $(tail -n 2 "$OUT/dump1.log")"
bash deploy/server/accessgateway-db-dump --restore-test > "$OUT/restore.log" 2>&1 && ok "restauração num PostgreSQL descartável sem rede: estrutura, migrations e contagens idênticas" || bad "restore-test: $(tail -n 3 "$OUT/restore.log")"
grep -q "estrutura restaurada idêntica" "$OUT/restore.log" && grep -q "histórico de migrations restaurado igual" "$OUT/restore.log" && ok "relatório do teste de restauração completo" || bad "relatório incompleto"
for _ in 1 2 3; do bash deploy/server/accessgateway-db-dump --dump > /dev/null 2>&1; sleep 1; done
bash deploy/server/accessgateway-db-dump --prune 2 > "$OUT/prune.log" 2>&1 && [ "$(ls "$AGW_BACKUP_DIR/daily"/*.dump | wc -l)" = 2 ] && ok "retenção: mantém os N dumps mais recentes" || bad "prune"
! docker ps -a --format '{{.Names}}' | grep -q 'agw-restore-test' && ok "contêiner de restauração removido" || bad "contêiner de restauração restou"

echo "== 5. rotação da senha do dono"
OLD=$(sha256sum "$AGW_PROV_ETC/deploy/db-owner.pw" | cut -c1-16)
bash deploy/server/provision-postgres.sh --rotate-owner > "$OUT/rotate.log" 2>&1 && ok "--rotate-owner aplicou e validou" || bad "rotate: $(grep FALHA "$OUT/rotate.log" | head -n 2)"
[ "$OLD" != "$(sha256sum "$AGW_PROV_ETC/deploy/db-owner.pw" | cut -c1-16)" ] && ls "$AGW_PROV_ETC/deploy"/db-owner.pw.prev-* > /dev/null 2>&1 && ok "nova senha gravada; a anterior preservada em .prev-<data>" || bad "rotação"

echo "== 6. segredos e isolamento"
ADMIN=$(tr -d '\r\n' < "$AGW_PROV_ETC/db/pg-admin.pw"); OWNER=$(tr -d '\r\n' < "$AGW_PROV_ETC/deploy/db-owner.pw")
leak=0
for s in "$ADMIN" "$OWNER" "$(tr -d '\r\n' < "$AGW_PROV_ETC"/deploy/db-owner.pw.prev-* | head -c 48)"; do
  grep -rqF "$s" "$OUT"/*.log && leak=1; docker logs "$ID-pg" 2>&1 | grep -qF "$s" && leak=1; docker inspect "$ID-pg" | grep -qF "$s" && leak=1
done
[ "$leak" = 0 ] && ok "nenhuma senha (bootstrap, dono atual e anterior) em logs do laboratório, logs do PostgreSQL ou docker inspect" || bad "senha vazada"
! git ls-files | xargs grep -lE "pg-admin.pw|db-owner.pw" 2> /dev/null | xargs grep -lE "(^|[^0-9a-f])[0-9a-f]{48}([^0-9a-f]|$)" 2> /dev/null | grep -q . && ok "nenhum segredo nos arquivos versionados" || bad "segredo versionado"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres-1 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto" || bad "Saldo360 alterado"
printf '\nRESULTADO postgres-provision: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
