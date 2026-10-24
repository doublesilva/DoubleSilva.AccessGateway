#!/usr/bin/env bash
# T09.10.3 — Laboratório do contrato de deploy do servidor (deploy/server/*): contêineres DESCARTÁVEIS, rede interna, dados e segredos fictícios.
#   1 contrato com stubs (tests/deploy-server/inner.sh): assinatura, TOCTOU, ordem backup→migrations→identity-roles.sql, segredo fora de argv, falhas
#   2 instalador: --check e --apply ensaiado em diretório descartável (AGW_INSTALL_ROOT), permissões e sudoers (visudo)
#   3 PostgreSQL 17 real: o efbundle autenticado por PGPASSFILE (Npgsql) e identity-roles.sql aplicado depois, sem senha em argv
# Não acessa o Home Server, a produção nem o PostgreSQL do Saldo360.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOST_REPO=$(pwd -W 2> /dev/null || pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0
PG=postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24   # postgres:17-alpine
ID="agwdeploy-$$"
OUT=.tmp/t09.10.3; mkdir -p "$OUT"; rm -f "${OUT:?}"/*.log
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
# shellcheck disable=SC2317  # chamada pelo trap
cleanup() { docker rm -f "$ID-pg" "$ID-lab" > /dev/null 2>&1 || true; docker network rm "$ID" > /dev/null 2>&1 || true; docker volume rm "$ID-sec" "$ID-pgp" "$ID-bk" > /dev/null 2>&1 || true; }
trap cleanup EXIT
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres-1 2> /dev/null || echo ausente)

echo "== 1. contrato (stubs)"
SETUP='
set -e
for b in docker psql pg_dump pg_restore; do :; done
[ ! -e /usr/bin/curl ] || mv /usr/bin/curl /usr/bin/curl.real
cat > /usr/bin/docker <<"EOS"
#!/bin/bash
case "$*" in
  *"config --quiet"*) exit 0 ;;
  "network inspect"*) exit 0 ;;
  "ps -a"*) [ -z "${STUB_PS:-}" ] || printf "%b
" "$STUB_PS"; exit 0 ;;
  "port "*bff*) [ -z "${STUB_PORT_BFF:-}" ] || printf "%b
" "$STUB_PORT_BFF"; exit 0 ;;
  "port "*) [ -z "${STUB_PORT:-}" ] || printf "%b
" "$STUB_PORT"; exit 0 ;;
  *"config --services"*) printf "%s
" $STUB_SERVICES; exit 0 ;;
esac
if [ "$1" = run ]; then
  orig="$*"; shift; declare -A map; tool=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -v) rest=${2#*:}; map[${rest%%:*}]=${2%%:*}; shift 2 ;;
      psql|pg_dump|pg_restore|python) tool=$1; shift; break ;;
      *) shift ;;
    esac
  done
  echo "dockerrun ${orig%% $tool*}" >> "$CALLS"
  [ "$tool" != python ] || { echo "python $*" >> "$CALLS"; exit "${STUB_PROBE:-0}"; }
  [ -f "${map[/run/pgpass]:-/nonexistent}" ] || { echo "sem pgpass montado" >&2; exit 1; }
  cp "${map[/run/pgpass]}" "$W_DIR/pgpass.seen"
  echo "$tool $*" >> "$CALLS"
  [ "$tool" != python ] || exit "${STUB_PROBE:-0}"
  [ "$tool" != psql ] || case "$*" in *concat_ws*) printf "%s
" "${STUB_PSQL_OUT:-1|0|4|2|0}"; exit 0 ;; esac
  [ "$tool" = pg_dump ] && { while [ $# -gt 0 ]; do [ "$1" = -f ] && { echo dump > "${map[/backup]}/${2#/backup/}"; break; }; shift; done; }
  exit 0
fi
echo "docker $*" >> "$CALLS"
EOS
cat > /usr/bin/curl <<"EOS"
#!/bin/bash
case "$*" in *write-out*) printf "%s" "$STUB_HTTP"; exit 0 ;; esac
[ "$STUB_HTTP" = 200 ] || exit 22
EOS
cat > /usr/bin/ss <<"EOS"
#!/bin/bash
[ -z "${STUB_SS:-}" ] || printf "%b
" "$STUB_SS"
EOS
chmod 755 /usr/bin/docker /usr/bin/curl /usr/bin/ss
setpriv --reuid=1000 --regid=1000 --clear-groups bash /repo/tests/deploy-server/inner.sh
'
git show 9da4a9f:deploy/server/deploy-accessgateway > "$OUT/contrato-9da4a9f" 2> /dev/null || : > "$OUT/contrato-9da4a9f"   # contrato do primeiro Deploy (falhou em /run noexec)
sed -i 's/\x0D$//' "$OUT/contrato-9da4a9f"
# /run e um filesystem de ESTADO sem exec como no Home Server: /noexec-run (área de confiança) e /noexec-state (para provar a falha cedo)
docker run --rm --name "$ID-lab" --network none --tmpfs /noexec-run:rw,noexec,nosuid,mode=1777 --tmpfs /noexec-state:rw,noexec,nosuid,mode=1777 -v "$HOST_REPO:/repo:ro" -v "$HOST_REPO/$OUT/contrato-9da4a9f:/old/deploy-accessgateway:ro" "$SDK" bash -c "$SETUP" > "$OUT/contract.log" 2>&1 \
  && ok "contrato: todas as verificações do laboratório passaram" || bad "contrato: veja $OUT/contract.log"
grep -E "^\[FAIL\]|RESULTADO" "$OUT/contract.log" | tee -a "$OUT/run.log" || true
grep -c '^\[PASS\]' "$OUT/contract.log" | xargs -I{} printf '       %s verificações do contrato aprovadas\n' {} | tee -a "$OUT/run.log"

echo "== 2. instalador (ensaio em diretório descartável)"
INSTALL='
set -e
mkdir -p /stage && cp /repo/deploy/server/deploy-accessgateway /repo/deploy/server/compose.accessgateway-app.yml /repo/deploy/server/sudoers-deploy-accessgateway /repo/deploy/server/deploy.conf.template /repo/deploy/server/install-deploy-infra.sh /stage/
openssl genrsa 3072 2>/dev/null | openssl rsa -pubout -out /stage/release-signing-public.pem 2>/dev/null
cd /stage && ./install-deploy-infra.sh --check
AGW_INSTALL_ROOT=/ens ./install-deploy-infra.sh --apply
AGW_INSTALL_ROOT=/ens ./install-deploy-infra.sh --apply >/dev/null    # idempotência
echo "--- permissões"
stat -c "%a %U:%G %n" /ens/srv/accessgateway-deploy /ens/etc/accessgateway/deploy /ens/etc/accessgateway/deploy/secrets /ens/etc/accessgateway/app/secrets /ens/var/lib/accessgateway-deploy /ens/var/backups/accessgateway-db /ens/usr/local/sbin/deploy-accessgateway /ens/etc/accessgateway/deploy/deploy.conf /ens/etc/accessgateway/deploy/release-signing-public.pem /ens/etc/sudoers.d/deploy-accessgateway
echo "--- mutação: sudoers com ALL"; printf "deploy ALL=(ALL) NOPASSWD: ALL\n" > /stage/sudoers-deploy-accessgateway; ./install-deploy-infra.sh --check && echo "ACEITOU (erro)" || echo "recusado"
'
docker run --rm --network none -v "$HOST_REPO:/repo:ro" "$SDK" bash -c "$INSTALL" > "$OUT/installer.log" 2>&1 || true
grep -q "chave pública: PEM válido" "$OUT/installer.log" && ok "instalador: chave pública PEM validada e fingerprint impresso" || bad "instalador: chave"
grep -q "sudoers: uma única regra NOPASSWD" "$OUT/installer.log" && ok "instalador: sudoers restrito (uma regra, sem ALL)" || bad "instalador: sudoers"
# compose: validado com o Docker do anfitrião (o contêiner do laboratório não tem docker)
HS=.tmp/t09.10.3/hoststage; rm -rf "$HS"; mkdir -p "$HS"; cp deploy/server/deploy-accessgateway deploy/server/compose.accessgateway-app.yml deploy/server/sudoers-deploy-accessgateway deploy/server/deploy.conf.template deploy/server/install-deploy-infra.sh "$HS/"
openssl genrsa 3072 2> /dev/null | openssl rsa -pubout -out "$HS/release-signing-public.pem" 2> /dev/null
env -u MSYS_NO_PATHCONV bash "$HS/install-deploy-infra.sh" --check > "$OUT/host-check.log" 2>&1 || true
grep -q "serviços: accessgateway-api accessgateway-bff" "$OUT/host-check.log" && ok "instalador: compose válido, só com API e BFF" || bad "instalador: compose ($(grep -i compose "$OUT/host-check.log" | head -n 2))"
grep -q "compose: worker ausente" "$OUT/host-check.log" && ok "instalador: worker ausente do compose" || bad "instalador: worker"
grep -E "^(750|755|700|644|440) " "$OUT/installer.log" > "$OUT/perms.txt" || true
for want in "750 .*accessgateway-deploy" "700 .*deploy/secrets" "700 .*app/secrets" "700 .*var/lib/accessgateway-deploy" "700 .*var/backups" "755 .*sbin/deploy-accessgateway" "644 .*deploy.conf" "644 .*release-signing-public.pem" "440 .*sudoers.d/deploy-accessgateway"; do
  grep -qE "$want" "$OUT/perms.txt" && ok "permissão esperada: $want" || bad "permissão: $want"
done
grep -q "recusado" "$OUT/installer.log" && ok "mutação: sudoers com ALL recusado pelo instalador" || bad "mutação sudoers"
. scripts/lib/images.sh
VS='apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq sudo >/dev/null 2>&1; visudo -cf /s/sudoers-deploy-accessgateway; printf "deploy ALL=(root) NOPASSWD: /usr/local/sbin/x *
BROKEN LINE (
" > /tmp/bad; visudo -cf /tmp/bad && echo ACEITOU_ERRO || echo RECUSADO_OK'
docker run --rm -v "$HOST_REPO/deploy/server:/s:ro" "$UBUNTU_IMAGE" bash -c "$VS" > "$OUT/visudo.log" 2>&1 || true
grep -q "parsed OK" "$OUT/visudo.log" && ok "visudo -cf aprova o sudoers real" || bad "visudo: $(tail -n 3 "$OUT/visudo.log")"
grep -q "RECUSADO_OK" "$OUT/visudo.log" && ok "visudo -cf recusa sudoers quebrado" || bad "visudo não recusou"

echo "== 3. PostgreSQL 17 real: PGPASSFILE + efbundle + identity-roles.sql"
SECRET='Lab:Pw\Fict-'"$(od -An -tx1 -N6 /dev/urandom | tr -d ' \n')"
docker network create --internal "$ID" > /dev/null
docker volume create "$ID-sec" > /dev/null
docker volume create "$ID-bk" > /dev/null
docker run --rm -v "$ID-sec:/s" -e P="$SECRET" --entrypoint sh "$SDK" -c 'printf %s "$P" > /s/pg.pw; chmod 444 /s/pg.pw' > /dev/null
docker run -d --name "$ID-pg" --network "$ID" --network-alias db.lab --tmpfs /var/lib/postgresql/data -e POSTGRES_USER=agw_owner -e POSTGRES_DB=agw_lab -e POSTGRES_PASSWORD_FILE=/s/pg.pw -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256" -v "$ID-sec:/s:ro" "$PG" -c fsync=off > /dev/null
for _ in $(seq 1 30); do docker exec "$ID-pg" pg_isready -U agw_owner -q 2> /dev/null && break; sleep 1; done
docker exec "$ID-pg" pg_isready -U agw_owner -q && ok "PostgreSQL 17 descartável pronto (scram-sha-256)" || { bad "PostgreSQL"; exit 1; }
BUNDLE=.tmp/t09.10.1/bundle/efbundle
if [ ! -x "$BUNDLE" ]; then
  mkdir -p .tmp/t09.10.1/clean .tmp/t09.10.1/bundle
  git archive HEAD | tar -x -C .tmp/t09.10.1/clean
  docker run --rm -v "$HOST_REPO/.tmp/t09.10.1/clean:/w" -v "$HOST_REPO/.tmp/t09.10.1/bundle:/out" -w /w "$SDK" sh -c 'dotnet tool restore >/dev/null && dotnet restore src/AccessGateway.Identity.Persistence --runtime linux-x64 >/dev/null && dotnet ef migrations bundle --project src/AccessGateway.Identity.Persistence --configuration Release --self-contained --target-runtime linux-x64 --output /out/efbundle --force >/dev/null' > "$OUT/bundle.log" 2>&1
fi
MIG='
set -e
# pgpass no formato do contrato (escape de ":" e "\"); a conexão NÃO tem senha
{ printf "db.lab:*:agw_lab:agw_owner:"; tr -d "\r\n" < /s/pg.pw | sed "s/[\\\\:]/\\\\&/g"; printf "\n"; } > /tmp/pgpass; chmod 600 /tmp/pgpass
PGPASSFILE=/tmp/pgpass /bundle/efbundle --connection "Host=db.lab;Database=agw_lab;Username=agw_owner" 2>&1 | tail -n 3
'
docker run --rm --network "$ID" -v "$ID-sec:/s:ro" -v "$HOST_REPO/.tmp/t09.10.1/bundle:/bundle:ro" "$SDK" bash -c "$MIG" > "$OUT/migrate.log" 2>&1 \
  && ok "efbundle aplicou as migrations autenticando por PGPASSFILE (sem senha na conexão)" || bad "efbundle com PGPASSFILE: $(tail -n 3 "$OUT/migrate.log")"
[ "$(docker exec "$ID-pg" psql -U agw_owner -d agw_lab -Atc "select count(*) from identity.__ef_migrations_history")" = 16 ] && ok "16 migrations registradas no banco descartável" || bad "contagem de migrations"
# pgpass no volume (mesmo formato do contrato); o cliente PostgreSQL roda em contêiner, como root, com o arquivo montado somente leitura
docker volume create "$ID-pgp" > /dev/null; docker volume create "$ID-bk" > /dev/null
PGGEN='{ printf "db.lab:5432:agw_lab:agw_owner:"; tr -d "\\r\\n" < /s/pg.pw | sed "s/[\\\\:]/\\\\&/g"; printf "\\n"; } > /o/pgpass; chmod 600 /o/pgpass'
docker run --rm -v "$ID-pgp:/o" -v "$ID-sec:/s:ro" "$SDK" bash -c "$PGGEN" > /dev/null
PGC=(docker run --rm --network "$ID" --user 0 -e PGPASSFILE=/run/pgp/pgpass -v "$ID-pgp:/run/pgp:ro")
"${PGC[@]}" -v "$HOST_REPO/scripts/sql:/sql:ro" "$PG" psql -h db.lab -p 5432 -U agw_owner -d agw_lab -v ON_ERROR_STOP=1 -q -f /sql/identity-roles.sql > "$OUT/roles.log" 2>&1 \
  && ok "identity-roles.sql aplicado DEPOIS das migrations (cliente em contêiner, PGPASSFILE)" || bad "identity-roles.sql: $(tail -n 3 "$OUT/roles.log")"
"${PGC[@]}" -v "$HOST_REPO/scripts/sql:/sql:ro" "$PG" psql -h db.lab -p 5432 -U agw_owner -d agw_lab -v ON_ERROR_STOP=1 -q -f /sql/identity-roles.sql > /dev/null 2>&1 \
  && ok "identity-roles.sql idempotente (reaplicado)" || bad "identity-roles.sql não idempotente"
"${PGC[@]}" -v "$ID-bk:/backup" "$PG" sh -c 'pg_dump -h db.lab -p 5432 -U agw_owner -Fc -f /backup/t.dump agw_lab && pg_restore --list /backup/t.dump >/dev/null' > "$OUT/dump.log" 2>&1 \
  && ok "pg_dump + pg_restore --list pelo cliente em contêiner (PGPASSFILE, sem senha em argv)" || bad "pg_dump em contêiner: $(tail -n 2 "$OUT/dump.log")"
[ "$(docker exec "$ID-pg" psql -U agw_owner -d agw_lab -Atc "select count(*) from pg_roles where rolname in ('agw_api','agw_api_ro','agw_worker','agw_monitor','agw_invite','agw_authz')")" = 6 ] && ok "6 papéis do AccessGateway criados (incl. agw_authz)" || bad "papéis"
grep -qF "$SECRET" "$OUT"/*.log && bad "a senha aparece nos logs do laboratório" || ok "senha ausente de todos os logs do laboratório"
docker logs "$ID-pg" 2>&1 | grep -qF "$SECRET" && bad "senha no log do PostgreSQL" || ok "senha ausente do log do PostgreSQL"

echo "== 4. isolamento"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres-1 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto" || bad "Saldo360 alterado"
printf '\nRESULTADO deploy-server: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
