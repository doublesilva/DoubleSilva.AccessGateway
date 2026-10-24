#!/usr/bin/env bash
# Executado DENTRO do contêiner descartável, como usuário não root (uid 1000): exercita deploy/server/deploy-accessgateway com stubs de docker/psql/pg_dump/curl.
# Dados fictícios. Nada real é tocado.
set -u
W=/tmp/w; rm -rf "$W"; mkdir -p "$W"/{stage,run,state,backup,conf,rel/scripts/sql,bin,app/secrets/api,app/secrets/bff}
export AGW_APP_ETC="$W/app" AGW_DEPLOY_CONF="$W/conf/deploy.conf" AGW_DEPLOY_STAGE="$W/stage" AGW_DEPLOY_STATE="$W/state" AGW_DEPLOY_RUN="/noexec-run" AGW_HEALTH_TRIES=2 AGW_HEALTH_SLEEP=0
C=/repo/deploy/server/deploy-accessgateway
SHA=$(printf 'ab%.0s' $(seq 1 20)); SHA2=$(printf 'cd%.0s' $(seq 1 20))
SECRET='Lab:Pw\Fict1cia-9x'
LOG="$W/calls.log"
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
expect_fail() { # descrição, trecho esperado da mensagem, comando...
  local d=$1 m=$2; shift 2
  out=$("$@" 2>&1); rc=$?
  if [ "$rc" != 0 ] && printf '%s' "$out" | grep -q -- "$m"; then ok "$d"; else bad "$d (rc=$rc: $(printf '%s' "$out" | tail -n 2 | tr '\n' ' '))"; fi
}

# --- chaves e artefatos fictícios ---
openssl genrsa -out "$W/sign.key" 3072 2> /dev/null; openssl rsa -in "$W/sign.key" -pubout -out "$W/conf/pub.pem" 2> /dev/null
openssl genrsa -out "$W/other.key" 3072 2> /dev/null
printf 'select 1;\n' > "$W/rel/scripts/sql/identity-roles.sql"; tar -czf "$W/rel.tar.gz" -C "$W/rel" .
cat > "$W/efbundle.src" << 'EOS'
#!/usr/bin/env bash
echo "efbundle exec=$0 dirmode=$(stat -c %a "$(dirname "$0")") filemode=$(stat -c %a "$0") sha=$(sha256sum "$0" | cut -d" " -f1) HOME=${HOME:-} TMPDIR=${TMPDIR:-} EXTRACT=${DOTNET_BUNDLE_EXTRACT_BASE_DIR:-} args=$* pgpassfile_set=${PGPASSFILE:+yes}" >> "$CALLS"
[ -z "${PGPASSFILE:-}" ] || cp "$PGPASSFILE" "$W_DIR/pgpass.seen"
[ "${EFBUNDLE_FAIL:-0}" = 0 ] || exit 1
EOS
mk_stage() { # sha
  rm -f "$W"/stage/*
  cp "$W/rel.tar.gz" "$W/stage/accessgateway-release.tar.gz"; cp "$W/efbundle.src" "$W/stage/efbundle"
  printf 'protocol=1\ncommit=%s\nrelease_sha256=%s\nefbundle_sha256=%s\n' "$1" "$(sha256sum "$W/stage/accessgateway-release.tar.gz" | cut -d' ' -f1)" "$(sha256sum "$W/stage/efbundle" | cut -d' ' -f1)" > "$W/stage/accessgateway-release-manifest.txt"
  openssl dgst -sha256 -sign "${2:-$W/sign.key}" -out "$W/stage/accessgateway-release-manifest.sig" "$W/stage/accessgateway-release-manifest.txt"
}
cp /repo/deploy/server/compose.accessgateway-app.yml "$W/conf/compose.yml"
printf '%s' "$SECRET" > "$W/conf/db.pw"; chmod 600 "$W/conf/db.pw"
cat > "$W/conf/deploy.conf" << EOC
COMPOSE_FILE=$W/conf/compose.yml
SIGNING_PUBKEY=$W/conf/pub.pem
BACKUP_DIR=$W/backup
API_HEALTH_URL=http://127.0.0.1:5700/health/ready
BFF_HEALTH_URL=http://127.0.0.1:5800/bff/user
DB_OWNER=agw_owner
DB_OWNER_PASSWORD_FILE=$W/conf/db.pw
DB_HOST=db.lab
DB_NAME=agw_lab
DB_PORT=15432
PG_CLIENT_IMAGE=postgres:17-alpine
EOC
chmod 640 "$W/conf/deploy.conf"; chmod 644 "$W/conf/compose.yml" "$W/conf/pub.pem"

# --- stubs (PATH do contrato é fixo: /usr/bin primeiro; os stubs ficam em /usr/local/lab-bin e o contrato os enxerga via links em /usr/bin, criados no setup) ---
export CALLS="$LOG" W_DIR="$W" STUB_SERVICES="accessgateway-api accessgateway-bff" STUB_HTTP=200

run_ok() { : > "$LOG"; rm -f "$W/pgpass.seen"; "$@"; }

for f in db-api-ro.pw db-api.pw db-invite.pw db-authz.pw idempotency-hmac.key cpf-hmac.key; do printf x > "$W/app/secrets/api/$f"; chmod 640 "$W/app/secrets/api/$f"; done
printf x > "$W/app/secrets/bff/bff-client.secret"; chmod 640 "$W/app/secrets/bff/bff-client.secret"; printf "A=1
" > "$W/app/api.env"; printf "A=1
" > "$W/app/bff.env"; chmod 644 "$W/app/api.env" "$W/app/bff.env"
echo "== modos sem efeito"
[ "$($C --protocol-version)" = 1 ] && ok "--protocol-version = 1" || bad "protocolo"
$C --plan "$SHA" api+bff | grep -q "worker" && ok "--plan descreve a sequência e declara que o worker não é construído" || bad "--plan"
$C --plan "$SHA" bff | grep -q "alvo: bff" && ok "--plan aceita alvo bff" || bad "--plan bff"
expect_fail "SHA inválido recusado" "commit inválido" $C --plan abc
expect_fail "SHA maiúsculo recusado" "commit inválido" $C --apply "${SHA^^}"
expect_fail "alvo worker recusado" "alvo inválido" $C --plan "$SHA" worker
expect_fail "modo desconhecido recusado" "uso:" $C --deploy-all
expect_fail "sem argumentos recusado" "uso:" $C

echo "== preflight"
mk_stage "$SHA"
run_ok $C --preflight "$SHA" > "$W/o.txt" 2>&1 && grep -q "preflight OK" "$W/o.txt" && ok "preflight com release assinada válida" || { bad "preflight válido"; cat "$W/o.txt"; }
[ -z "$(ls /noexec-run)" ] && [ -z "$(ls -d "$W"/state/exec.* 2> /dev/null)" ] && ok "áreas temporárias (confiança e execução) removidas ao sair" || bad "sobrou lixo em /run ou no diretório de execução"
grep -q "psql" "$LOG" && ok "preflight consultou o banco (select 1)" || bad "sem consulta ao banco"
! grep -qE "pg_dump|efbundle|compose (build|up)" "$LOG" && ok "preflight sem efeito (sem backup, migration, build ou up)" || bad "preflight teve efeito"

echo "== integridade e confiança"
mk_stage "$SHA"; printf 'x' >> "$W/stage/efbundle"
expect_fail "efbundle adulterado recusado" "manifesto não corresponde" $C --preflight "$SHA"
mk_stage "$SHA"; printf 'x' >> "$W/stage/accessgateway-release.tar.gz"
expect_fail "release adulterada recusada" "manifesto não corresponde" $C --preflight "$SHA"
mk_stage "$SHA"; sed -i 's/^protocol=1/protocol=2/' "$W/stage/accessgateway-release-manifest.txt"
expect_fail "manifesto alterado recusado (assinatura)" "assinatura do manifesto inválida" $C --preflight "$SHA"
mk_stage "$SHA" "$W/other.key"
expect_fail "assinado por outra chave recusado" "assinatura do manifesto inválida" $C --preflight "$SHA"
mk_stage "$SHA"
expect_fail "commit diferente do manifesto recusado" "manifesto não corresponde" $C --preflight "$SHA2"
mk_stage "$SHA"; rm "$W/stage/efbundle"; ln -s "$W/rel.tar.gz" "$W/stage/efbundle"
expect_fail "link simbólico no staging recusado" "link simbólico" $C --preflight "$SHA"
mk_stage "$SHA"; rm "$W/stage/accessgateway-release-manifest.sig"
expect_fail "assinatura ausente recusada" "ausente" $C --preflight "$SHA"
mk_stage "$SHA"; head -c 600 /dev/zero > "$W/stage/accessgateway-release-manifest.txt"
expect_fail "manifesto acima do limite recusado" "excede o limite" $C --preflight "$SHA"

echo "== configuração"
mk_stage "$SHA"
mv "$W/app/api.env" "$W/app/api.env.x"; expect_fail "api.env ausente recusado no preflight" "ausente" $C --preflight "$SHA"; mv "$W/app/api.env.x" "$W/app/api.env"
mv "$W/app/secrets/bff/bff-client.secret" "$W/app/secrets/bff/x"; expect_fail "segredo do BFF ausente recusado (alvo api+bff)" "ausente" $C --preflight "$SHA" api+bff
run_ok $C --preflight "$SHA" api > /dev/null 2>&1 && ok "alvo api não exige o segredo do BFF" || bad "alvo api exigiu segredo do BFF"; mv "$W/app/secrets/bff/x" "$W/app/secrets/bff/bff-client.secret"
mv "$W/app/secrets/api/db-authz.pw" "$W/app/secrets/api/x"; expect_fail "senha do papel agw_authz ausente recusada" "ausente" $C --preflight "$SHA" api; mv "$W/app/secrets/api/x" "$W/app/secrets/api/db-authz.pw"
chmod 666 "$W/conf/deploy.conf"; expect_fail "deploy.conf gravável por outros recusado" "gravável" $C --preflight "$SHA"; chmod 640 "$W/conf/deploy.conf"
chmod 644 "$W/conf/deploy.conf"; expect_fail "deploy.conf legível por outros recusado (exige 0600/0640)" "permissões abertas" $C --preflight "$SHA"; chmod 600 "$W/conf/deploy.conf"; run_ok $C --preflight "$SHA" > /dev/null 2>&1 && ok "deploy.conf 0600 aceito" || bad "deploy.conf 0600"
chmod 640 "$W/conf/db.pw"; expect_fail "senha do banco legível pelo grupo recusada (exige 0600/0400)" "permissões abertas" $C --preflight "$SHA"; chmod 600 "$W/conf/db.pw"
chmod 666 "$W/conf/pub.pem"; expect_fail "chave pública gravável recusada" "gravável" $C --preflight "$SHA"; chmod 644 "$W/conf/pub.pem"
chmod 666 "$W/conf/compose.yml"; expect_fail "compose gravável recusado" "gravável" $C --preflight "$SHA"; chmod 644 "$W/conf/compose.yml"
cp "$W/conf/deploy.conf" "$W/conf/deploy.conf.ok"; sed -i '/^DB_HOST=/d;/^DB_NAME=/d' "$W/conf/deploy.conf"
expect_fail "DB_HOST/DB_NAME pendentes: falha fechada" "parameter null or not set\|não definido\|DB_HOST" $C --preflight "$SHA"; cp "$W/conf/deploy.conf.ok" "$W/conf/deploy.conf"
STUB_SERVICES="accessgateway-api accessgateway-bff accessgateway-identity-worker" expect_fail "serviço fora da lista (worker) recusado" "serviço não permitido" $C --preflight "$SHA"
STUB_SERVICES="accessgateway-api accessgateway-bff caddy" expect_fail "serviço caddy recusado" "serviço não permitido" $C --preflight "$SHA"
mv "$W/conf/db.pw" "$W/conf/db.pw.x"; expect_fail "arquivo de senha ausente recusado" "ausente" $C --preflight "$SHA"; mv "$W/conf/db.pw.x" "$W/conf/db.pw"

echo "== apply: ordem, segredo, estado"
mk_stage "$SHA"
run_ok $C --apply "$SHA" > "$W/o.txt" 2>&1; rc=$?
[ "$rc" = 0 ] && grep -q "deploy OK" "$W/o.txt" && ok "apply completo (stubs)" || { bad "apply (rc=$rc)"; cat "$W/o.txt"; }
seq_names=$(grep -oE "^(pg_dump|efbundle|psql .*identity-roles|docker compose.* build|docker compose.* up)" "$LOG" | sed -E 's/^psql.*/roles/;s/^docker compose.* build/build/;s/^docker compose.* up/up/' | tr '\n' ' ')
[ "$seq_names" = "pg_dump efbundle roles build up " ] && ok "ordem: backup -> migrations -> identity-roles.sql -> build -> up" || bad "ordem incorreta: $seq_names"
grep -q "pg_restore --list" "$LOG" && ok "backup validado com pg_restore --list antes das migrations" || bad "backup não validado"
grep "^efbundle" "$LOG" | grep -q "exec=$W/state/exec\." && ! grep "^efbundle" "$LOG" | grep -qE "exec=($W/stage|/noexec-run)" && ok "efbundle executado de um diretório PRIVADO com execução (estado), nunca do staging nem do /run noexec" || bad "efbundle executado do lugar errado: $(grep '^efbundle' "$LOG" | cut -c1-120)"
grep "^efbundle" "$LOG" | grep -q "dirmode=700 filemode=500" && ok "diretório de execução 0700 e binário 0500 (somente root)" || bad "modos do diretório/binário de execução"
grep "^efbundle" "$LOG" | grep -q "sha=$(sha256sum "$W/stage/efbundle" | cut -d' ' -f1)" && ok "o binário executado tem o MESMO sha256 do efbundle assinado no manifesto" || bad "sha do binário executado diverge"
grep "^efbundle" "$LOG" | grep -qE "HOME=$W/state/exec\.[^ ]+/home TMPDIR=$W/state/exec\.[^ ]+/tmp EXTRACT=$W/state/exec\.[^ ]+/extract" && ok "HOME, TMPDIR e a extração do bundle .NET apontam para o diretório de execução (nenhum uso de /run ou /tmp noexec)" || bad "ambiente do efbundle: $(grep '^efbundle' "$LOG" | cut -c1-260)"
grep "^efbundle" "$LOG" | grep -q "pgpassfile_set=yes" && ok "migrations receberam a senha por PGPASSFILE" || bad "sem PGPASSFILE"
grep "^efbundle" "$LOG" | grep -q "Port=15432" && ok "migrations usam a porta do deploy.conf" || bad "porta"
grep "^efbundle" "$LOG" | grep -q "Password" && bad "Password na linha de comando do efbundle" || ok "sem 'Password' na linha de comando das migrations"
grep -q "^dockerrun .*--network host .*--user 0 .*:/run/pgpass:ro" "$LOG" && ok "cliente PostgreSQL em contêiner: rede do host, root, pgpass montado somente leitura" || bad "forma do docker run"
! grep -qF "Pw" "$LOG" && ok "senha ausente de TODAS as chamadas registradas (argv)" || bad "senha apareceu em argv"
grep -qxF 'db.lab:15432:agw_lab:agw_owner:Lab\:Pw\\Fict1cia-9x' "$W/pgpass.seen" && ok "PGPASSFILE host:porta:banco:usuário e escape de ':' e '\' (formato libpq)" || bad "PGPASSFILE: $(cat "$W/pgpass.seen" 2>/dev/null)"
! grep -rqF "Fict1cia" "$W/o.txt" && ok "senha ausente da saída do contrato" || bad "senha na saída"
! grep -q "identity-worker" "$LOG" && ok "worker nunca construído nem iniciado" || bad "worker apareceu"
grep -E "compose.* (build|up)" "$LOG" | grep -vq "accessgateway-api accessgateway-bff" && bad "build/up fora dos serviços do alvo" || ok "build/up somente de accessgateway-api e accessgateway-bff"
[ "$(cat "$W/state/deployed-sha")" = "$SHA" ] && ok "versão implantada registrada em STATE_DIR (fora do staging)" || bad "deployed-sha"
ls "$W/backup"/*.dump > /dev/null 2>&1 && ok "backup gravado em BACKUP_DIR" || bad "sem backup"
[ -z "$(ls /noexec-run)" ] && [ -z "$(ls -d "$W"/state/exec.* 2> /dev/null)" ] && ok "diretórios temporários removidos" || bad "lixo temporário"

echo "== /run noexec: reprodução do defeito do primeiro Deploy e correção"
echo '#!/bin/sh' > /noexec-run/probe.sh; chmod +x /noexec-run/probe.sh
/noexec-run/probe.sh 2> /dev/null && bad "o /run de laboratório PERMITE exec (ambiente não equivalente ao servidor)" || ok "ambiente equivalente: /run de laboratório é noexec (execução recusada)"; rm -f /noexec-run/probe.sh
if [ -s /old/deploy-accessgateway ]; then
  mk_stage "$SHA"; : > "$LOG"; chmod 755 /old/deploy-accessgateway 2> /dev/null || true
  out=$(bash /old/deploy-accessgateway --apply "$SHA" 2>&1); rc=$?
  { [ "$rc" != 0 ] && grep -q 'etapa "migrations' <<< "$out" && ! grep -q "^compose.* up\|docker compose.* up" "$LOG"; } && ok "REPRODUZIDO: o contrato do primeiro Deploy (9da4a9f) falha em /run noexec na etapa migrations (rc=$rc) e não sobe nada" || bad "contrato antigo não reproduziu a falha (rc=$rc): $(tail -n 2 <<< "$out")"
else bad "contrato 9da4a9f indisponível para a reprodução"; fi
mk_stage "$SHA"; : > "$LOG"; run_ok $C --apply "$SHA" > "$W/o.txt" 2>&1; rc=$?
{ [ "$rc" = 0 ] && grep -q "deploy OK" "$W/o.txt"; } && ok "CORRIGIDO: o mesmo --apply conclui com /run noexec (rc=0)" || { bad "apply com /run noexec (rc=$rc)"; tail -n 3 "$W/o.txt"; }
echo "== filesystem de estado noexec: falha cedo, sem alterar nada"
mk_stage "$SHA"; : > "$LOG"
out=$(AGW_DEPLOY_STATE=/noexec-state $C --preflight "$SHA" 2>&1); rc=$?
{ [ "$rc" != 0 ] && grep -q "sem permissão de execução (noexec)" <<< "$out"; } && ok "preflight reprova cedo quando o diretório de execução é noexec (mensagem clara, rc=$rc)" || bad "preflight com estado noexec (rc=$rc): $out"
out=$(AGW_DEPLOY_STATE=/noexec-state $C --apply "$SHA" 2>&1); rc=$?
{ [ "$rc" != 0 ] && ! grep -qE "^(pg_dump|efbundle|psql)|compose.* (build|up)" "$LOG" && [ -z "$(ls -d /noexec-state/exec.* 2> /dev/null)" ]; } && ok "apply com estado noexec: nada foi feito (sem backup, migration, build ou up) e nenhuma sobra temporária" || bad "apply com estado noexec (rc=$rc)"
echo "== artefato inválido nunca é executado"
for what in efbundle release manifesto assinatura; do
  mk_stage "$SHA"; : > "$LOG"
  case $what in efbundle) printf x >> "$W/stage/efbundle" ;; release) printf x >> "$W/stage/accessgateway-release.tar.gz" ;; manifesto) sed -i 's/^protocol=1/protocol=2/' "$W/stage/accessgateway-release-manifest.txt" ;; assinatura) mk_stage "$SHA" "$W/other.key" ;; esac
  $C --apply "$SHA" > "$W/o.txt" 2>&1; rc=$?
  { [ "$rc" != 0 ] && ! grep -q "^efbundle" "$LOG" && ! grep -qE "^(pg_dump|psql)|compose.* (build|up)" "$LOG" && [ -z "$(ls /noexec-run)" ]; } && ok "$what inválido: apply recusado (rc=$rc), efbundle NÃO executado, sem dump/migration/build/up e sem sobras" || bad "$what inválido (rc=$rc)"
done
echo "== alvos"
mk_stage "$SHA"; run_ok $C --apply "$SHA" bff > "$W/o.txt" 2>&1
! grep -qE "pg_dump|efbundle|identity-roles" "$LOG" && grep -q "up -d --no-deps accessgateway-bff$" "$LOG" && ok "alvo bff: sem backup/migrations/roles; sobe só o BFF" || bad "alvo bff"
mk_stage "$SHA"; run_ok $C --apply "$SHA" api > "$W/o.txt" 2>&1
grep -q "up -d --no-deps accessgateway-api$" "$LOG" && grep -q "^efbundle" "$LOG" && ok "alvo api: migrations + sobe só a API" || bad "alvo api"

echo "== falhas"
mk_stage "$SHA"; echo "$SHA2" > "$W/state/deployed-sha"
EFBUNDLE_FAIL=1 run_ok $C --apply "$SHA" > "$W/o.txt" 2>&1; rc=$?
[ "$rc" != 0 ] && grep -q 'FALHA na etapa "migrations' "$W/o.txt" && grep -q "backup:" "$W/o.txt" && ok "falha na migration: etapa e backup informados" || bad "falha migration: $(tail -3 "$W/o.txt")"
! grep -qE "identity-roles|compose.* (build|up)" "$LOG" && [ "$(cat "$W/state/deployed-sha")" = "$SHA2" ] && ok "após falha da migration: sem roles, sem build/up, versão anterior preservada" || bad "continuou após falha"
mk_stage "$SHA"; run_ok env STUB_HTTP=500 $C --apply "$SHA" > "$W/o.txt" 2>&1; rc=$?
[ "$rc" = 3 ] && grep -q "compose.* stop accessgateway-api accessgateway-bff" "$LOG" && ok "saúde reprovada: serviços do alvo parados e saída 3" || bad "falha de saúde (rc=$rc)"
[ "$(cat "$W/state/deployed-sha")" = "$SHA2" ] && ok "saúde reprovada: versão implantada NÃO atualizada" || bad "deployed-sha atualizado indevidamente"
mk_stage "$SHA"; : > "$LOG"; exec 8> "$W/state/deploy.lock"; flock -n 8
out=$($C --apply "$SHA" 2>&1); rc=$?; exec 8>&-
[ "$rc" != 0 ] && printf '%s' "$out" | grep -q "outro deploy" && ok "deploy concorrente recusado (flock)" || bad "lock (rc=$rc)"

echo "== diagnose (somente leitura, sem release)"
mkdir -p "$W/app/tls" "$W/app/secrets/api/cpf-encryption" "$W/backup/daily"; printf x > "$W/app/tls/gateway-ca.pem"; printf x > "$W/app/secrets/api/cpf-encryption/k.key"
printf 'AdminApi__Authentication__Issuer=https://auth.lab.test
' > "$W/app/api.env"; chmod 700 "$W/backup"; printf d > "$W/backup/daily/accessgateway-20260101T000000Z.dump"
: > "$LOG"; STUB_PSQL_OUT='1|0|4|2|0' $C --diagnose > "$W/diag.txt" 2>&1; rc=$?
[ "$rc" = 0 ] && grep -q "diagnóstico OK" "$W/diag.txt" && ok "--diagnose aprova o ambiente completo (sem release)" || { bad "--diagnose (rc=$rc)"; grep FALHA "$W/diag.txt"; }
! grep -qE "efbundle|pg_dump|compose.* (up|build)|identity-roles" "$LOG" && ok "--diagnose não aplica migrations, não faz backup nem inicia serviços" || bad "--diagnose teve efeito"
STUB_PSQL_OUT='1|1|4|2|0' $C --diagnose 2>&1 | grep -q "o dono tem privilégios globais" && ok "dono com privilégio global é reprovado" || bad "dono privilegiado aceito"
STUB_PSQL_OUT='1|0|2|2|0' $C --diagnose 2>&1 | grep -q "papéis com LOGIN: 2" && ok "papéis sem LOGIN suficiente são reprovados" || bad "papéis"
STUB_PSQL_OUT='0|0|4|2|0' $C --diagnose 2>&1 | grep -q "o dono não pode criar o esquema" && ok "dono sem CREATE no banco é reprovado" || bad "CREATE"
STUB_PROBE=1 $C --diagnose 2>&1 | grep -q "NÃO alcança/valida" && ok "falha de conectividade/TLS com o Authelia é reprovada" || bad "probe"
rm -f "$W/backup/daily"/*.dump; $C --diagnose 2>&1 | grep -q "nenhum dump recente" && ok "sem dump recente é reprovado" || bad "dump ausente aceito"
printf d > "$W/backup/daily/accessgateway-20260101T000000Z.dump"
chmod 755 "$W/backup"; $C --diagnose 2>&1 | grep -q "BACKUP_DIR ausente ou com modo" && ok "BACKUP_DIR fora de 0700 é reprovado" || bad "modo do BACKUP_DIR"; chmod 700 "$W/backup"
mv "$W/app/secrets/api/db-api.pw" "$W/app/secrets/api/x"; $C --diagnose 2>&1 | grep -q "arquivo de configuração ausente: secrets/api/db-api.pw" && ok "segredo ausente é reprovado" || bad "segredo ausente"; mv "$W/app/secrets/api/x" "$W/app/secrets/api/db-api.pw"
echo "== diagnose: instalação inicial × atualização (portas e contêineres do projeto accessgateway-app)"
API_C="accessgateway-app-accessgateway-api-1|accessgateway-app|accessgateway-api|running"; BFF_C="accessgateway-app-accessgateway-bff-1|accessgateway-app|accessgateway-bff|running"
SS_API="LISTEN 0 4096 127.0.0.1:5700 0.0.0.0:*"; SS_BFF="LISTEN 0 4096 127.0.0.1:5800 0.0.0.0:*"
dg() { STUB_PSQL_OUT='1|0|4|2|0' "$@" $C --diagnose 2>&1; }
unset STUB_PS STUB_SS STUB_PORT STUB_PORT_BFF
out=$(dg env); { printf '%s' "$out" | grep -q "instalação inicial: nenhum contêiner" && printf '%s' "$out" | grep -q "porta 5700 livre" && printf '%s' "$out" | grep -q "porta 5800 livre" && printf '%s' "$out" | grep -q "diagnóstico OK"; } && ok "instalação inicial com portas livres: aprovada" || { bad "instalação inicial"; printf '%s\n' "$out" | grep FALHA; }
out=$(dg env STUB_PS="$API_C\n$BFF_C" STUB_SS="$SS_API\n$SS_BFF" STUB_PORT="127.0.0.1:5700" STUB_PORT_BFF="127.0.0.1:5800"); { printf '%s' "$out" | grep -q "porta 5700 ocupada pelo contêiner legítimo accessgateway-app-accessgateway-api-1" && printf '%s' "$out" | grep -q "porta 5800 ocupada pelo contêiner legítimo accessgateway-app-accessgateway-bff-1" && printf '%s' "$out" | grep -q "diagnóstico OK" && ! printf '%s' "$out" | grep -q FALHA; } && ok "atualização com API e BFF legítimos ocupando 127.0.0.1:5700 e :5800: aprovada" || { bad "atualização legítima"; printf '%s\n' "$out" | grep -E "FALHA|diagn"; }
out=$(dg env STUB_PS="$BFF_C" STUB_SS="$SS_BFF" STUB_PORT_BFF="127.0.0.1:5800"); { printf '%s' "$out" | grep -q "porta 5700 livre" && printf '%s' "$out" | grep -q "porta 5800 ocupada pelo contêiner legítimo" && printf '%s' "$out" | grep -q "diagnóstico OK"; } && ok "atualização exclusiva do BFF (API ausente, porta 5700 livre): aprovada" || { bad "atualização só do BFF"; printf '%s\n' "$out" | grep -E "FALHA|diagn"; }
out=$(dg env STUB_PS="accessgateway-app-accessgateway-api-1|accessgateway-app|accessgateway-api|exited" STUB_SS=""); printf '%s' "$out" | grep -q "diagnóstico OK" && ok "contêiner do projeto parado com a porta livre: aprovado" || bad "contêiner parado"
out=$(dg env STUB_SS="$SS_API"); { printf '%s' "$out" | grep -q "porta 5700 já em uso por processo que não é o contêiner" && ! printf '%s' "$out" | grep -q "diagnóstico OK"; } && ok "conflito de porta com processo externo (sem contêiner): reprovado" || bad "processo externo aceito"
out=$(dg env STUB_PS="$BFF_C" STUB_SS="$SS_API\n$SS_BFF" STUB_PORT_BFF="127.0.0.1:5800"); printf '%s' "$out" | grep -q "porta 5700 já em uso por processo que não é o contêiner" && ok "atualização do BFF com processo externo na 5700: reprovada" || bad "5700 externa aceita"
out=$(dg env STUB_PS="accessgateway-app-accessgateway-api-1|accessgateway-app|accessgateway-api|exited" STUB_SS="$SS_API"); printf '%s' "$out" | grep -q "porta 5700 já em uso por processo" && ok "contêiner do projeto parado e outro processo na porta: reprovado" || bad "porta de contêiner parado"
out=$(dg env STUB_PS="accessgateway-api-1|outro-projeto|accessgateway-api|running" STUB_SS="$SS_API" STUB_PORT="127.0.0.1:5700"); { printf '%s' "$out" | grep -q "pertence a outro projeto compose (outro-projeto)" && printf '%s' "$out" | grep -q "porta 5700 já em uso" && ! printf '%s' "$out" | grep -q "diagnóstico OK"; } && ok "contêiner de outro projeto compose (mesmo ocupando a porta): reprovado" || bad "outro projeto aceito"
out=$(dg env STUB_PS="accessgateway-sem-projeto|-|accessgateway-bff|running"); printf '%s' "$out" | grep -q "pertence a outro projeto compose" && ok "contêiner accessgateway sem rótulo do projeto: reprovado" || bad "sem projeto aceito"
out=$(dg env STUB_PS="$API_C" STUB_SS="LISTEN 0 4096 0.0.0.0:5700 0.0.0.0:*" STUB_PORT="0.0.0.0:5700"); { printf '%s' "$out" | grep -q "esperado somente 127.0.0.1:5700" && ! printf '%s' "$out" | grep -q "diagnóstico OK"; } && ok "porta publicada em 0.0.0.0: reprovada" || bad "0.0.0.0 aceito"
out=$(dg env STUB_PS="$API_C" STUB_SS="$SS_API\nLISTEN 0 4096 [::]:5700 [::]:*" STUB_PORT="127.0.0.1:5700"); printf '%s' "$out" | grep -q "esperado somente 127.0.0.1:5700" && ok "escuta adicional fora de 127.0.0.1 na mesma porta: reprovada" || bad "escuta adicional aceita"
out=$(dg env STUB_PS="$API_C" STUB_SS="LISTEN 0 4096 127.0.0.1:5700 0.0.0.0:*" STUB_PORT="127.0.0.1:5999"); printf '%s' "$out" | grep -q "esperado somente 127.0.0.1:5700" && ok "contêiner que publica porta diferente da esperada: reprovado" || bad "porta publicada diferente aceita"
out=$(dg env STUB_PS="$API_C\naccessgateway-app-worker-1|accessgateway-app|worker|running" STUB_SS="$SS_API" STUB_PORT="127.0.0.1:5700"); { printf '%s' "$out" | grep -q "serviço não permitido (worker)" && ! printf '%s' "$out" | grep -q "diagnóstico OK"; } && ok "worker presente: reprovado" || bad "worker aceito"
unset STUB_PS STUB_SS STUB_PORT STUB_PORT_BFF
expect_fail "sudoers/contrato: modo desconhecido continua recusado" "uso:" $C --diagnose-tudo

echo "== health/status"
run_ok $C --health | grep -q saudável && ok "--health saudável" || bad "--health"
STUB_HTTP=500 $C --health > /dev/null 2>&1 && bad "--health com 500 deveria falhar" || ok "--health falha com API 500"

printf '\nRESULTADO contrato: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
