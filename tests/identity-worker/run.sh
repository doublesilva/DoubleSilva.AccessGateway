#!/usr/bin/env bash
# T09.5.17 — Laboratório do worker de provisionamento: imagem do worker + PostgreSQL 17 (papel agw_worker) + LLDAP 0.6.3 atrás de um proxy HTTPS (Caddy, CA interna de teste)
# DESCARTÁVEIS, rede Docker interna sem saída, segredos por ARQUIVO, só dados fictícios. Não acessa o Home Server, a produção nem o PostgreSQL do Saldo360.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
SDK=mcr.microsoft.com/dotnet/sdk:10.0
PG=postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24   # postgres:17-alpine
HOST_REPO=$(pwd -W 2>/dev/null || pwd)
ID="agwk-$$"
OUT=.tmp/t09.5.17; mkdir -p "$OUT"; rm -f "$OUT"/*.log
IMG="agw-worker-lab:$$"
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
# grep -q fecha o pipe na primeira ocorrência; com pipefail o docker logs ainda escrevendo morre por SIGPIPE (141) e o teste falha mesmo com a linha presente: o log é lido inteiro antes.
log_has() { local out; out=$(docker logs "$1" 2>&1) || return 1; grep -q -- "$2" <<< "$out"; }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  # shellcheck disable=SC2046
  docker rm -f $(docker ps -aq --filter "name=$ID-") > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-sec" "$ID-work" "$ID-lldapdata" "$ID-ca" "$ID-cad1" "$ID-cad2" "$ID-cfg1" "$ID-cfg2" > /dev/null 2>&1 || true
  docker image rm "$IMG" > /dev/null 2>&1 || true
}
trap cleanup EXIT
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)

for v in sec work lldapdata ca cad1 cad2 cfg1 cfg2; do docker volume create "$ID-$v" > /dev/null; done
docker network create --internal "$ID" > /dev/null
API_PW="Lab!$(rnd)"; WORKER_PW="Lab!$(rnd)"; PG_PW=$(rnd); ADMIN_PW=$(rnd)
docker run --rm -v "$ID-sec:/s" -e A="$PG_PW" -e B="$ADMIN_PW" -e C="$(rnd)" -e D="$(rnd)" -e E="$API_PW" -e F="$WORKER_PW" -e G="Lab!errada$(rnd)" --entrypoint sh "$SDK" -c '
  printf %s "$A" > /s/pg.pw; printf %s "$B" > /s/ADMIN_PASSWORD; printf %s "$C" > /s/JWT_SECRET; printf %s "$D" > /s/KEY_SEED
  printf %s "$E" > /s/api.pw; printf %s "$F" > /s/worker.pw; printf %s "$G" > /s/api-bad.pw; cp /s/api.pw /s/api-live.pw
  chmod 444 /s/*; chmod 755 /s' > /dev/null
docker run --rm -v "$ID-lldapdata:/d" --entrypoint sh "$SDK" -c 'chmod 777 /d'

echo "== 1. build, testes unitários do executável e script de migrations"
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj .config src/AccessGateway.Identity src/AccessGateway.Identity.Persistence src/AccessGateway.Identity.Provisioning src/AccessGateway.Identity.Provisioning.Lldap src/AccessGateway.Lldap src/AccessGateway.Identity.Worker tests/AccessGateway.Identity.Worker.Tests tests/AccessGateway.Identity.WorkerComposition.Tests Dockerfile.identity-worker | tar xf - -C /w &&
  cd /w && dotnet tool restore > /dev/null &&
  for t in AccessGateway.Identity.Worker.Tests AccessGateway.Identity.WorkerComposition.Tests; do dotnet build tests/$t -c Release --nologo -v q -warnaserror || exit 1; done &&
  dotnet ef migrations script --idempotent --project src/AccessGateway.Identity.Persistence --no-build --configuration Release -o /w/identity.sql &&
  for t in AccessGateway.Identity.Worker.Tests AccessGateway.Identity.WorkerComposition.Tests; do dotnet vstest tests/$t/bin/Release/net10.0/$t.dll --logger:"console;verbosity=minimal" | grep -vE "^\s*$|^(Test run for|A total of|VSTest version|Starting test execution|Please wait)"; done' > "$OUT/build.log" 2>&1 \
  && ok "build com -warnaserror do executável e dos testes; script de migrations gerado" || { bad "build"; tail -15 "$OUT/build.log"; exit 1; }
grep -E "Passed!|Failed!" "$OUT/build.log" | tee -a "$OUT/run.log"
grep -q "Failed!" "$OUT/build.log" && { bad "testes unitários do executável com falha"; grep -E "Failed |Error Message|Assert|Expected|Actual|\.cs:line|Failed!" "$OUT/build.log" | head -30; } || ok "testes unitários do executável e da composição sem falhas"

echo "== 2. imagem do worker"
CTX="$OUT/ctx"; rm -rf "$CTX"; mkdir -p "$CTX"
tar cf - --exclude=bin --exclude=obj src/AccessGateway.Identity src/AccessGateway.Identity.Persistence src/AccessGateway.Identity.Provisioning src/AccessGateway.Identity.Provisioning.Lldap src/AccessGateway.Lldap src/AccessGateway.Identity.Worker Dockerfile.identity-worker | tar xf - -C "$CTX"
docker build -q -f "$CTX/Dockerfile.identity-worker" -t "$IMG" "$CTX" > "$OUT/image-build.log" 2>&1 && ok "imagem do worker construída" || { bad "imagem"; tail -10 "$OUT/image-build.log"; exit 1; }
UID_APP=$(docker run --rm --entrypoint sh "$IMG" -c 'echo $APP_UID')
FILES=$(docker run --rm --entrypoint sh "$IMG" -c 'ls /app')
printf '%s\n' "$FILES" > "$OUT/image-files.log"
grep -qiE "Protection|Application|\.key$|\.pem$|cpf" <<< "$FILES" && bad "a imagem contém assembly/arquivo de CPF, aplicação ou chave" || ok "a imagem não contém Identity.Protection, Identity.Application, chaves nem nada de CPF"
grep -qiE "AspNetCore|Kestrel" <<< "$FILES" && bad "a imagem contém servidor web" || ok "a imagem não contém ASP.NET/Kestrel (nenhuma porta possível)"
[ "$(docker image inspect -f '{{json .Config.ExposedPorts}}' "$IMG")" = "null" ] && ok "imagem sem portas expostas" || bad "imagem expõe portas"
case "$(docker image inspect -f '{{.Config.User}}' "$IMG")" in ""|0|root|0:0) bad "imagem roda como root" ;; *) ok "imagem com usuário não privilegiado ($(docker image inspect -f '{{.Config.User}}' "$IMG"))" ;; esac
docker image inspect -f '{{json .Config.Healthcheck.Test}}' "$IMG" | grep -q -- "--healthcheck" && ok "HEALTHCHECK sem HTTP (--healthcheck)" || bad "healthcheck"
docker history --no-trunc "$IMG" 2> /dev/null | grep -qF -- "$API_PW" && bad "segredo no histórico da imagem" || ok "nenhum segredo na imagem"

echo "== 3. PostgreSQL, LLDAP, proxy HTTPS"
docker run -d --name "$ID-pg" --network "$ID" --network-alias pg --tmpfs /var/lib/postgresql/data -v "$ID-sec:/s:ro" -e POSTGRES_PASSWORD_FILE=/s/pg.pw "$PG" -c fsync=off > /dev/null
docker run -d --name "$ID-lldap" --network "$ID" --network-alias lldap -v "$ID-lldapdata:/data" -v "$ID-sec:/secrets:ro" \
  --health-cmd 'curl -sf http://localhost:17170/health' --health-interval 2s --health-retries 30 \
  -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
  -e LLDAP_LDAP_BASE_DN=dc=home,dc=doublesilva,dc=com "$LLDAP_IMAGE" > /dev/null
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-lldap")" = healthy ] && break; sleep 1; done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-lldap")" = healthy ] && ok "LLDAP 0.6.3 healthy" || { bad "LLDAP"; exit 1; }
for _ in $(seq 1 60); do docker exec "$ID-pg" pg_isready -U postgres -q && break; sleep 1; done
sleep 2; docker exec "$ID-pg" pg_isready -U postgres -q && ok "PostgreSQL pronto" || { bad "PostgreSQL"; exit 1; }
printf '{\n  local_certs\n  auto_https disable_redirects\n}\nlldap-gql:8443 {\n  tls internal\n  reverse_proxy lldap:17170\n}\n' | docker run --rm -i -v "$ID-cfg1:/c" --entrypoint sh "$SDK" -c 'cat > /c/Caddyfile'
printf '{\n  local_certs\n  auto_https disable_redirects\n}\nother:8443 {\n  tls internal\n  respond "x"\n}\n' | docker run --rm -i -v "$ID-cfg2:/c" --entrypoint sh "$SDK" -c 'cat > /c/Caddyfile'
docker run -d --name "$ID-caddy" --network "$ID" --network-alias lldap-gql -v "$ID-cfg1:/etc/caddy:ro" -v "$ID-cad1:/data" "$CADDY_IMAGE" > /dev/null
docker run -d --name "$ID-caddy2" --network "$ID" --network-alias other -v "$ID-cfg2:/etc/caddy:ro" -v "$ID-cad2:/data" "$CADDY_IMAGE" > /dev/null
for _ in $(seq 1 30); do docker exec "$ID-caddy" test -s /data/caddy/pki/authorities/local/root.crt 2> /dev/null && docker exec "$ID-caddy2" test -s /data/caddy/pki/authorities/local/root.crt 2> /dev/null && break; sleep 1; done
docker exec "$ID-caddy" cat /data/caddy/pki/authorities/local/root.crt | docker run --rm -i -v "$ID-ca:/ca" --entrypoint sh "$SDK" -c 'cat > /ca/root.crt; chmod 644 /ca/root.crt'
docker exec "$ID-caddy2" cat /data/caddy/pki/authorities/local/root.crt | docker run --rm -i -v "$ID-ca:/ca" --entrypoint sh "$SDK" -c 'cat > /ca/wrong.crt; chmod 644 /ca/wrong.crt; chmod 755 /ca'
docker run --rm -v "$ID-ca:/ca:ro" --entrypoint sh "$SDK" -c 'test -s /ca/root.crt && test -s /ca/wrong.crt && ! cmp -s /ca/root.crt /ca/wrong.crt' && ok "proxy HTTPS com CA interna de teste (e uma segunda CA para o cenário de falha de certificado)" || { bad "CA"; exit 1; }

# --- banco: migrations (script do EF), papéis e senha do worker
docker exec "$ID-pg" psql -U postgres -q -c 'CREATE DATABASE agw' > /dev/null
docker run --rm -v "$ID-work:/w:ro" --entrypoint cat "$SDK" /w/identity.sql | docker exec -i "$ID-pg" psql -U postgres -d agw -q -v ON_ERROR_STOP=1 > "$OUT/migrations.log" 2>&1 && ok "migrations aplicadas (inclui a visão)" || { bad "migrations"; tail -3 "$OUT/migrations.log"; exit 1; }
docker exec -i "$ID-pg" psql -U postgres -d agw -q -v ON_ERROR_STOP=1 < scripts/sql/identity-roles.sql > "$OUT/roles.log" 2>&1 && ok "papéis de menor privilégio aplicados" || { bad "papéis"; tail -3 "$OUT/roles.log"; exit 1; }
printf "ALTER ROLE agw_worker LOGIN PASSWORD '%s';\n" "$WORKER_PW" | docker exec -i "$ID-pg" psql -U postgres -d agw -q -v ON_ERROR_STOP=1

# --- LLDAP: esquema do contrato, grupos e a conta gateway-api (administração de PREPARO do laboratório)
lq() {
  docker exec -i "$ID-lldap" sh -c '
    Q=$(cat)
    TK=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -s -H "Authorization: Bearer $TK" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql' <<< "$(printf '{"query":"%s"}' "$1")"
}
gid() { lq '{groups{id displayName}}' | docker exec -i "$ID-lldap" jq -r ".data.groups[]|select(.displayName==\"$1\")|.id"; }
for g in gateway-disabled service-accounts; do lq "mutation{createGroup(name:\\\"$g\\\"){id}}" > /dev/null; done
for a in gateway-person-id gateway-profile-version gateway-access-version gateway-profile-applying gateway-access-applying; do lq "mutation{addUserAttribute(name:\\\"$a\\\",attributeType:STRING,isList:false,isVisible:false,isEditable:false){ok}}" > /dev/null; done
lq 'mutation{addUserAttribute(name:\"phone\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}' > /dev/null
lq 'mutation{createUser(user:{id:\"gateway-api\",email:\"gateway-api@lab.test\"}){id}}' > /dev/null
docker exec "$ID-lldap" /app/lldap_set_password --base-url http://localhost:17170 --admin-password "$ADMIN_PW" --username gateway-api --password "$API_PW" > /dev/null
for g in lldap_admin service-accounts; do lq "mutation{addUserToGroup(userId:\\\"gateway-api\\\",groupId:$(gid "$g")){ok}}" > /dev/null; done
ok "LLDAP preparado: esquema do contrato, grupos e gateway-api (lldap_admin + service-accounts)"

# --- utilidades do cenário
psqlq() { docker exec "$ID-pg" psql -U postgres -d agw -Atq -c "$1"; }
seed_person() { # usuário → imprime o uuid
  local u=$1 id; id=$(psqlq "SELECT gen_random_uuid()")
  psqlq "INSERT INTO identity.username_reservations(username, person_id) VALUES ('$u', '$id')" > /dev/null
  psqlq "INSERT INTO identity.identities(id, username, full_name, email, status, cpf_ciphertext, cpf_key_id, cpf_hmac) VALUES ('$id', '$u', 'Pessoa Ficticia $u', '$u@example.test', 'Pending', decode(repeat('ab', 40), 'hex'), 'k1', decode(md5(random()::text) || md5(random()::text), 'hex'))" > /dev/null
  echo "$id"
}
seed_op() { psqlq "INSERT INTO identity.provisioning_operations(operation_id, person_id, kind, state, identity_version) VALUES (gen_random_uuid(), '$1', '$2', 'Pending', ${3:-1}) RETURNING operation_id"; }
bump() { psqlq "UPDATE identity.identities SET $2 WHERE id = '$1' RETURNING version"; }
op_state() { psqlq "SELECT state || ':' || attempts || ':' || COALESCE(last_error_code, '-') FROM identity.provisioning_operations WHERE operation_id = '$1'"; }
count_state() { psqlq "SELECT count(*) FROM identity.provisioning_operations WHERE state = '$1'"; }
wait_for() { # descrição, comando (verdadeiro quando pronto), segundos
  local t=${3:-60}
  for _ in $(seq 1 "$t"); do eval "$2" > /dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
ldap_user() { lq "{user(userId:\\\"$1\\\"){id displayName groups{displayName} attributes{name value}}}" | docker exec -i "$ID-lldap" jq -c '.data.user'; }
ldap_has() { [ "$(ldap_user "$1")" != "null" ]; }
ldap_blocked() { ldap_user "$1" | grep -q '"displayName":"gateway-disabled"'; }
ldap_user_count() { lq '{users{id}}' | docker exec -i "$ID-lldap" jq '.data.users|length'; }
HEALTHDIR=/run/agw-worker
worker() { # nome [VAR=valor ...] — config base de laboratório; os argumentos sobrescrevem
  local name=$1; shift
  local env=(-e Provisioning__Enabled=true -e Provisioning__BatchSize=5 -e Provisioning__PollIntervalSeconds=1 -e Provisioning__ShutdownGraceSeconds=20 -e Provisioning__LeaseSeconds=30
    -e Provisioning__Database__Host=pg -e Provisioning__Database__Name=agw -e Provisioning__Database__Username=agw_worker -e Provisioning__Database__PasswordFile=/secrets/worker.pw -e Provisioning__Database__SslMode=Disable
    -e Provisioning__Lldap__BaseUrl=https://lldap-gql:8443/ -e Provisioning__Lldap__UserName=gateway-api -e Provisioning__Lldap__PasswordFile=/secrets/api.pw -e Provisioning__Lldap__CaFile=/ca/root.crt
    -e Provisioning__Lldap__RequestTimeoutSeconds=5 -e Provisioning__Retry__MaxAttempts=3 -e Provisioning__Retry__InitialDelaySeconds=1 -e Provisioning__Retry__MaxDelaySeconds=3)
  docker run -d --name "$ID-$name" --network "$ID" --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs "$HEALTHDIR:rw,uid=$UID_APP,gid=$UID_APP" \
    -v "$ID-sec:/secrets:ro" -v "$ID-ca:/ca:ro" "${env[@]}" "$@" "$IMG" > /dev/null
}
worker_off() { docker rm -f "$ID-$1" > /dev/null 2>&1 || true; }
health() { docker exec "$ID-$1" cat "$HEALTHDIR/health.json" 2> /dev/null; }
hval() { health "$1" | docker exec -i "$ID-lldap" jq -r ".$2"; }
hc() { docker exec "$ID-$1" dotnet AccessGateway.Identity.Worker.dll --healthcheck > /dev/null 2>&1; }
exit_code() { docker wait "$ID-$1" 2> /dev/null || echo "?"; }
reset_queue() { psqlq "ALTER TABLE identity.provisioning_operations DISABLE TRIGGER trg_prov_ops_no_truncate; ALTER TABLE identity.provisioning_operations DISABLE TRIGGER trg_prov_ops_no_delete; DELETE FROM identity.provisioning_operations; ALTER TABLE identity.provisioning_operations ENABLE TRIGGER trg_prov_ops_no_truncate; ALTER TABLE identity.provisioning_operations ENABLE TRIGGER trg_prov_ops_no_delete" > /dev/null; }

echo "== 4. desabilitado por padrão"
P0=$(seed_person lab-off); OP0=$(seed_op "$P0" CreateUser)
docker run -d --name "$ID-off" --network "$ID" --read-only --cap-drop ALL --tmpfs "$HEALTHDIR:rw,uid=$UID_APP,gid=$UID_APP" -v "$ID-sec:/secrets:ro" "$IMG" > /dev/null # NENHUMA variável: só os padrões
sleep 8
[ "$(op_state "$OP0")" = "Pending:0:-" ] && ok "desabilitado: a operação não foi adquirida" || bad "operação mexida com o worker desabilitado: $(op_state "$OP0")"
ldap_has lab-off && bad "desabilitado escreveu no LLDAP" || ok "desabilitado: nada escrito no LLDAP"
[ "$(psqlq "SELECT count(*) FROM pg_stat_activity WHERE usename = 'agw_worker'")" = 0 ] && ok "desabilitado: nenhuma conexão com o banco" || bad "conexão com o banco com o worker desabilitado"
[ "$(hval off state)" = Disabled ] && [ "$(hval off enabled)" = false ] && ok "saúde: Disabled" || bad "saúde do desabilitado"
hc off && ok "healthcheck do desabilitado: saudável" || bad "healthcheck do desabilitado"
log_has "$ID-off" "worker disabled" && ok "log informa worker desabilitado" || bad "log do desabilitado"
[ "$(docker inspect -f '{{.State.Running}}' "$ID-off")" = true ] && ok "o processo continua em execução (não reinicia em laço)" || bad "o desabilitado terminou"
docker logs "$ID-off" > "$OUT/log-off.log" 2>&1; worker_off off

echo "== 5. configurações inválidas e papel com privilégio demais"
bad_config() { # nome, descrição, VAR=valor...
  local name=$1 desc=$2; shift 2
  worker "$name" "$@"
  local code; code=$(exit_code "$name")
  docker logs "$ID-$name" > "$OUT/log-$name.log" 2>&1
  [ "$code" = 78 ] && grep -q "Configuração inválida" "$OUT/log-$name.log" && ok "$desc: recusado na inicialização (exit 78)" || bad "$desc: exit=$code"
  worker_off "$name"
}
bad_config cfg1 "BatchSize=0" -e Provisioning__BatchSize=0
bad_config cfg2 "Enabled com valor não booleano" -e Provisioning__Enabled=talvez
bad_config cfg3 "LLDAP por http://" -e Provisioning__Lldap__BaseUrl=http://lldap:17170/
bad_config cfg4 "conta gateway-pw no worker" -e Provisioning__Lldap__UserName=gateway-pw
bad_config cfg5 "senha do banco sem caminho" -e Provisioning__Database__PasswordFile=
[ "$(op_state "$OP0")" = "Pending:0:-" ] && ok "nenhuma configuração inválida tocou na fila" || bad "fila alterada por configuração inválida"
worker over -e Provisioning__Database__Username=postgres -e Provisioning__Database__PasswordFile=/secrets/pg.pw
code=$(exit_code over); docker logs "$ID-over" > "$OUT/log-over.log" 2>&1
[ "$code" = 70 ] && grep -q "over-privileged" "$OUT/log-over.log" && ok "papel superusuário recusado (exit 70): o worker só roda com o papel restrito" || bad "papel com privilégio demais aceito (exit=$code)"
[ "$(op_state "$OP0")" = "Pending:0:-" ] && ok "papel com privilégio demais não adquiriu nada" || bad "fila alterada"
worker_off over; reset_queue

echo "== 6. ativação explícita: lotes, ordem por identidade e reconciliação sem decidir"
PA=$(seed_person lab-a); seed_op "$PA" CreateUser > /dev/null
bump "$PA" "full_name = 'Pessoa Ficticia a2'" > /dev/null; seed_op "$PA" UpdateUser 2 > /dev/null
bump "$PA" "status = 'Active'" > /dev/null; seed_op "$PA" SetAccessState 3 > /dev/null
PB=$(seed_person lab-b); seed_op "$PB" CreateUser > /dev/null
PC=$(seed_person lab-c); seed_op "$PC" CreateUser > /dev/null
worker e1 -e Provisioning__BatchSize=2
wait_for "todas concluídas" "[ \$(count_state Succeeded) = 5 ]" 90 && ok "5 operações concluídas pelo worker habilitado" || bad "processamento não concluiu: $(psqlq "SELECT state, count(*) FROM identity.provisioning_operations GROUP BY 1" | tr '\n' ' ')"
[ "$(psqlq "SELECT count(*) FROM identity.provisioning_operations WHERE attempts <> 1")" = 0 ] && ok "cada operação executada uma única vez" || bad "tentativas inesperadas"
ldap_has lab-a && ldap_has lab-b && ldap_has lab-c && ok "contas criadas no LLDAP" || bad "contas ausentes"
ldap_blocked lab-b && ldap_blocked lab-c && ok "contas sem SetAccessState nasceram e continuam bloqueadas (CreateUser não ativa)" || bad "criação não bloqueada"
! ldap_blocked lab-a && ok "lab-a foi liberada só pelo SetAccessState (status Active)" || bad "lab-a continua bloqueada"
ldap_user lab-a | grep -q '"displayName":"Pessoa Ficticia a2"' || ldap_user lab-a | grep -q 'Pessoa Ficticia a2' && ok "UpdateUser aplicou o nome atual" || bad "perfil não atualizado"
[ "$(psqlq "SELECT string_agg(kind, ',' ORDER BY updated_at) FROM identity.provisioning_operations WHERE person_id = '$PA'")" = "CreateUser,UpdateUser,SetAccessState" ] && ok "ordem por identidade preservada (CreateUser → UpdateUser → SetAccessState)" || bad "ordem violada"
docker logs "$ID-e1" > "$OUT/log-e1.log" 2>&1
MAXB=$(grep -o "cycle processed=[0-9]*" "$OUT/log-e1.log" | cut -d= -f2 | sort -n | tail -1)
[ "${MAXB:-0}" -ge 1 ] && [ "${MAXB:-0}" -le 2 ] && ok "lotes limitados (BatchSize=2; maior ciclo processou $MAXB)" || bad "tamanho de lote: ${MAXB:-?}"
[ "$(psqlq "SELECT count(*) FROM pg_stat_activity WHERE usename = 'agw_worker'")" -ge 1 ] && ok "o worker conecta como agw_worker (papel restrito)" || bad "conexão do papel restrito não observada"
[ "$(hval e1 state)" = Running ] && hc e1 && ok "saúde Running e healthcheck saudável" || bad "saúde do habilitado"
[ "$(hval e1 succeeded)" = 5 ] && ok "contadores: 5 concluídas" || bad "contadores: $(hval e1 succeeded)"
worker_off e1

echo "== 7. duas instâncias concorrentes"
reset_queue
for i in 1 2 3 4 5 6 7 8; do p=$(seed_person "lab-c$i"); seed_op "$p" CreateUser > /dev/null; done
BEFORE_USERS=$(ldap_user_count)
worker w1 -e Provisioning__BatchSize=3; worker w2 -e Provisioning__BatchSize=3
wait_for "oito concluídas" "[ \$(count_state Succeeded) = 8 ]" 90 && ok "8 operações concluídas por duas instâncias" || bad "concorrência não concluiu: $(psqlq "SELECT state, count(*) FROM identity.provisioning_operations GROUP BY 1" | tr '\n' ' ')"
[ "$(psqlq "SELECT count(*) FROM identity.provisioning_operations WHERE attempts <> 1")" = 0 ] && ok "nenhuma operação executada duas vezes" || bad "operação repetida entre instâncias"
[ "$(( $(ldap_user_count) - BEFORE_USERS ))" = 8 ] && ok "exatamente 8 contas novas (sem duplicação)" || bad "contas: $(( $(ldap_user_count) - BEFORE_USERS ))"
SUM=$(( $(hval w1 processed) + $(hval w2 processed) )); [ "$SUM" = 8 ] && ok "as duas instâncias processaram 8 no total ($(hval w1 processed) + $(hval w2 processed))" || bad "soma de processadas: $SUM"
worker_off w1; worker_off w2; reset_queue

echo "== 8. backoff e limite de tentativas (falha transitória de leitura sem efeito externo)"
worker bo -e Provisioning__Retry__MaxAttempts=2
wait_for "primeiro ciclo" "[ \$(hval bo cycles) -ge 1 ]" 20
docker exec "$ID-pg" psql -U postgres -d agw -q -c 'REVOKE SELECT ON identity.identities_for_directory FROM agw_worker' > /dev/null
PD=$(seed_person lab-bo); OPD=$(seed_op "$PD" CreateUser)
wait_for "Failed" "[ \"\$(op_state $OPD | cut -d: -f1)\" = Failed ]" 60 && ok "esgotadas as tentativas a operação fica Failed: $(op_state "$OPD")" || bad "limite de tentativas não aplicado: $(op_state "$OPD")"
[ "$(op_state "$OPD")" = "Failed:2:IdentityReadFailed" ] && ok "exatamente 2 tentativas (limite configurado) e código sanitizado" || bad "estado final: $(op_state "$OPD")"
sleep 5; [ "$(op_state "$OPD")" = "Failed:2:IdentityReadFailed" ] && ok "Failed não é repetida sozinha" || bad "repetição indevida"
ldap_has lab-bo && bad "criou conta apesar da falha" || ok "nenhuma escrita no LLDAP durante as falhas"
docker exec "$ID-pg" psql -U postgres -d agw -q -c 'GRANT SELECT ON identity.identities_for_directory TO agw_worker' > /dev/null
worker_off bo; reset_queue

echo "== 9. ReconciliationRequired não é repetida nem destrava a fila; posse expirada na inicialização"
PE=$(seed_person lab-rr); OPE1=$(seed_op "$PE" CreateUser); OPE2=$(seed_op "$PE" UpdateUser 1)
psqlq "UPDATE identity.provisioning_operations SET state='Processing', attempts=1, lease_token=gen_random_uuid(), lease_expires_at=now()+interval '1 hour' WHERE operation_id='$OPE1'" > /dev/null
psqlq "UPDATE identity.provisioning_operations SET state='ReconciliationRequired', lease_token=NULL, lease_expires_at=NULL, last_error_code='Timeout' WHERE operation_id='$OPE1'" > /dev/null
PF=$(seed_person lab-foreign); lq 'mutation{createUser(user:{id:\"lab-foreign\",email:\"lab-foreign@lab.test\"}){id}}' > /dev/null
OPF=$(seed_op "$PF" CreateUser)
psqlq "UPDATE identity.provisioning_operations SET state='Processing', attempts=1, lease_token=gen_random_uuid(), lease_expires_at=now()+interval '1 hour' WHERE operation_id='$OPF'" > /dev/null
psqlq "UPDATE identity.provisioning_operations SET state='ReconciliationRequired', lease_token=NULL, lease_expires_at=NULL, last_error_code='Timeout' WHERE operation_id='$OPF'" > /dev/null
PG1=$(seed_person lab-exp); OPG1=$(seed_op "$PG1" CreateUser); OPG2=$(seed_op "$PG1" UpdateUser 1)
psqlq "UPDATE identity.provisioning_operations SET state='Processing', attempts=1, lease_token=gen_random_uuid(), lease_expires_at=now()-interval '10 minutes' WHERE operation_id='$OPG1'" > /dev/null
PH=$(seed_person lab-live); OPH=$(seed_op "$PH" CreateUser)
psqlq "UPDATE identity.provisioning_operations SET state='Processing', attempts=1, lease_token=gen_random_uuid(), lease_expires_at=now()+interval '1 hour' WHERE operation_id='$OPH'" > /dev/null
worker rr
wait_for "posse expirada recuperada" "[ \"\$(op_state $OPG1 | cut -d: -f1)\" = ReconciliationRequired ]" 40 && ok "posse expirada na inicialização ⇒ ReconciliationRequired ($(op_state "$OPG1"))" || bad "posse expirada: $(op_state "$OPG1")"
sleep 6
[ "$(op_state "$OPG1")" = "ReconciliationRequired:1:LeaseExpired" ] && ok "a operação recuperada não foi executada (tentativas continuam 1, código LeaseExpired)" || bad "operação recuperada mexida: $(op_state "$OPG1")"
[ "$(op_state "$OPG2" | cut -d: -f1)" = Pending ] && ok "a operação posterior da mesma identidade continua bloqueada (Pending)" || bad "posterior destravada"
[ "$(op_state "$OPH" | cut -d: -f1)" = Processing ] && ok "posse ainda válida (outra instância) NÃO foi recuperada" || bad "posse válida recuperada: $(op_state "$OPH")"
[ "$(op_state "$OPE1")" = "ReconciliationRequired:1:Timeout" ] && [ "$(op_state "$OPE2" | cut -d: -f1)" = Pending ] && ok "ReconciliationRequired com NotApplied provado fica aguardando decisão: não reenfileirada, a posterior não é liberada" || bad "RR/NotApplied: $(op_state "$OPE1") / $(op_state "$OPE2")"
[ "$(op_state "$OPF")" = "ReconciliationRequired:1:Timeout" ] && ok "reconciliação inconclusiva (username de outra conta) permanece em ReconciliationRequired" || bad "inconclusiva resolvida sozinha: $(op_state "$OPF")"
ldap_has lab-rr && bad "criou conta de operação em reconciliação" || ok "nada foi escrito no LLDAP por operações em reconciliação"
[ "$(ldap_user lab-foreign | grep -c gateway-person-id)" = 0 ] && ok "a conta de outra pessoa não foi apropriada" || bad "conta alheia alterada"
[ "$(hval rr awaitingDecision)" -ge 1 ] && [ "$(hval rr stillRequired)" -ge 1 ] && ok "saúde: awaitingDecision=$(hval rr awaitingDecision) stillRequired=$(hval rr stillRequired) (exigem decisão/intervenção)" || bad "medidores de reconciliação"
docker logs "$ID-rr" > "$OUT/log-rr.log" 2>&1; worker_off rr; reset_queue

echo "== 10. falha de autenticação GraphQL (rotação da senha sem reinício)"
# o arquivo "vivo" começa com a senha ERRADA: a sessão do worker ainda não existe, então a autenticação falha de verdade
docker run --rm -v "$ID-sec:/s" --entrypoint sh "$SDK" -c 'cp /s/api-bad.pw /s/api-live.pw; chmod 444 /s/api-live.pw'
PI=$(seed_person lab-auth); OPI=$(seed_op "$PI" CreateUser)
worker au -e Provisioning__Lldap__PasswordFile=/secrets/api-live.pw
wait_for "auth degradado" "[ \"\$(hval au authFailures)\" -ge 1 ]" 40 && ok "senha errada ⇒ falha de autenticação contada (authFailures=$(hval au authFailures))" || bad "falha de autenticação não detectada"
sleep 3
[ "$(op_state "$OPI")" = "Pending:0:-" ] && ok "com a credencial inválida nenhuma operação foi adquirida (tentativas preservadas, nada vira falha definitiva)" || bad "operação mexida durante a falha de autenticação: $(op_state "$OPI")"
[ "$(hval au state)" = Degraded ] && ! hc au && ok "saúde Degraded e healthcheck NÃO saudável (processo vivo)" || bad "saúde na falha de autenticação"
[ "$(docker inspect -f '{{.State.Running}}' "$ID-au")" = true ] && ok "o worker segue em execução (sem laço de reinício)" || bad "worker caiu"
docker run --rm -v "$ID-sec:/s" -e K="$API_PW" --entrypoint sh "$SDK" -c 'printf %s "$K" > /s/api-live.pw; chmod 444 /s/api-live.pw'
wait_for "recuperação" "[ \"\$(op_state $OPI | cut -d: -f1)\" = Succeeded ]" 60 && ok "senha corrigida no arquivo ⇒ o worker recupera SEM reiniciar e processa" || bad "não recuperou: $(op_state "$OPI")"
hc au && ok "healthcheck volta a saudável" || bad "healthcheck após recuperação"
docker logs "$ID-au" > "$OUT/log-au.log" 2>&1; worker_off au; reset_queue

echo "== 11. falha de certificado TLS"
PK=$(seed_person lab-tls); OPK=$(seed_op "$PK" CreateUser)
worker tl -e Provisioning__Lldap__CaFile=/ca/wrong.crt
wait_for "tls" "[ \"\$(hval tl tlsFailures)\" -ge 1 ]" 40 && ok "CA que não assinou o servidor ⇒ falha de TLS contada (tlsFailures=$(hval tl tlsFailures))" || bad "falha de TLS não detectada ($(hval tl lastErrorCode))"
sleep 3
[ "$(op_state "$OPK")" = "Pending:0:-" ] && ok "TLS inválido: a operação não foi adquirida nem enviada" || bad "operação mexida: $(op_state "$OPK")"
[ "$(hval tl state)" = Degraded ] && ! hc tl && ok "saúde Degraded (TLS)" || bad "saúde na falha de TLS"
ldap_has lab-tls && bad "escreveu sem TLS válido" || ok "nada escrito no LLDAP sem TLS válido"
docker logs "$ID-tl" > "$OUT/log-tl.log" 2>&1; worker_off tl; reset_queue

echo "== 12. queda do worker DEPOIS do efeito externo e ANTES de registrar o resultado"
# gatilho SÓ do laboratório: o registro do resultado (Processing → Succeeded/Failed/ReconciliationRequired) demora 8 s, tempo suficiente para matar o worker no meio
psqlq "CREATE FUNCTION public.lab_slow_record() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN IF OLD.state = 'Processing' AND NEW.state IN ('Succeeded','Failed','ReconciliationRequired') THEN PERFORM pg_sleep(8); END IF; RETURN NEW; END \$\$; CREATE TRIGGER lab_slow_record BEFORE UPDATE ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION public.lab_slow_record()" > /dev/null
PL=$(seed_person lab-kill); OPL=$(seed_op "$PL" CreateUser)
BEFORE_USERS=$(ldap_user_count)
worker k1 -e Provisioning__BatchSize=1 -e Provisioning__LeaseSeconds=12 -e Provisioning__Lldap__RequestTimeoutSeconds=8
wait_for "efeito externo aplicado" "ldap_has lab-kill" 40 && ok "o efeito externo ocorreu (conta criada no LLDAP) enquanto o registro do resultado estava em andamento" || bad "conta não criada"
ST12=$(op_state "$OPL")
docker kill "$ID-k1" > /dev/null
# o PostgreSQL termina a instrução em andamento mesmo sem o cliente: o backend do worker morto é encerrado para que a transação seja desfeita (queda real antes de registrar)
psqlq "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'agw_worker'" > /dev/null
[ "${ST12%%:*}" = Processing ] && ok "worker morto sem aviso com a operação ainda em Processing ($ST12): o resultado nunca foi registrado" || bad "estado no momento da queda: $ST12"
sleep 9
[ "$(op_state "$OPL" | cut -d: -f1)" = Processing ] && ok "passados os 8 s do gatilho a operação continua Processing: a transação do registro foi desfeita" || bad "operação mudou sem o worker: $(op_state "$OPL")"
psqlq "DROP TRIGGER lab_slow_record ON identity.provisioning_operations; DROP FUNCTION public.lab_slow_record()" > /dev/null
sleep 4 # a posse (12 s) vence
worker k2 -e Provisioning__BatchSize=1 -e Provisioning__LeaseSeconds=12 -e Provisioning__Lldap__RequestTimeoutSeconds=8
wait_for "reinício trata a operação" "[ \"\$(op_state $OPL | cut -d: -f1)\" != Processing ]" 40 || true
sleep 6
ST12B=$(op_state "$OPL"); printf 'estado depois do reinício: %s\n' "$ST12B" | tee -a "$OUT/run.log"
[ "$ST12B" = "Succeeded:1:-" ] && ok "reinício: posse vencida ⇒ reconciliação provou o efeito no diretório e concluiu SEM reexecutar (tentativas = 1)" || bad "estado após reinício: $ST12B"
[ "$(ldap_user_count)" = "$((BEFORE_USERS + 1))" ] && ok "uma única conta criada (sem efeito duplicado)" || bad "contas: $(ldap_user_count) (antes: $BEFORE_USERS)"
log_has "$ID-k2" "recovered-expired-leases=1" && ok "a recuperação conservadora da inicialização tratou a posse vencida" || bad "recuperação não registrada"
worker_off k1; worker_off k2; reset_queue

echo "== 13. desligamento ordenado (SIGTERM): a operação em andamento termina dentro do prazo"
psqlq "CREATE FUNCTION public.lab_slow_record() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN IF OLD.state = 'Processing' AND NEW.state IN ('Succeeded','Failed','ReconciliationRequired') THEN PERFORM pg_sleep(4); END IF; RETURN NEW; END \$\$; CREATE TRIGGER lab_slow_record BEFORE UPDATE ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION public.lab_slow_record()" > /dev/null
for i in 1 2 3 4 5 6; do p=$(seed_person "lab-s$i"); seed_op "$p" CreateUser > /dev/null; done
worker s1 -e Provisioning__BatchSize=2 -e Provisioning__ShutdownGraceSeconds=30
wait_for "primeira conta" "ldap_has lab-s1 || ldap_has lab-s2 || ldap_has lab-s3" 40
docker stop -t 45 "$ID-s1" > /dev/null # o registro (4 s) está em andamento
[ "$(docker inspect -f '{{.State.ExitCode}}' "$ID-s1")" = 0 ] && ok "desligamento ordenado: exit 0 dentro do prazo" || bad "exit do desligamento: $(docker inspect -f '{{.State.ExitCode}}' "$ID-s1")"
log_has "$ID-s1" "worker stopping" && ok "log registra a parada sem novas aquisições" || bad "log de parada"
[ "$(count_state Processing)" = 0 ] && ok "nenhuma operação ficou em Processing" || bad "operação presa em Processing"
[ "$(count_state Succeeded)" -ge 1 ] && ok "a operação em andamento foi concluída e registrada antes de sair (Succeeded=$(count_state Succeeded))" || bad "nada concluído"
[ "$(( $(count_state Succeeded) + $(count_state Pending) ))" = 6 ] && ok "estados consistentes: Succeeded=$(count_state Succeeded), Pending=$(count_state Pending)" || bad "estados após a parada"
[ "$(count_state ReconciliationRequired)" = 0 ] && ok "a parada dentro do prazo não gerou reconciliação" || bad "reconciliação gerada pela parada ordenada"
docker logs "$ID-s1" > "$OUT/log-s1.log" 2>&1
psqlq "DROP TRIGGER lab_slow_record ON identity.provisioning_operations; DROP FUNCTION public.lab_slow_record()" > /dev/null
worker s2 -e Provisioning__BatchSize=5
wait_for "restantes" "[ \$(count_state Succeeded) = 6 ]" 90 && ok "reinício conclui o restante" || bad "restante não concluído"
[ "$(psqlq "SELECT count(*) FROM identity.provisioning_operations WHERE attempts <> 1")" = 0 ] && ok "nenhuma operação repetida entre parada e reinício" || bad "repetição após reinício"
worker_off s1; worker_off s2; reset_queue

echo "== 14. desligamento com prazo curto: a escrita externa interrompida fica em reconciliação"
# gatilho SÓ do laboratório: a aquisição (Pending → Processing) demora 4 s; nesse intervalo congelamos o LLDAP, de modo que a escrita fique pendurada quando a parada chegar
psqlq "CREATE FUNCTION public.lab_slow_acquire() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN IF OLD.state = 'Pending' AND NEW.state = 'Processing' THEN PERFORM pg_sleep(4); END IF; RETURN NEW; END \$\$; CREATE TRIGGER lab_slow_acquire BEFORE UPDATE ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION public.lab_slow_acquire()" > /dev/null
worker g1 -e Provisioning__BatchSize=1 -e Provisioning__ShutdownGraceSeconds=1 -e Provisioning__Lldap__RequestTimeoutSeconds=20 -e Provisioning__LeaseSeconds=30
wait_for "ciclo" "[ \$(hval g1 cycles) -ge 1 ]" 20
PM=$(seed_person lab-grace); OPM=$(seed_op "$PM" CreateUser)
sleep 1.5
docker pause "$ID-lldap" > /dev/null
sleep 6 # a aquisição termina (≈4 s), o worker lê a identidade e a escrita no LLDAP fica pendurada
[ "$(op_state "$OPM" | cut -d: -f1)" = Processing ] && ok "escrita externa em andamento (operação Processing, LLDAP congelado)" || bad "estado antes da parada: $(op_state "$OPM")"
docker stop -t 30 "$ID-g1" > /dev/null
docker unpause "$ID-lldap" > /dev/null
psqlq "DROP TRIGGER lab_slow_acquire ON identity.provisioning_operations; DROP FUNCTION public.lab_slow_acquire()" > /dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$ID-g1")" = 0 ] && ok "parada com prazo curto: exit 0" || bad "exit da parada curta: $(docker inspect -f '{{.State.ExitCode}}' "$ID-g1")"
STM=$(op_state "$OPM")
case "$STM" in
  Pending:1:Cancelled) ok "a chamada pendurada (fase de LEITURA do diretório) foi cancelada pelo desligamento: nada foi escrito, a operação volta a Pending com backoff ($STM) e NUNCA é marcada como sucesso" ;;
  ReconciliationRequired:1:*) ok "escrita interrompida pelo desligamento ⇒ ReconciliationRequired (${STM#*:*:}), nunca Succeeded" ;;
  *) bad "estado após parada forçada: $STM" ;;
esac
ldap_has lab-grace && bad "conta criada apesar do cancelamento" || ok "nenhuma conta foi criada pela operação cancelada"
worker_off g1; reset_queue

echo "== 15. portas, privilégios, logs e proteção"
worker last
sleep 6
[ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$ID-last")" = '{}' ] && ok "nenhuma porta publicada" || bad "porta publicada"
LISTEN=$(docker exec "$ID-last" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk "NR>1 && \$4==\"0A\" && \$2 !~ /^0B00007F:/" | wc -l') # ignora o DNS embutido do Docker (127.0.0.11), que não é do processo
[ "$LISTEN" = 0 ] && ok "nenhum soquete em escuta dentro do contêiner" || bad "soquetes em escuta: $LISTEN"
[ "$(docker exec "$ID-last" id -u)" != 0 ] && ok "processo roda como usuário não privilegiado (uid $(docker exec "$ID-last" id -u))" || bad "processo roda como root"
docker exec "$ID-last" sh -c 'touch /app/x 2>/dev/null' && bad "rootfs gravável" || ok "rootfs somente leitura"
[ "$(psqlq "SELECT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR has_table_privilege('agw_worker','identity.identities','SELECT') OR has_table_privilege('agw_worker','identity.provisioning_operations','INSERT'))::text FROM pg_roles WHERE rolname='agw_worker'")" = false ] && ok "agw_worker sem privilégios adicionais (e todo o processamento acima funcionou com ele)" || bad "agw_worker com privilégio demais"
docker logs "$ID-last" > "$OUT/log-last.log" 2>&1; worker_off last
cat "$OUT"/log-*.log > "$OUT/all-worker.log"
LEAK=0
for s in "$API_PW" "$WORKER_PW" "$PG_PW" "$ADMIN_PW"; do grep -qF -- "$s" "$OUT/all-worker.log" && LEAK=$((LEAK + 1)); done
[ "$LEAK" = 0 ] && ok "nenhuma senha (gateway-api, agw_worker, postgres, admin) nos logs do worker" || bad "segredo nos logs ($LEAK)"
grep -qiE "Pessoa Ficticia|@example\.test|lab-(a|b|c|foreign|kill|auth|tls)" "$OUT/all-worker.log" && bad "dado pessoal nos logs do worker" || ok "nenhum nome, e-mail ou username nos logs do worker"
grep -qiE "Exception:|   at [A-Z]" "$OUT/all-worker.log" && bad "pilha/mensagem de exceção nos logs" || ok "logs sem pilhas nem mensagens de exceção"
grep -qE "[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}" "$OUT/all-worker.log" && bad "padrão de CPF nos logs" || ok "nenhum CPF nos logs"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto" || bad "Saldo360 mudou"
[ -z "$(git status --porcelain -- compose.yml compose.lldap.yml authelia caddy lldap scripts/lldap-service-group.sh scripts/lldap-gateway-accounts.sh scripts/authelia-backend.sh scripts/lldap-identity-schema.sh src/AccessGateway.Lldap src/AccessGateway.Identity src/AccessGateway.Identity.Persistence)" ] && ok "produção, Authelia, Caddy, TLS, domínio e persistência: nenhuma alteração" || bad "arquivos protegidos alterados"
printf '\nRESULTADO identity-worker: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
