#!/usr/bin/env bash
# T09.5.11 — scripts/lldap-identity-schema.sh (--check somente leitura, --apply só laboratório) contra LLDAP 0.6.3 DESCARTÁVEIS
# (imagem da produção, por digest), em rede Docker interna sem saída, segredos por ARQUIVO e só dados fictícios.
# Não acessa o Home Server, a produção nem o PostgreSQL do Saldo360. Cada cenário usa um LLDAP novo (A fluxo principal, B negativos, C falha e permissão).
# No fim, os adaptadores da T09.5.10 rodam sobre o esquema criado pelo script (compatibilidade).
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
HOST_REPO=$(pwd -W 2>/dev/null || pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0
SCRIPT=scripts/lldap-identity-schema.sh
ID="agisc-$$"
OUT=.tmp/t09.5.11; mkdir -p "$OUT"; rm -f "$OUT"/*.log
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-A" "$ID-B" "$ID-C" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-sec" "$ID-dA" "$ID-dB" "$ID-dC" "$ID-work" "$ID-state" > /dev/null 2>&1 || true
}
trap cleanup EXIT
SALDO_BEFORE=$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)

for v in sec dA dB dC work state; do docker volume create "$ID-$v" > /dev/null; done
docker network create --internal "$ID" > /dev/null
docker run --rm -v "$ID-sec:/s" -e A="$(rnd)" -e B="$(rnd)" -e C="$(rnd)" --entrypoint sh "$SDK" -c '
  printf %s "$A" > /s/ADMIN_PASSWORD; cp /s/ADMIN_PASSWORD /s/admin.pw; printf %s "$B" > /s/JWT_SECRET; printf %s "$C" > /s/KEY_SEED; chmod 444 /s/*; chmod 777 /s' > /dev/null
docker run --rm -v "$ID-dA:/a" -v "$ID-dB:/b" -v "$ID-dC:/c" -v "$ID-state:/st" --entrypoint sh "$SDK" -c 'chmod 777 /a /b /c /st'

start_lldap() { # sufixo [alias]
  local alias_args=()
  [ -n "${2:-}" ] && alias_args=(--network-alias "$2")
  docker run -d --name "$ID-$1" --network "$ID" "${alias_args[@]}" -v "$ID-d$1:/data" -v "$ID-sec:/secrets:ro" \
    --health-cmd 'curl -sf http://localhost:17170/health' --health-interval 2s --health-retries 30 \
    -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
    -e LLDAP_LDAP_BASE_DN=dc=home,dc=doublesilva,dc=com "$LLDAP_IMAGE" > /dev/null
  for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-$1")" = healthy ] && return 0; sleep 1; done
  docker logs "$ID-$1" 2>&1 | tail -5; return 1
}

# GraphQL administrativo de PREPARO/CONFERÊNCIA do laboratório (não é o script testado). $1 = texto GraphQL, $2 = sufixo do contêiner
lq() {
  docker exec -i "$ID-$2" sh -c '
    Q=$(cat)
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -s -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql' <<< "$(printf '{"query":"%s"}' "$1")"
}
gid() { lq '{groups{id displayName}}' "$1" | docker exec -i "$ID-$1" jq -r ".data.groups[]|select(.displayName==\"$2\")|.id"; }
mkgroup() { lq "mutation{createGroup(name:\\\"$2\\\"){id}}" "$1" > /dev/null; }
mkuser() { lq "mutation{createUser(user:{id:\\\"$2\\\",email:\\\"$2@lab.test\\\"}){id}}" "$1" > /dev/null; }
adduser() { lq "mutation{addUserToGroup(userId:\\\"$2\\\",groupId:$(gid "$1" "$3")){ok}}" "$1" > /dev/null; }
setpw() { # sufixo usuário senha
  docker exec "$ID-$1" /app/lldap_set_password --base-url http://localhost:17170 --admin-password "$(docker exec "$ID-$1" cat /secrets/ADMIN_PASSWORD)" --username "$2" --password "$3" > /dev/null
}
snap_users() { lq '{users{id email displayName uuid creationDate attributes{name value} groups{displayName}}}' "$1" | docker exec -i "$ID-$1" jq -S -c '.data.users|sort_by(.id)'; }
snap_groups() { lq '{groups{id displayName users{id}}}' "$1" | docker exec -i "$ID-$1" jq -S -c '.data.groups|sort_by(.id)'; }
schema_names() { lq '{schema{userSchema{attributes{name}}}}' "$1" | docker exec -i "$ID-$1" jq -r '.data.schema.userSchema.attributes[].name' | sort; }
schema_full() { lq '{schema{userSchema{attributes{name attributeType isList isVisible isEditable isHardcoded}}}}' "$1" | docker exec -i "$ID-$1" jq -S -c '.data.schema.userSchema.attributes|sort_by(.name)'; }

RC=0; OUTP=""
run_s() { # sufixo [VAR=valor...] -- modo
  local suffix=$1; shift
  local envs=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done
  shift
  RC=0; OUTP=$(env LLDAP_CONTAINER="$ID-$suffix" "${envs[@]}" bash "$SCRIPT" "$@" 2>&1) || RC=$?
  printf '%s\n' "--- $suffix ${envs[*]} $* (rc=$RC)" "$OUTP" >> "$OUT/script.log"
}
want_rc() { [ "$RC" = "$2" ] && ok "$1 (rc=$RC)" || { bad "$1: rc=$RC, esperado $2"; printf '%s\n' "$OUTP" | head -12; }; }
want_out() { grep -qF -- "$2" <<< "$OUTP" && ok "$1" || { bad "$1: saída sem '$2'"; printf '%s\n' "$OUTP" | head -12; }; }
count_out() { [ "$(grep -cF -- "$2" <<< "$OUTP" || true)" = "$3" ] && ok "$1" || bad "$1: $(grep -cF -- "$2" <<< "$OUTP" || true) ocorrências de '$2', esperado $3"; }
GW="gateway-person-id gateway-profile-version gateway-access-version gateway-profile-applying gateway-access-applying phone"

echo "== LLDAP A (fluxo principal)"
start_lldap A lldap && ok "LLDAP A 0.6.3 healthy (base DN de produção)" || { bad "LLDAP A"; exit 1; }
start_lldap B && start_lldap C && ok "LLDAP B e C healthy" || { bad "LLDAP B/C"; exit 1; }

echo "== recusas de uso e de alvo"
RC=0; OUTP=$(bash "$SCRIPT" --check 2>&1) || RC=$?; want_rc "sem LLDAP_CONTAINER: recusa" 2
RC=0; OUTP=$(LLDAP_CONTAINER="$ID-A" bash "$SCRIPT" --apply 2>&1) || RC=$?; want_rc "--apply sem LLDAP_SCHEMA_LAB=1: recusa" 2
RC=0; OUTP=$(LLDAP_CONTAINER=accessgateway-lldap LLDAP_SCHEMA_LAB=1 bash "$SCRIPT" --apply 2>&1) || RC=$?; want_rc "--apply no nome da produção: recusa" 2
RC=0; OUTP=$(LLDAP_CONTAINER="$ID-A" LLDAP_SCHEMA_LAB_FAIL_AFTER=1 bash "$SCRIPT" --apply 2>&1) || RC=$?; want_rc "gancho de falha fora do laboratório: recusa" 2
RC=0; OUTP=$(LLDAP_CONTAINER="$ID-A" bash "$SCRIPT" --destroy 2>&1) || RC=$?; want_rc "modo desconhecido: recusa" 2
RC=0; OUTP=$(LLDAP_CONTAINER="nao-existe-$ID" bash "$SCRIPT" --check 2>&1) || RC=$?; want_rc "contêiner inexistente: fail-closed" 4

echo "== A1: grupos obrigatórios ausentes"
BEFORE=$(schema_full A)
run_s A -- --check; want_rc "--check sem os grupos: BLOQUEIO" 3
want_out "--check informa grupo ausente" "[FALTA] grupo gateway-disabled"
want_out "--check informa o outro grupo ausente" "[FALTA] grupo service-accounts"
run_s A LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "--apply sem os grupos: RECUSADO" 3
want_out "--apply recusa" "RECUSADO"
[ "$(schema_full A)" = "$BEFORE" ] && ok "nada foi criado quando faltam grupos" || bad "esquema mudou com grupo ausente"
mkgroup A service-accounts
run_s A LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "--apply com só um dos grupos: RECUSADO" 3
[ "$(schema_full A)" = "$BEFORE" ] && ok "nada foi criado com um grupo só" || bad "esquema mudou"
mkgroup A gateway-disabled

echo "== A2: esquema incompleto, preservação e apply"
mkuser A alice; mkuser A carol; mkuser A rick
adduser A carol service-accounts; adduser A rick gateway-disabled
lq 'mutation{addUserAttribute(name:\"cpf\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}' A > /dev/null
lq 'mutation{updateUser(user:{id:\"alice\",insertAttributes:[{name:\"cpf\",value:[\"00000000000\"]}]}){ok}}' A > /dev/null
setpw A alice "$(rnd)"
USERS0=$(snap_users A); GROUPS0=$(snap_groups A); SCHEMA0=$(schema_full A)
run_s A -- --check; want_rc "--check com esquema incompleto" 1
count_out "--check lista 6 atributos ausentes" "[FALTA] atributo" 6
[ "$(snap_users A)" = "$USERS0" ] && [ "$(snap_groups A)" = "$GROUPS0" ] && [ "$(schema_full A)" = "$SCHEMA0" ] && ok "--check não alterou usuários, grupos, associações nem esquema" || bad "--check alterou o estado"
run_s A LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "--apply cria os ausentes" 0
count_out "--apply criou 6 atributos" "[CRIA] atributo" 6
NEW=$(comm -13 <(printf '%s\n' "$SCHEMA0" | docker exec -i "$ID-A" jq -r '.[].name' | sort) <(schema_names A) | tr '\n' ' ')
[ "$(printf '%s\n' $NEW | sort | tr '\n' ' ')" = "$(printf '%s\n' $GW | sort | tr '\n' ' ')" ] && ok "só os 6 atributos do contrato foram criados: $NEW" || bad "atributos criados diferem do contrato: $NEW"
[ "$(snap_users A)" = "$USERS0" ] && ok "usuários, atributos (cpf), senhas/contas e associações preservados" || bad "usuários mudaram"
[ "$(snap_groups A)" = "$GROUPS0" ] && ok "grupos e associações preservados (inclui admin e contas técnicas)" || bad "grupos mudaram"
SCH=$(schema_full A)
printf '%s\n' "$SCH" | docker exec -i "$ID-A" jq -e '[.[]|select(.name|startswith("gateway-"))] | length == 5 and all(.attributeType=="STRING" and .isList==false and .isVisible==false and .isEditable==false)' > /dev/null \
  && ok "marcadores criados: STRING, valor único, invisíveis e não editáveis" || bad "propriedades dos marcadores"
printf '%s\n' "$SCH" | docker exec -i "$ID-A" jq -e '[.[]|select(.name=="phone")][0] | .attributeType=="STRING" and .isList==false and .isVisible==true and .isEditable==true' > /dev/null \
  && ok "phone: STRING, valor único, visível e editável" || bad "propriedades de phone"
printf '%s\n' "$SCH" | docker exec -i "$ID-A" jq -e '[.[]|select(.name=="cpf")][0] | .isVisible==true and .isEditable==true' > /dev/null && ok "atributo preexistente (cpf) intocado" || bad "cpf mudou"

echo "== A3: idempotência e check completo"
SCH1=$(schema_full A)
run_s A LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "segunda aplicação" 0
want_out "segunda aplicação não faz nada" "nada a fazer"
count_out "segunda aplicação não cria" "[CRIA]" 0
[ "$(schema_full A)" = "$SCH1" ] && ok "esquema idêntico após a segunda aplicação" || bad "esquema mudou na 2ª aplicação"
run_s A -- --check; want_rc "--check com esquema completo" 0
want_out "--check informa completo" "esquema completo e compatível"
want_out "aviso: presença do grupo não prova o bloqueio" "não comprova o bloqueio efetivo"

echo "== A4: o --check e o script não têm caminho destrutivo"
if grep -nE 'delete(User|Group|UserAttribute)|removeUser|createUser|updateUser|addUserToGroup|createGroup|set_password|rm -' "$SCRIPT" | grep -v '^[0-9]*:#' > "$OUT/forbidden.log"; then bad "verbo proibido no script"; cat "$OUT/forbidden.log"; else ok "script sem remoção, criação de usuário/grupo, associação, senha ou alteração de conta"; fi
[ "$(grep -c 'mutation{' "$SCRIPT")" = 1 ] && grep -n 'mutation{addUserAttribute' "$SCRIPT" | grep -q . && ok "única mutação do script: addUserAttribute (função create_attribute, só no --apply)" || bad "mutações inesperadas"

echo "== B: definições incompatíveis e grupo ausente"
run_s B LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "B: apply sem grupos recusado" 3
mkgroup B gateway-disabled; mkgroup B service-accounts
lq 'mutation{addUserAttribute(name:\"gateway-person-id\",attributeType:STRING,isList:true,isVisible:false,isEditable:false){ok}}' B > /dev/null
lq 'mutation{addUserAttribute(name:\"gateway-access-version\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}' B > /dev/null
lq 'mutation{addUserAttribute(name:\"phone\",attributeType:INTEGER,isList:false,isVisible:true,isEditable:true){ok}}' B > /dev/null
SCHB=$(schema_full B)
run_s B -- --check; want_rc "B: --check com definições incompatíveis" 3
count_out "B: 3 incompatibilidades" "[INCOMPATIVEL]" 3
want_out "B: lista é detectada" "gateway-person-id existe com outra definição"
want_out "B: tipo diferente é detectado" "phone existe com outra definição (INTEGER"
run_s B LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "B: apply recusa e não cria os demais" 3
[ "$(schema_full B)" = "$SCHB" ] && ok "B: nada criado e nenhuma definição sobrescrita" || bad "B: esquema mudou"

echo "== C: falha entre duas criações, permissões insuficientes"
mkgroup C gateway-disabled; mkgroup C service-accounts
mkuser C gateway-pw; adduser C gateway-pw lldap_password_manager
PW=$(rnd); setpw C gateway-pw "$PW"
docker exec -i "$ID-C" sh -c 'cat > /tmp/pw.pass' <<< "$PW"
SCHC=$(schema_full C)
run_s C LLDAP_ADMIN_USER=gateway-pw LLDAP_ADMIN_PASSWORD_FILE=/tmp/pw.pass LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "C: apply com conta sem lldap_admin" 4
[ "$(schema_full C)" = "$SCHC" ] && ok "C: permissão insuficiente não criou nada" || bad "C: esquema mudou sem permissão"
run_s C LLDAP_ADMIN_PASSWORD_FILE=/tmp/nao-existe -- --check; want_rc "C: arquivo de senha ausente: fail-closed" 4
run_s C LLDAP_SCHEMA_LAB=1 LLDAP_SCHEMA_LAB_FAIL_AFTER=2 -- --apply; want_rc "C: falha simulada depois de 2 criações" 4
[ "$(schema_names C | grep -cE '^(gateway-|phone$)')" = 2 ] && ok "C: exatamente 2 atributos criados antes da falha" || bad "C: contagem após a falha"
run_s C -- --check; want_rc "C: --check após a falha parcial" 1
count_out "C: 4 ausentes" "[FALTA] atributo" 4
run_s C LLDAP_SCHEMA_LAB=1 -- --apply; want_rc "C: nova aplicação conclui" 0
count_out "C: recuperação cria só os 4 ausentes" "[CRIA] atributo" 4
run_s C -- --check; want_rc "C: esquema completo após a recuperação" 0

echo "== segredos nos logs"
docker logs "$ID-A" > "$OUT/lldap-A.log" 2>&1 || true; docker logs "$ID-B" > "$OUT/lldap-B.log" 2>&1 || true; docker logs "$ID-C" > "$OUT/lldap-C.log" 2>&1 || true
ADMINPW=$(docker run --rm -v "$ID-sec:/s:ro" --entrypoint cat "$SDK" /s/ADMIN_PASSWORD)
LEAK=0
for s in "$ADMINPW" "$PW"; do for f in "$OUT"/script.log "$OUT"/lldap-*.log "$OUT"/run.log; do grep -qF -- "$s" "$f" && LEAK=$((LEAK + 1)); done; done
for c in A B C; do docker inspect "$ID-$c" | grep -qF -- "$ADMINPW" && LEAK=$((LEAK + 1)); done
grep -qiE 'bearer|eyJ[A-Za-z0-9_-]{20}' "$OUT/script.log" && LEAK=$((LEAK + 1))
[ "$LEAK" = 0 ] && ok "senhas e tokens ausentes da saída do script, dos logs do LLDAP e do docker inspect" || bad "vazamentos: $LEAK"
grep -qiE 'alice@|carol@|rick@|00000000000' "$OUT/script.log" && bad "dado pessoal na saída do script" || ok "nenhum dado pessoal na saída do script"

echo "== compatibilidade: adaptadores da T09.5.10 sobre o esquema criado pelo script (LLDAP A)"
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj .config src/AccessGateway.Identity src/AccessGateway.Identity.Persistence src/AccessGateway.Identity.Protection src/AccessGateway.Identity.Application src/AccessGateway.Identity.Provisioning src/AccessGateway.Identity.Provisioning.Lldap src/AccessGateway.Lldap tests/AccessGateway.Identity.Lldap.Tests | tar xf - -C /w &&
  cd /w && dotnet build tests/AccessGateway.Identity.Lldap.Tests -c Release --nologo -v q -warnaserror' > "$OUT/build.log" 2>&1 && ok "build dos adaptadores e testes com -warnaserror" || { bad "build"; tail -10 "$OUT/build.log"; exit 1; }
docker run --rm --network "$ID" -v "$ID-work:/w" -v "$ID-sec:/secrets:ro" -v "$ID-state:/state" -e LLDAP_HOST=lldap -e GATEWAY_SCHEMA_PREAPPLIED=1 \
  "$SDK" dotnet vstest /w/tests/AccessGateway.Identity.Lldap.Tests/bin/Release/net10.0/AccessGateway.Identity.Lldap.Tests.dll --TestCaseFilter:"FullyQualifiedName~AdapterTests" --logger:"console;verbosity=normal" > "$OUT/tests-adapters.log" 2>&1 || true
echo "-- AdapterTests: $(grep -E 'Total tests|Passed:|Failed:|Skipped:' "$OUT/tests-adapters.log" | tr -s ' ' | paste -sd' ' -)" | tee -a "$OUT/run.log"
if grep -qE "^\s+Failed " "$OUT/tests-adapters.log"; then bad "adaptadores com falha sobre o esquema do script"; grep -E "^\s+Failed " -A8 "$OUT/tests-adapters.log" | head -40; else ok "adaptadores (escrita, leitura, marcadores, falhas parciais) passam sobre o esquema criado pelo script (marcadores invisíveis e não editáveis)"; fi
grep -qE "^\s+Skipped " "$OUT/tests-adapters.log" && bad "testes ignorados" || ok "sem testes ignorados"
grep -qE "Total tests: [1-9]" "$OUT/tests-adapters.log" && ok "testes de adaptador executados" || bad "nenhum teste executado"
docker logs "$ID-A" 2>&1 | grep -qF -- "$ADMINPW" && bad "senha do admin no log do LLDAP A" || ok "senha do admin ausente do log do LLDAP A após os testes"

echo "== proteção"
[ "$SALDO_BEFORE" = "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' saldo360-postgres 2> /dev/null || echo ausente)" ] && ok "PostgreSQL do Saldo360 intacto" || bad "Saldo360 mudou"
[ -z "$(git status --porcelain -- compose.yml compose.lldap.yml authelia caddy lldap src/AccessGateway.Lldap scripts/lldap-service-group.sh scripts/lldap-gateway-accounts.sh)" ] && ok "produção, Authelia, Caddy, LLDAP, AccessGateway.Lldap e scripts de contas: nenhuma alteração" || bad "arquivos protegidos alterados"
printf '\nRESULTADO lldap-identity-schema: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
