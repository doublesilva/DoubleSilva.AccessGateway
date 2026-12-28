#!/usr/bin/env bash
# T09.4.4 — Contrato do scripts/lldap-service-group.sh com a lista PADRÃO atualizada (authelia obrigatória; gateway-api, gateway-pw e
# admin opcionais), contra um LLDAP 0.6.3 REAL descartável (imagem da produção, rede interna, dados fictícios). O script roda num
# Linux root (docker:cli + bash) com o socket do Docker, como nos outros laboratórios. Nada acessa o servidor.
#   contrato de saída: 0 correto · 1 falha de isolamento · 2 uso incorreto
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
ID="agsgc-$$"
ROOTDIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOTDIR/.tmp/t09.4.4"
# shellcheck source=../lldap-spike/lib.sh
. "$ROOTDIR/tests/lldap-spike/lib.sh"
SDK=$SDK_IMAGE
PASS=0; FAIL=0
mkdir -p "$OUT"; : > "$OUT/run.log"
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-lldap" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  for v in root sec data; do docker volume rm "$ID-$v" > /dev/null 2>&1 || true; done
  docker image rm "$ID-runner" > /dev/null 2>&1 || true
}
trap cleanup EXIT

lab_secrets
for v in root sec data; do docker volume create "$ID-$v" > /dev/null; done
docker network create --internal "$ID" > /dev/null
printf FROM' docker:cli\nRUN apk add --no-cache bash coreutils > /dev/null\n' | docker build -q -t "$ID-runner" - > /dev/null
printf %s "$LLDAP_ADMIN_PW" | docker run --rm -i -v "$ID-sec:/s" --entrypoint sh "$SDK" -c '
  cat > /s/ADMIN_PASSWORD; printf %s "'"$LLDAP_JWT"'" > /s/JWT_SECRET; printf %s "'"$LLDAP_SEED"'" > /s/KEY_SEED; chmod 444 /s/*'
docker run --rm -v "$ID-data:/data" --entrypoint sh "$SDK" -c 'chmod 777 /data'
printf 'GATEWAY_MODE=lab\n' | docker run --rm -i -v "$ID-root:/srv" --entrypoint sh "$SDK" -c 'cat > /srv/accessgateway.env; mkdir -p /srv/secrets/authelia'
docker run -d --name "$ID-lldap" --network "$ID" --health-cmd "/app/lldap healthcheck" --health-interval 3s --health-retries 20 --health-start-period 3s \
  -v "$ID-data:/data" -v "$ID-sec:/secrets:ro" -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED \
  -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD -e LLDAP_LDAP_BASE_DN=dc=example,dc=test "$LLDAP_IMAGE" > /dev/null
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-lldap")" = healthy ] && break; sleep 2; done

gq() { # consulta GraphQL (texto) e filtro jq; token de admin nasce dentro do contêiner
  printf '{"query":"%s"}' "$1" | docker exec -i -e F="${2:-.}" "$ID-lldap" sh -c '
    Q=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql | jq -r "$F"'
}
gid() { gq '{groups{id displayName}}' ".data.groups[]|select(.displayName==\"$1\")|.id"; }
mk() { gq "mutation{createUser(user:{id:\\\"$1\\\",email:\\\"$1@example.test\\\"}){id}}" > /dev/null; }
rm_user() { gq "mutation{deleteUser(userId:\\\"$1\\\"){ok}}" > /dev/null; }
join() { gq "mutation{addUserToGroup(userId:\\\"$1\\\",groupId:$(gid service-accounts)){ok}}" > /dev/null; }
leave() { gq "mutation{removeUserFromGroup(userId:\\\"$1\\\",groupId:$(gid service-accounts)){ok}}" > /dev/null; }
members() { gq '{groups{displayName users{id}}}' '[.data.groups[]|select(.displayName=="service-accounts")|.users[].id]|sort|join(",")'; }

script() { # script args... (ambiente extra em ENVX)
  local s=$1; shift
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOST_REPO:/repo:ro" -v "$ID-root:/srv" \
    -e GATEWAY_ROOT=/srv -e GREEN_LLDAP="$ID-lldap" -e LLDAP_BASE_DN=dc=example,dc=test "${ENVX[@]}" "$ID-runner" bash "/repo/scripts/$s" "$@" 2>&1
}
ENVX=()
status() { script lldap-service-group.sh status > "$OUT/last.log" 2>&1 && return 0 || return 1; }
expect() { # descrição rc-esperado [padrão que deve aparecer]
  local rc=0; status || rc=$?
  if [ "$rc" = "$2" ] && { [ -z "${3:-}" ] || grep -q -- "$3" "$OUT/last.log"; }; then ok "$1 (saída $rc)"; else bad "$1: saída $rc, esperado $2 — $(grep -E '^\[(FALTA|INESPERADO)' "$OUT/last.log" | head -2 | tr '\n' ' ')"; fi
}

echo "== lista padrão no script"
grep -q 'OPTIONAL_SERVICE_ACCOUNTS="${OPTIONAL_SERVICE_ACCOUNTS-gateway-api gateway-pw admin}"' "$ROOTDIR/scripts/lldap-service-group.sh" && ok "padrão = gateway-api gateway-pw admin (obrigatória: authelia)" || bad "padrão do script"

echo "== estado atual de produção: authelia + admin (como a T09.3.9b.6/10)"
script lldap-service-account.sh apply > "$OUT/sa.log" 2>&1 && ok "baseline: conta authelia pelo lldap-service-account.sh real" || bad "baseline authelia"
script lldap-service-group.sh apply > "$OUT/apply0.log" 2>&1 && ok "apply cria o grupo e associa authelia e admin" || bad "apply inicial"
AUTH0="$(gq '{user(userId:\"authelia\"){groups{displayName}}}' '[.data.user.groups[].displayName]|sort|join(",")')|$(docker run --rm -v "$ID-root:/srv" --entrypoint sh "$SDK" -c 'sha256sum /srv/secrets/authelia/LDAP_PASSWORD')"
[ "$(members)" = "admin,authelia" ] && ok "membros: admin,authelia" || bad "membros: $(members)"
expect "authelia + admin, gateway-* inexistentes (ignoradas)" 0 "conta opcional 'gateway-pw' não existe: ignorada"
grep -q "conta opcional 'gateway-api' não existe: ignorada" "$OUT/last.log" && ok "gateway-api inexistente é ignorada ([--])" || bad "gateway-api não ignorada"

echo "== contas opcionais existentes e associadas"
mk gateway-api; join gateway-api
expect "gateway-api existente e associada" 0 "\[OK\] 'gateway-api'"
leave gateway-api; rm_user gateway-api
mk gateway-pw; join gateway-pw
expect "gateway-pw existente e associada" 0 "\[OK\] 'gateway-pw'"
mk gateway-api; join gateway-api
expect "gateway-api e gateway-pw existentes e associadas" 0
[ "$(grep -c '^\[OK\]' "$OUT/last.log")" = 5 ] && ok "5 itens [OK] (grupo, authelia, gateway-api, gateway-pw, admin)" || bad "itens OK: $(grep -c '^\[OK\]' "$OUT/last.log")"

echo "== falhas de isolamento"
for a in gateway-pw gateway-api admin; do
  leave "$a"; expect "conta opcional existente FORA do grupo ($a)" 1 "\[FALTA\] a conta técnica '$a' existe e NÃO está em service-accounts"; join "$a"
done
expect "estado restaurado" 0
mk maria; join maria; expect "membro HUMANO no grupo" 1 "\[INESPERADO\] 'maria'"; leave maria; rm_user maria
mk gateway-extra; join gateway-extra; expect "membro DESCONHECIDO (nome parecido, ex.: gateway-extra)" 1 "\[INESPERADO\] 'gateway-extra'"; leave gateway-extra; rm_user gateway-extra
leave authelia; expect "obrigatória authelia FORA do grupo" 1 "\[FALTA\] 'authelia' NÃO está"; join authelia
rm_user authelia; expect "obrigatória authelia INEXISTENTE" 1 "obrigatória 'authelia' não existe"
script lldap-service-account.sh apply > /dev/null 2>&1; join authelia
expect "authelia recriada e associada" 0
for a in gateway-api gateway-pw admin authelia; do leave "$a"; done
gq "mutation{deleteGroup(groupId:$(gid service-accounts)){ok}}" > /dev/null
expect "grupo service-accounts AUSENTE" 1 "grupo service-accounts não existe"
script lldap-service-group.sh apply > "$OUT/apply1.log" 2>&1; expect "recuperação: apply recria o grupo e associa todas as contas existentes" 0
[ "$(members)" = "admin,authelia,gateway-api,gateway-pw" ] && ok "apply associou também gateway-pw (membros: $(members))" || bad "membros após apply: $(members)"

echo "== contrato de saída 2 e idempotência"
rc=0; script lldap-service-group.sh nao-existe > "$OUT/u.log" 2>&1 || rc=$?
[ "$rc" = 2 ] && grep -q 'uso:' "$OUT/u.log" && ok "uso incorreto: saída 2" || bad "uso incorreto: rc=$rc"
rc=0; script lldap-service-group.sh > /dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] && ok "sem argumento: saída 2" || bad "sem argumento: rc=$rc"
M0=$(members)
script lldap-service-group.sh apply > "$OUT/apply2.log" 2>&1
grep -q 'adicionada' "$OUT/apply2.log" && bad "apply repetido alterou algo" || ok "apply repetido idempotente (apenas 'já está')"
[ "$(members)" = "$M0" ] && ok "apply nunca remove nem acrescenta membros além dos conhecidos" || bad "membros mudaram"
mk maria; join maria; script lldap-service-group.sh apply > /dev/null 2>&1; [ "$(members)" = "$M0,maria" ] || [ "$(members | tr ',' '\n' | grep -c maria)" = 1 ] && ok "apply não remove o humano indevido (decisão humana; status continua acusando)" || bad "apply removeu humano"
expect "humano ainda acusado após apply" 1 "\[INESPERADO\] 'maria'"; leave maria; rm_user maria

echo "== lista customizada continua funcionando (variável de ambiente)"
ENVX=(-e OPTIONAL_SERVICE_ACCOUNTS=""); expect "OPTIONAL vazio: gateway-* passam a ser membros desconhecidos" 1 "\[INESPERADO\] 'gateway-pw'"
ENVX=(-e OPTIONAL_SERVICE_ACCOUNTS="gateway-api gateway-pw admin"); expect "lista explícita igual ao padrão" 0
ENVX=()

echo "== compatibilidade com lldap-service-account.sh e lldap-gateway-accounts.sh"
script lldap-service-account.sh status > "$OUT/sa2.log" 2>&1 && ok "lldap-service-account.sh status (authelia) continua 0 com service-accounts" || bad "service-account status: $(tail -2 "$OUT/sa2.log")"
AUTH1="$(gq '{user(userId:\"authelia\"){groups{displayName}}}' '[.data.user.groups[].displayName]|sort|join(",")')|$(docker run --rm -v "$ID-root:/srv" --entrypoint sh "$SDK" -c 'sha256sum /srv/secrets/authelia/LDAP_PASSWORD')"
[ "$AUTH0" = "$AUTH1" ] && ok "authelia: grupos (lldap_password_manager,service-accounts) e segredo idênticos; sem lldap_admin" || bad "authelia mudou: $AUTH0 → $AUTH1"
# remove as contas manuais e usa o provisionamento real
rm_user gateway-api; rm_user gateway-pw
script lldap-gateway-accounts.sh apply > "$OUT/ga1.log" 2>&1 && ok "lldap-gateway-accounts.sh apply (com o grupo já existente)" || bad "ga apply: $(tail -3 "$OUT/ga1.log")"
expect "status do grupo com as contas provisionadas pelo lldap-gateway-accounts.sh" 0
script lldap-gateway-accounts.sh apply > "$OUT/ga2.log" 2>&1 && ! grep -qE 'criada|adicionada|definida|gerado' "$OUT/ga2.log" && ok "provisionamento idempotente" || bad "ga idempotência"
script lldap-service-group.sh apply > "$OUT/apply3.log" 2>&1; grep -q 'adicionada' "$OUT/apply3.log" && bad "lldap-service-group.sh apply mexeu em contas já provisionadas" || ok "lldap-service-group.sh apply não altera contas já provisionadas"
script lldap-gateway-accounts.sh status > "$OUT/ga3.log" 2>&1 && ok "lldap-gateway-accounts.sh status: 0" || bad "ga status"
script lldap-gateway-accounts.sh revert --yes > /dev/null 2>&1
expect "após o revert das contas: volta ao estado de produção (authelia + admin)" 0

echo "== sem segredos nas saídas"
S=$(printf '%s\n' "$LLDAP_ADMIN_PW" "$(docker run --rm -v "$ID-root:/srv" --entrypoint sh "$SDK" -c 'cat /srv/secrets/authelia/LDAP_PASSWORD')")
LEAK=0; while IFS= read -r s; do grep -qF -- "$s" "$OUT"/*.log && LEAK=1; done <<< "$S"
[ "$LEAK" = 0 ] && ok "senha do admin e da authelia ausentes de todas as saídas" || bad "segredo em saída"

printf '\nRESULTADO service-group-contract: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
