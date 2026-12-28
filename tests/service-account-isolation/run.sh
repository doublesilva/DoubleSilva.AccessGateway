#!/usr/bin/env bash
# T09.3.9b.2 — Isolamento de contas técnicas: LLDAP 0.6.3 + Authelia 4.39.28 (imagens de produção), rede Docker interna,
# usuários/segredos fictícios; nada acessa o servidor. O users_filter testado é EXATAMENTE o de authelia/configuration.ldap.yml
# (domínio trocado para o do laboratório); o filtro "anterior" é o mesmo sem a cláusula do service-accounts.
#   A baseline (filtro anterior)  B falha aberta (grupo ausente)  C proteção (grupo criado)  D deriva (associação perdida)
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
ID="agsai-$$"
ROOTDIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOTDIR/.tmp/t09.3.9b.2"
# shellcheck source=../lldap-spike/lib.sh
. "$ROOTDIR/tests/lldap-spike/lib.sh"
T="$HOST_REPO/tests"
FAIL=0
cleanup() {
  docker logs "$ID-authelia" > "$OUT/authelia.log" 2>&1 || true
  docker rm -f "$ID-authelia" "$ID-lldap" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-authelia" "$ID-lldap" "$ID-secrets" > /dev/null 2>&1 || true
}
trap cleanup EXIT
mkdir -p "$OUT"; : > "$OUT/run.log"
lab_secrets
docker network create --internal "$ID" > /dev/null
for v in authelia lldap secrets; do docker volume create "$ID-$v" > /dev/null; done
lab_oidc_secrets
SERVICE_PW=$(rnd); GW_PW=$(rnd)

# filtros: o NOVO sai do arquivo do repositório; o ANTERIOR é o novo sem a cláusula de service-accounts
NEW=$(sed -n "s/^ *users_filter: '\(.*\)'$/\1/p" "$ROOTDIR/authelia/configuration.ldap.yml" | sed 's/dc=home,dc=doublesilva,dc=com/dc=example,dc=test/g')
OLD=$(sed 's/(!(memberOf=cn=service-accounts,ou=groups,dc=example,dc=test))//' <<< "$NEW")
[ "$NEW" != "$OLD" ] && grep -q "service-accounts" <<< "$NEW" || { echo "ERRO: o filtro do repositório não contém a exclusão de service-accounts"; exit 1; }
log "filtro novo : $NEW"
log "filtro antigo: $OLD"

probe() { # fase [env extra...]
  local ph=$1; shift
  docker run --rm --network "$ID" -v "$T:/t:ro" -v "$ID-authelia:/authelia-data:ro" -e LLDAP_URL=http://lldap:17170 -e AUTHELIA_URL=http://authelia:9091 \
    -e ADMIN_PW="$LLDAP_ADMIN_PW" -e CLIENT_SECRET="$CLIENT_SECRET" -e SERVICE_PW="$SERVICE_PW" -e GW_PW="$GW_PW" "$@" \
    python:3.12-slim python -I /t/service-account-isolation/probe.py "$ph" 2>&1 | tee "$OUT/probe-$ph.log"
  return "${PIPESTATUS[0]}"
}
setpw() {
  printf %s "$2" | docker exec -i -e U="$1" "$ID-lldap" sh -c '
    P=$(cat)
    T=$(jq -n --arg p "$LLDAP_LDAP_USER_PASS" "{username:\"admin\",password:\$p}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    LLDAP_USER_PASSWORD="$P" /app/lldap_set_password -b http://localhost:17170 -t "$T" -u "$U" > /dev/null'
}
start_auth() { # filtro
  docker rm -f "$ID-authelia" > /dev/null 2>&1 || true
  # substituição literal (o filtro contém '&', que o sed/sub interpretariam)
  F="$1" awk '{ i = index($0, "__USERS_FILTER__"); if (i) $0 = substr($0, 1, i - 1) ENVIRON["F"] substr($0, i + 16); print }' \
    "$ROOTDIR/tests/service-account-isolation/config/auth.yml" > "$OUT/auth.yml"
  docker run -d --name "$ID-authelia" --network "$ID" --network-alias authelia \
    -v "$ID-authelia:/data" -v "$ID-secrets:/secrets:ro" -v "$HOST_REPO/.tmp/t09.3.9b.2/auth.yml:/config/configuration.yml:ro" \
    -e X_AUTHELIA_CONFIG=/config/configuration.yml -e X_AUTHELIA_CONFIG_FILTERS=template \
    -e AUTHELIA_SESSION_SECRET="$SESSION_SECRET" -e AUTHELIA_STORAGE_ENCRYPTION_KEY="$STORAGE_KEY" \
    -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET="$JWT_SECRET" -e AUTHELIA_IDENTITY_PROVIDERS_OIDC_HMAC_SECRET="$HMAC" \
    -e AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD="$SERVICE_PW" "$AUTHELIA_IMAGE" > /dev/null
  for _ in $(seq 1 60); do
    [ "$(docker inspect -f '{{.State.Status}}' "$ID-authelia")" = running ] || { docker logs "$ID-authelia" 2>&1 | tail -10; return 1; }
    docker run --rm --network "$ID" python:3.12-slim python -c "import urllib.request;urllib.request.urlopen('http://authelia:9091/api/health')" > /dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

log "LLDAP"
start_lldap "$ID-lldap" "$ID-lldap" "$LLDAP_SEED"
for _ in $(seq 1 60); do docker run --rm --network "$ID" python:3.12-slim python -c "import urllib.request;urllib.request.urlopen('http://lldap:17170/health')" > /dev/null 2>&1 && break; sleep 1; done
sleep 3
probe bootstrap || FAIL=1
setpw authelia "$SERVICE_PW"; setpw gateway-api "$GW_PW"
for u in alice bob carol; do setpw "$u" "Lab-$u-Senha-1"; done

log "A — Authelia com o filtro ANTERIOR"
start_auth "$OLD" || exit 1
probe baseline || FAIL=1
PREV=$(sed -n 's/^SUB_ALICE=//p' "$OUT/probe-baseline.log" | tr -d '\r')

log "B/C/D — Authelia com o filtro NOVO (repositório)"
start_auth "$NEW" && log "Authelia subiu com o filtro novo (o bind de serviço no startup funcionou)" || { echo "[FAIL] Authelia não subiu com o filtro novo"; exit 1; }
probe failopen || FAIL=1
probe protect -e PREV_SUB_ALICE="$PREV" || FAIL=1
docker run --rm --network "$ID" -v "$T:/t:ro" python:3.12-slim python -I /t/identity-contract/ldapsearch.py lldap "uid=authelia,ou=people,dc=example,dc=test" "$SERVICE_PW" "ou=people,dc=example,dc=test" alice uid mail 2>&1 | tee "$OUT/ldap-bind.log"
grep -q '^dn: uid=alice' "$OUT/ldap-bind.log" && echo "[PASS] bind LDAP direto da conta técnica (DN fixo, sem passar pelo users_filter) e busca de usuário funcionam" || { echo "[FAIL] bind direto da conta técnica"; FAIL=1; }
docker run --rm --network "$ID" -v "$T:/t:ro" python:3.12-slim python -I /t/identity-contract/ldapsearch.py lldap "uid=gateway-api,ou=people,dc=example,dc=test" "$GW_PW" "ou=people,dc=example,dc=test" bob uid 2>&1 | grep -q '^dn: uid=bob' && echo "[PASS] bind LDAP direto da segunda conta técnica (gateway-api) também preservado" || { echo "[FAIL] bind da gateway-api"; FAIL=1; }
probe drift || FAIL=1

log "E — scripts/lldap-service-group.sh (manutenção e verificação do grupo) contra o LLDAP do laboratório"
docker exec "$ID-lldap" sh -c 'mkdir -p /secrets && printf %s "$LLDAP_LDAP_USER_PASS" > /secrets/ADMIN_PASSWORD'   # só no laboratório (em produção o arquivo já existe)
sg() { env GREEN_LLDAP="$ID-lldap" ALLOW_NON_ROOT=1 "$@" bash "$ROOTDIR/scripts/lldap-service-group.sh" "${SG_CMD:?}"; }
sgo() { SG_CMD=$1 sg SERVICE_ACCOUNTS="authelia gateway-api" OPTIONAL_SERVICE_ACCOUNTS="" 2>&1 | tee -a "$OUT/service-group.log"; return "${PIPESTATUS[0]}"; }
sgo status > /dev/null && echo "[PASS] status: grupo com exatamente as contas técnicas esperadas ⇒ saída 0" || { echo "[FAIL] status inicial"; FAIL=1; }
probe unlink > /dev/null
out=$(sgo status || true)
if grep -q "'gateway-api' NÃO está em service-accounts" <<< "$out"; then echo "[PASS] status acusa conta técnica fora do grupo (saída 1)"; else echo "[FAIL] status não acusou a deriva"; FAIL=1; fi
sgo apply > /dev/null && sgo status > /dev/null && echo "[PASS] apply recoloca a conta técnica e o status volta a 0" || { echo "[FAIL] apply"; FAIL=1; }
probe extra > /dev/null
out=$(sgo status || true)
if grep -q "\[INESPERADO\] 'bob'" <<< "$out"; then echo "[PASS] status acusa membro inesperado (conta humana no grupo)"; else echo "[FAIL] membro inesperado não acusado"; FAIL=1; fi
probe clean > /dev/null
sgo apply | grep -q "já está" && echo "[PASS] apply idempotente (nada a fazer)" || { echo "[FAIL] idempotência"; FAIL=1; }
grep -qE "Lab-|$LLDAP_ADMIN_PW" "$OUT/service-group.log" && { echo "[FAIL] segredo na saída do script"; FAIL=1; } || echo "[PASS] saída do script sem segredos"
if docker logs "$ID-authelia" 2>&1 | grep -iE 'level=(error|fatal)' | grep -viE 'Unsuccessful 1FA|Error occurred getting details|user not found|Authorization Request failed' | grep -iE 'bind|ldap|connect|startup' | head -3 | grep -q .; then echo "[FAIL] erros de bind/LDAP no log do Authelia"; FAIL=1; else echo "[PASS] log do Authelia sem erros de bind/LDAP além das falhas de login esperadas (senha errada/usuário bloqueado)"; fi
log "RESULTADO GERAL: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
exit $FAIL
