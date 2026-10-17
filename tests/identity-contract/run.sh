#!/usr/bin/env bash
# T09.3.9b.1 — Laboratório descartável do contrato de identidade: LLDAP 0.6.3 + Authelia 4.39.28 (imagens de produção),
# rede Docker interna, usuários/senhas/segredos fictícios. Não acessa o servidor. Saída: .tmp/t09.3.9b.1/probe-*.log
#   fase bootstrap: esquema/atributos personalizados/usuários/grupos no LLDAP; fase ldap: unicidade, concorrência,
#   renomeação; Authelia com backend LDAP + atributos extras + claims_policy; fase oidc: claims, escopos, sub, desativação.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
ID="agidc-$$"
OUT="$(cd "$(dirname "$0")/../.." && pwd)/.tmp/t09.3.9b.1"
# shellcheck source=../lldap-spike/lib.sh
. "$(cd "$(dirname "$0")" && pwd)/../lldap-spike/lib.sh"
CFG="$HOST_REPO/tests/identity-contract"
FAIL=0
cleanup() {
  docker logs "$ID-authelia" > "$OUT/authelia.log" 2>&1 || true
  docker rm -f "$ID-authelia" "$ID-lldap" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-authelia" "$ID-lldap" "$ID-secrets" > /dev/null 2>&1 || true
}
[ -n "${KEEP_LAB:-}" ] || trap cleanup EXIT
mkdir -p "$OUT"; : > "$OUT/run.log"
lab_secrets
docker network create --internal "$ID" > /dev/null
for v in authelia lldap secrets; do docker volume create "$ID-$v" > /dev/null; done
lab_oidc_secrets
SERVICE_PW=$(rnd)

probe() { # fase
  docker run --rm --network "$ID" -v "$CFG:/p:ro" -e ADMIN_PW="$LLDAP_ADMIN_PW" -e CLIENT_SECRET="$CLIENT_SECRET" -e SERVICE_PW="$SERVICE_PW" \
    python:3.12-slim python -I /p/probe.py "$1" 2>&1 | tee "$OUT/probe-$1.log"
  return "${PIPESTATUS[0]}"
}
setpw() { # usuário senha
  printf %s "$2" | docker exec -i -e U="$1" "$ID-lldap" sh -c '
    P=$(cat)
    T=$(jq -n --arg p "$LLDAP_LDAP_USER_PASS" "{username:\"admin\",password:\$p}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    LLDAP_USER_PASSWORD="$P" /app/lldap_set_password -b http://localhost:17170 -t "$T" -u "$U" > /dev/null'
}

log "LLDAP"
start_lldap "$ID-lldap" "$ID-lldap" "$LLDAP_SEED"
for _ in $(seq 1 60); do docker run --rm --network "$ID" python:3.12-slim python -c "import urllib.request;urllib.request.urlopen('http://lldap:17170/health')" > /dev/null 2>&1 && break; sleep 1; done
sleep 3
export LLDAP_URL=http://lldap:17170
probe bootstrap || FAIL=1
for u in alice bob carol; do setpw "$u" "Lab-$u-Senha-1"; done
setpw authelia "$SERVICE_PW"

log "Authelia 4.39.28 (backend LDAP, atributos extras, claims_policy)"
docker run -d --name "$ID-authelia" --network "$ID" --network-alias authelia \
  -v "$ID-authelia:/data" -v "$ID-secrets:/secrets:ro" -v "$CFG/config/identity.yml:/config/configuration.yml:ro" \
  -e X_AUTHELIA_CONFIG=/config/configuration.yml -e X_AUTHELIA_CONFIG_FILTERS=template \
  -e AUTHELIA_SESSION_SECRET="$SESSION_SECRET" -e AUTHELIA_STORAGE_ENCRYPTION_KEY="$STORAGE_KEY" \
  -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET="$JWT_SECRET" -e AUTHELIA_IDENTITY_PROVIDERS_OIDC_HMAC_SECRET="$HMAC" \
  -e AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD="$SERVICE_PW" "$AUTHELIA_IMAGE" > /dev/null
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Status}}' "$ID-authelia")" = running ] || { docker logs "$ID-authelia" 2>&1 | tail -15; exit 1; }
  docker run --rm --network "$ID" python:3.12-slim python -c "import urllib.request;urllib.request.urlopen('http://authelia:9091/api/health')" > /dev/null 2>&1 && break; sleep 1
done
export AUTHELIA_URL=http://authelia:9091
probe ldap || FAIL=1
probe oidc || FAIL=1
# reuso de username: remove o bob, cria OUTRA pessoa com o mesmo username e compara o sub
PREV_SUB=$(sed -n 's/^SUB_BOB=//p' "$OUT/probe-oidc.log" | tr -d '\r')
probe recreate || FAIL=1
setpw bob "Lab-bob-Senha-2"
docker run --rm --network "$ID" -v "$CFG:/p:ro" -e CLIENT_SECRET="$CLIENT_SECRET" -e PREV_SUB="$PREV_SUB" python:3.12-slim python -I /p/probe.py reuse 2>&1 | tee "$OUT/probe-reuse.log" || FAIL=1
[ -z "${KEEP_LAB:-}" ] || echo "LAB_ID=$ID"
log "RESULTADO GERAL: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
exit $FAIL
