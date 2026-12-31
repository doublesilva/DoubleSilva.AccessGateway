#!/usr/bin/env bash
# T10.2 — "Esqueci a senha" pelo compose real (compose.yml + compose.lldap.yml + compose.redis.yml) com authelia/configuration.ldap.yml sem alterações:
# Authelia, LLDAP, Redis das sessões e um SMTP fictício com TLS, em rede interna. Segredos e usuários fictícios; não acessa o servidor nem envia e-mail real.
# Uso: tests/password-reset/run.sh        saída em .tmp/t10.2/
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
OUT="$(pwd)/.tmp/t10.2"
# shellcheck source=../lldap-spike/lib.sh
. tests/lldap-spike/lib.sh

R=.tmp/password-reset
ROOT="$HOST_REPO/$R"
A=agpwreset-authelia
L=agpwreset-lldap
FAIL=0
export GATEWAY_ROOT="$ROOT" LAB_DIR="$ROOT" LAB_TESTS="$HOST_REPO/tests" LAB_CONFIG="$HOST_REPO/authelia/configuration.ldap.yml"
export GATEWAY_SMTP_ADDRESS=submissions://smtp:465 GATEWAY_SMTP_USERNAME=lab GATEWAY_SMTP_SENDER="Access Gateway <gateway@example.test>"
dc() { docker compose -p agpwreset -f compose.yml -f compose.lldap.yml -f compose.redis.yml -f tests/password-reset/compose.test.yml --profile lldap "$@"; }
pass() { log "[PASS] $1"; }
fail() { log "[FAIL] $1"; FAIL=1; }
cleanup() {
  docker logs "$L" > "$OUT/lldap.log" 2>&1 || true
  dc down -v --remove-orphans > /dev/null 2>&1 || true
  [ -n "${KEEP_TMP:-}" ] || rm -rf "$R"
}
trap cleanup EXIT

rm -rf "$OUT" "$R"
mkdir -p "$OUT" "$R/data/authelia" "$R/data/lldap" "$R/secrets/lldap" "$R/secrets/authelia/oidc/clients" "$R/smtp" "$R/mail"
rnd > "$R/secrets/lldap/KEY_SEED"; rnd > "$R/secrets/lldap/JWT_SECRET"; rnd > "$R/secrets/lldap/ADMIN_PASSWORD"
for s in JWT_SECRET SESSION_SECRET STORAGE_ENCRYPTION_KEY LDAP_PASSWORD SMTP_PASSWORD REDIS_PASSWORD oidc/hmac_secret; do rnd > "$R/secrets/authelia/$s"; done
docker run --rm --network none -v "$ROOT:/r" --entrypoint sh "$AUTHELIA_IMAGE" -c '
  authelia crypto pair rsa generate --bits 2048 --directory /r/secrets/authelia/oidc --file.private-key jwks-rsa.key --file.public-key jwks-rsa.pub &&
  authelia crypto certificate rsa generate --common-name smtp --sans smtp --directory /r/smtp &&
  d=$(authelia crypto hash generate pbkdf2 --variant sha512 --password ficticio | sed -n "s/^Digest: //p") &&
  for c in homeautomation-panel homeautomation-outhome jarvis-home saldo360 gateway-admin-bff; do printf %s "$d" > /r/secrets/authelia/oidc/clients/$c.digest; done' > /dev/null

probe() {
  local rc=0
  docker run --rm --network agpwreset_internal -v "$HOST_REPO/tests:/t:ro" -v "$ROOT/mail:/mail:ro" -e ADMIN_PW="$(cat "$R/secrets/lldap/ADMIN_PASSWORD")" \
    python:3.12-slim python -I /t/password-reset/probe.py "$1" 2>&1 | tee -a "$OUT/run.log" || rc=1 # pipefail: vale a falha da sonda
  [ "$rc" = 0 ] || FAIL=1
}
setpw() { # usuário senha
  printf %s "$2" | docker exec -i -e U="$1" "$L" sh -c '
    P=$(cat)
    T=$(jq -n --arg p "$(cat /secrets/ADMIN_PASSWORD)" "{username:\"admin\",password:\$p}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    LLDAP_USER_PASSWORD="$P" /app/lldap_set_password -b http://localhost:17170 -t "$T" -u "$U" > /dev/null'
}
up() { # rótulo
  dc up -d --wait --wait-timeout 90 authelia smtp > "$OUT/up-$1.log" 2>&1 && return 0
  fail "Authelia não subiu ($1): $(docker logs "$A" 2>&1 | grep -E 'level=(error|fatal)' | tail -3)"; exit 1
}
keep_log() { docker logs "$A" >> "$OUT/authelia.log" 2>&1; }

log "LLDAP e usuários fictícios"
dc up -d --wait --wait-timeout 90 lldap > "$OUT/up-lldap.log" 2>&1 || { fail "LLDAP: $(tail -2 "$OUT/up-lldap.log")"; exit 1; }
probe bootstrap
setpw authelia "$(cat "$R/secrets/authelia/LDAP_PASSWORD")"
for u in alice bob carol dave erin tecnica; do setpw "$u" "Lab-$u-Senha-1"; done
setpw curta curta-12 # senha anterior à política

sed '/^  password_reset:/,/disable:/s/disable: false/disable: true/' authelia/configuration.ldap.yml > "$R/desligado.yml"
cmp -s "$R/desligado.yml" authelia/configuration.ldap.yml && { fail "password_reset não está ligado em authelia/configuration.ldap.yml"; exit 1; }
LAB_CONFIG="$ROOT/desligado.yml" up desligado
probe off; keep_log
up ligado
probe on; keep_log
LAB_LIFESPAN=3s up vencido
probe expired
docker stop -t 1 agpwreset-smtp > /dev/null
probe smtpdown; keep_log

if grep -qE 'eyJ[A-Za-z0-9_-]{20,}|Lab-[a-z]+-(Senha|Nova|Outra)' "$OUT/authelia.log"; then fail "link ou senha no log do Authelia"; else pass "log do Authelia sem link nem senha"; fi
log "RESULTADO GERAL: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
exit $FAIL
