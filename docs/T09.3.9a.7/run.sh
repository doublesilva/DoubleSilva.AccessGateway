#!/usr/bin/env bash
# T09.3.9a.7 — Instala lldap-service-account.sh e a versão revisada do lldap-health-push (commit 6ce0398) e provisiona
# SOMENTE a conta técnica "authelia" + LDAP_PASSWORD. Não instala nem ativa o monitor (systemd/Kuma), não roda
# lldap-migrate.sh, não cria grupos home-*, não altera common.sh, Compose, Caddy, Authelia nem o backend; não reinicia nada.
#
#   sudo bash run.sh --check    confere hashes e estado; NÃO altera nada
#   sudo bash run.sh --apply    executa os passos 1-8 e grava a evidência em /root/t09.3.9a.7-evidencia-<data>.txt (600)
#
# Nenhuma credencial é exibida nem gravada na evidência (só nomes, modos, tamanhos e igualdade de hashes).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
APP="${APP_DIR:-$ROOT/app}"
LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"
AUTHELIA="${GREEN_AUTHELIA:-accessgateway-authelia}"
CADDY="${GREEN_CADDY:-accessgateway-caddy}"
ENVF="${GATEWAY_ENV_FILE:-$ROOT/accessgateway.env}"
EVID_DIR="${EVIDENCE_DIR:-/root}"

# Hashes aprovados (commit 6ce0398) e a versão do monitor hoje instalada (T09.3.9a.2)
H_SA=d1ae0f051e6e35a76f4e9598a25161d11279d30568e2f6efd870fffbe58c795e
H_MON_NEW=f5c1b37fc7280663c6acaa309636f7aabef78c02f303876a1c169ff52b0d132a
H_MON_OLD=622075a6b37ee52ae3da2a84eb5a4933667c3cbb74999f4fca205df51ea848ee

SA_DST="$APP/scripts/lldap-service-account.sh"
MON_DST="$APP/infra/lldap-monitor/lldap-health-push"
PW="$ROOT/secrets/authelia/LDAP_PASSWORD"
FAIL=0
pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}} {{.Id}}' "$1" 2> /dev/null || echo ausente; }
backend() { sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$ENVF" 2> /dev/null | tail -1 | tr -d "\"' \r"; }
# consultas somente leitura ao LLDAP (token de admin gerado dentro do container; nada sai além dos nomes)
lq() { # consulta GraphQL, filtro jq
  printf '%s' "$1" | docker exec -i -e F="$2" "$LLDAP" sh -c '
    Q=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql | jq -r "$F"'
}
users_now() { lq '{"query":"{users{id}}"}' '[.data.users[].id]|sort|join(",")'; }
groups_now() { lq '{"query":"{groups{displayName}}"}' '[.data.groups[].displayName]|sort|join(",")'; }
members_of_authelia() { lq '{"query":"{user(userId:\"authelia\"){groups{displayName}}}"}' '[.data.user.groups[].displayName]|sort|join(",")'; }

MODE=${1:---check}
case "$MODE" in --check|--apply) ;; *) echo "uso: sudo bash run.sh --check|--apply" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || [ "${ALLOW_NON_ROOT:-}" = 1 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }

if [ "$MODE" = --apply ]; then
  EV="$EVID_DIR/t09.3.9a.7-evidencia-$(date +%Y%m%dT%H%M%S).txt"
  ( umask 077; : > "$EV" )
  exec > >(tee -a "$EV") 2>&1
  echo "evidência: $EV"
fi
echo "== T09.3.9a.7 ($MODE) $(date --iso-8601=seconds)"

echo "== 1. hashes dos arquivos a instalar (commit 6ce0398)"
[ "$(sha "$HERE/lldap-service-account.sh")" = "$H_SA" ] && pass "lldap-service-account.sh = $H_SA" || fail "lldap-service-account.sh difere do aprovado"
[ "$(sha "$HERE/lldap-health-push")" = "$H_MON_NEW" ] && pass "lldap-health-push = $H_MON_NEW" || fail "lldap-health-push difere do aprovado"
( cd "$HERE" && sha256sum -c SHA256SUMS --quiet ) && pass "SHA256SUMS do pacote confere" || fail "SHA256SUMS do pacote"
[ "$FAIL" = 0 ] || { echo "RECUSADO: arquivos fora do aprovado; nada foi alterado"; exit 1; }

echo "== 2. estado inicial (somente leitura)"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$LLDAP" 2> /dev/null)" = healthy ] && pass "$LLDAP healthy" || fail "$LLDAP não está healthy"
[ "$(backend)" != ldap ] && pass "backend do Authelia: '$(backend)' (vazio = file)" || fail "backend é ldap"
if [ -e "$MON_DST" ]; then [ "$(sha "$MON_DST")" = "$H_MON_OLD" ] || [ "$(sha "$MON_DST")" = "$H_MON_NEW" ] && pass "monitor instalado no repositório: versão conhecida ($(sha "$MON_DST" | cut -c1-12)…)" || fail "monitor instalado com hash desconhecido: recusado"; else fail "monitor ausente em $MON_DST (pacote T09.3.9a.2 instalado?)"; fi
if [ -e "$SA_DST" ]; then [ "$(sha "$SA_DST")" = "$H_SA" ] && pass "lldap-service-account.sh já instalado e idêntico" || fail "$SA_DST existe com conteúdo diferente: recusado"; else pass "lldap-service-account.sh ainda não instalado"; fi
[ ! -e /usr/local/sbin/accessgateway-lldap-health ] && [ ! -e /etc/systemd/system/accessgateway-lldap-health.timer ] && pass "monitor systemd NÃO instalado (e não será)" || fail "monitor systemd já presente"
S_AUTH0=$(started "$AUTHELIA"); S_CADDY0=$(started "$CADDY"); S_LLDAP0=$(started "$LLDAP")
SHA_USERS0=$(sha "$ROOT/data/authelia/users_database.yml"); SHA_COMMON0=$(sha "$APP/scripts/lib/common.sh"); SHA_COMPOSE0=$(sha "$APP/compose.yml"); SHA_ENV0=$(sha "$ENVF")
U0=$(users_now); G0=$(groups_now)
echo "   containers: authelia=${S_AUTH0%% *} caddy=${S_CADDY0%% *} lldap=${S_LLDAP0%% *}"
echo "   usuários no LLDAP: $U0"; echo "   grupos no LLDAP:   $G0"
[ -e "$PW" ] && echo "   LDAP_PASSWORD já existe ($(stat -c '%U:%G %a' "$PW"))" || echo "   LDAP_PASSWORD ausente"
[ "$FAIL" = 0 ] || { echo "RECUSADO: estado inicial inesperado; nada foi alterado"; exit 1; }
[ "$MODE" = --apply ] || { echo "CHECK concluído: nada foi alterado. Rode com --apply para executar."; exit 0; }

echo "== 3. instalação dos 2 arquivos (com backup do monitor anterior)"
if [ "$(sha "$MON_DST")" != "$H_MON_NEW" ]; then
  cp -p "$MON_DST" /root/lldap-health-push.pre-9a7 && pass "backup do monitor anterior em /root/lldap-health-push.pre-9a7 ($(sha /root/lldap-health-push.pre-9a7 | cut -c1-12)…)"
  install -m 755 -o root -g root "$HERE/lldap-health-push" "$MON_DST"
fi
install -m 755 -o root -g root "$HERE/lldap-service-account.sh" "$SA_DST"
[ "$(sha "$SA_DST")" = "$H_SA" ] && [ "$(sha "$MON_DST")" = "$H_MON_NEW" ] && pass "instalados com os hashes aprovados ($(stat -c '%U:%G %a' "$SA_DST"), $(stat -c '%U:%G %a' "$MON_DST"))" || fail "hash após instalar"
[ "$FAIL" = 0 ] || { echo "ABORTADO após a instalação dos arquivos (restaure com: install -m 755 /root/lldap-health-push.pre-9a7 $MON_DST)"; exit 1; }

echo "== 4. status inicial da conta técnica"
set +e; "$SA_DST" status; RC=$?; set -e
echo "   (exit $RC; esperado 1 antes do apply, se a conta ainda não existe)"

echo "== 5. apply (cria só a conta authelia e o LDAP_PASSWORD)"
"$SA_DST" apply && pass "apply concluído" || fail "apply falhou"
[ "$FAIL" = 0 ] || { echo "ABORTADO: veja a evidência; rollback: $SA_DST revert --yes"; exit 1; }
SHA_PW1=$(sha "$PW")

echo "== 6. status depois (bind LDAP real)"
"$SA_DST" status && pass "status OK (conta, grupo exato e bind LDAP com o segredo)" || fail "status depois"

echo "== 7. idempotência (apply de novo, sem redefinir a senha)"
"$SA_DST" apply > /tmp/.9a7-apply2.$$ 2>&1 && grep -q 'já existe' /tmp/.9a7-apply2.$$ && ! grep -qE 'gerado|criada|senha da conta definida' /tmp/.9a7-apply2.$$ \
  && [ "$(sha "$PW")" = "$SHA_PW1" ] && pass "apply repetido: nada criado, senha NÃO redefinida, segredo inalterado" || fail "apply repetido: $(tail -2 /tmp/.9a7-apply2.$$)"
rm -f /tmp/.9a7-apply2.$$

echo "== 8. estado final"
[ "$(members_of_authelia)" = lldap_password_manager ] && pass "conta authelia: somente lldap_password_manager" || fail "grupos da conta: $(members_of_authelia)"
[ "$(stat -c '%U:%G %a' "$PW")" = "root:root 600" ] && pass "LDAP_PASSWORD root:root 600 ($(wc -c < "$PW") bytes)" || fail "LDAP_PASSWORD: $(stat -c '%U:%G %a' "$PW")"
EXPECT_U=$(printf '%s\n' ${U0//,/ } authelia | sort -u | paste -sd, -)
[ "$(users_now)" = "$EXPECT_U" ] && pass "usuários: os existentes intactos + authelia ($(users_now))" || fail "usuários: $(users_now) (esperado $EXPECT_U)"
[ "$(groups_now)" = "$G0" ] && pass "nenhum grupo criado/alterado ($(groups_now))" || fail "grupos mudaram: $(groups_now)"
[ "$(started "$AUTHELIA")" = "$S_AUTH0" ] && pass "Authelia não reiniciado" || fail "Authelia mudou"
[ "$(started "$CADDY")" = "$S_CADDY0" ] && pass "Caddy não reiniciado" || fail "Caddy mudou"
[ "$(started "$LLDAP")" = "$S_LLDAP0" ] && pass "LLDAP não reiniciado" || fail "LLDAP mudou"
[ "$(backend)" != ldap ] && pass "backend do Authelia continua file ('$(backend)')" || fail "backend mudou"
[ "$(sha "$ROOT/data/authelia/users_database.yml")" = "$SHA_USERS0" ] && pass "users_database.yml inalterado" || fail "users_database.yml mudou"
[ "$(sha "$APP/scripts/lib/common.sh")" = "$SHA_COMMON0" ] && [ "$(sha "$APP/compose.yml")" = "$SHA_COMPOSE0" ] && [ "$(sha "$ENVF")" = "$SHA_ENV0" ] && pass "common.sh, compose.yml e accessgateway.env inalterados" || fail "arquivo ativo mudou"
[ ! -e /usr/local/sbin/accessgateway-lldap-health ] && [ ! -e /etc/systemd/system/accessgateway-lldap-health.timer ] && pass "monitor systemd continua NÃO instalado" || fail "monitor systemd apareceu"
echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"
[ "$FAIL" = 0 ]
