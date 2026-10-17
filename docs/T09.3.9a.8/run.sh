#!/usr/bin/env bash
# T09.3.9a.8 — Ativa o monitor independente do LLDAP (units systemd + timer) usando infra/lldap-monitor/install.sh.
# NÃO altera a conta técnica nem a senha, não roda lldap-migrate.sh, não toca Authelia/Caddy/Compose/common.sh/backend,
# não reinicia containers. Pré-requisito manual: monitor Push no Kuma + /etc/accessgateway/lldap-kuma-push.conf (root 600).
#
#   sudo bash run.sh --check    confere tudo e executa install.sh --check (somente leitura)
#   sudo bash run.sh --apply    idem + install.sh --apply + verificações; evidência em /root/t09.3.9a.8-evidencia-<data>.txt (600)
#
# A URL de push (token) nunca é lida nem impressa por este roteiro: só se confere dono, modo e o formato do host.
set -Eeuo pipefail
ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
APP="${APP_DIR:-$ROOT/app}"
MON="$APP/infra/lldap-monitor"
LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"
AUTHELIA="${GREEN_AUTHELIA:-accessgateway-authelia}"
CADDY="${GREEN_CADDY:-accessgateway-caddy}"
ENVF="${GATEWAY_ENV_FILE:-$ROOT/accessgateway.env}"
PUSH=/etc/accessgateway/lldap-kuma-push.conf
PW="$ROOT/secrets/authelia/LDAP_PASSWORD"
UNIT=accessgateway-lldap-health
EVID_DIR="${EVIDENCE_DIR:-/root}"
FAIL=0
pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}} {{.Id}}' "$1" 2> /dev/null || echo ausente; }
backend() { sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$ENVF" 2> /dev/null | tail -1 | tr -d "\"' \r"; }

# Hashes aprovados dos arquivos do monitor (commit 6ce0398 / 033340e)
declare -A WANT=(
  [install.sh]=ee70ed7660681e1bbd47759ee201bdd0f1d1edbb2a2702c4dcf726d515689361
  [accessgateway-lldap-health.service]=38f2b487e3ff6bf2e1f0eb9f7710987cc9a833c7c4fb90bd3b81d92e304e90af
  [accessgateway-lldap-health.timer]=edf9c67411b32a8eb607c036bb9671a9cafcd18c19a9b8389d48f8c65ec1fd96
  [lldap-health-push]=876c0502aad21ff3f44f2c74179b8359ab180cd0e971e82c4c06dbef4fc2a848   # T09.3.9a.8.1: exige 200 {"ok":true}
)

MODE=${1:---check}
case "$MODE" in --check|--apply) ;; *) echo "uso: sudo bash run.sh --check|--apply" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || [ "${ALLOW_NON_ROOT:-}" = 1 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }
if [ "$MODE" = --apply ]; then
  EV="$EVID_DIR/t09.3.9a.8-evidencia-$(date +%Y%m%dT%H%M%S).txt"
  ( umask 077; : > "$EV" )
  exec > >(tee -a "$EV") 2>&1
  echo "evidência: $EV"
fi
echo "== T09.3.9a.8 ($MODE) $(date --iso-8601=seconds)"

echo "== 1. LLDAP e conta técnica"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$LLDAP" 2> /dev/null)" = healthy ] && pass "$LLDAP healthy" || fail "$LLDAP não está healthy"
bash "$APP/scripts/lldap-service-account.sh" status > /tmp/.9a8-status.$$ 2>&1 && pass "lldap-service-account.sh status OK (inclui o bind LDAP real)" || { fail "status da conta técnica"; sed 's/^/   /' /tmp/.9a8-status.$$; }
rm -f /tmp/.9a8-status.$$
[ "$(backend)" != ldap ] && pass "backend do Authelia: '$(backend)' (vazio = file)" || fail "backend é ldap"

echo "== 2. arquivos do monitor instalados e permissões"
for f in "${!WANT[@]}"; do
  if [ -f "$MON/$f" ] && [ "$(sha "$MON/$f")" = "${WANT[$f]}" ]; then pass "$f = ${WANT[$f]:0:12}… ($(stat -c '%U:%G %a' "$MON/$f"))"; else fail "$f ausente ou com hash diferente do aprovado"; fi
done
[ ! -e /usr/local/sbin/$UNIT ] && [ ! -e /etc/systemd/system/$UNIT.timer ] && pass "monitor ainda não instalado no systemd" || echo "   AVISO: já há arquivos do monitor no systemd (o --apply guarda cópias *.prev)"

echo "== 3. arquivo de push (sem ler o token)"
if [ -s "$PUSH" ]; then
  [ "$(stat -c '%U:%G %a' "$PUSH")" = "root:root 600" ] && pass "$PUSH root:root 600" || fail "$PUSH com dono/modo $(stat -c '%U:%G %a' "$PUSH") (esperado root:root 600)"
  # T09.3.9a.8.1: só o alias kuma.home entrega o push sem SSO; kuma.home.doublesilva.com responde 302 (Authelia).
  grep -qE '^url = "https://kuma\.home/api/push/[A-Za-z0-9]+"$' "$PUSH" && pass "formato: url = \"https://kuma.home/api/push/<token>\" (rota de push sem SSO)" \
    || fail "$PUSH deve ter url = \"https://kuma.home/api/push/<token>\" (host atual: $(sed -n 's#^url = "https://\([^/]*\)/.*#\1#p' "$PUSH"))"
else
  fail "$PUSH ausente: crie o monitor Push no Kuma e grave a URL (comando no relatório)"
fi
[ -r /etc/homeautomation/certs/caddy-local-root.crt ] && pass "CA do Kuma legível (/etc/homeautomation/certs/caddy-local-root.crt)" || fail "CA do Kuma ausente"
[ "$FAIL" = 0 ] || { echo "RECUSADO: pré-condições não atendidas; nada foi alterado"; exit 1; }

echo "== 4. install.sh --check (somente leitura)"
RC=0; bash "$MON/install.sh" --check > /tmp/.9a8-i.$$ 2>&1 || RC=$?; sed "s/^/   /" /tmp/.9a8-i.$$; rm -f /tmp/.9a8-i.$$
[ "$RC" = 0 ] && pass "install.sh --check concluído (dry-run do verificador: sem envio ao Kuma)" || fail "install.sh --check"
[ "$FAIL" = 0 ] || { echo "RECUSADO; nada foi alterado"; exit 1; }
[ "$MODE" = --apply ] || { echo "CHECK concluído: nada foi alterado. Rode --apply para ativar."; exit 0; }

S_AUTH0=$(started "$AUTHELIA"); S_CADDY0=$(started "$CADDY"); S_LLDAP0=$(started "$LLDAP"); PW_SHA0=$(sha "$PW")
SHA_ENV0=$(sha "$ENVF"); SHA_COMMON0=$(sha "$APP/scripts/lib/common.sh"); SHA_COMPOSE0=$(sha "$APP/compose.yml")

echo "== 5. install.sh --apply (script, units e timer do monitor)"
RC=0; bash "$MON/install.sh" --apply > /tmp/.9a8-i.$$ 2>&1 || RC=$?; sed "s/^/   /" /tmp/.9a8-i.$$; rm -f /tmp/.9a8-i.$$
[ "$RC" = 0 ] && pass "install.sh --apply concluído" || fail "install.sh --apply"

echo "== 6. verificação do monitor"
[ "$(systemctl is-active $UNIT.timer)" = active ] && [ "$(systemctl is-enabled $UNIT.timer)" = enabled ] && pass "timer ativo e habilitado" || fail "timer"
cmp -s "$MON/lldap-health-push" /usr/local/sbin/$UNIT && [ "$(stat -c '%U:%G %a' /usr/local/sbin/$UNIT)" = "root:root 755" ] && pass "/usr/local/sbin/$UNIT = o aprovado (root:root 755)" || fail "script instalado"
[ "$(systemctl show $UNIT.service -p Result --value)" = success ] && pass "primeira execução do serviço: success" || fail "primeira execução: $(systemctl show $UNIT.service -p Result --value)"
journalctl -u $UNIT.service -n 5 --no-pager -o cat | grep -q 'enviado ao Kuma: status=up' && pass "journal: heartbeat enviado com status=up" || fail "journal sem 'enviado ao Kuma: status=up'"
N0=$(journalctl -u $UNIT.service --no-pager -o cat | grep -c 'enviado ao Kuma: status=up' || true)
echo "   aguardando o próximo disparo do timer (até 100 s)…"
for _ in $(seq 1 100); do
  N1=$(journalctl -u $UNIT.service --no-pager -o cat | grep -c 'enviado ao Kuma: status=up' || true)
  [ "$N1" -gt "$N0" ] && break; sleep 1
done
[ "${N1:-$N0}" -gt "$N0" ] && pass "timer disparou sozinho: novo heartbeat up ($N0 → $N1)" || fail "o timer não disparou em 100 s"
systemctl list-timers $UNIT.timer --no-pager | sed 's/^/   /'
journalctl -u $UNIT --no-pager -o cat | grep -qE 'api/push/[A-Za-z0-9]+' && fail "a URL de push apareceu no journal" || pass "a URL/token não aparece no journal"
echo "   (confira no Kuma: o monitor 'LLDAP — AccessGateway' deve estar verde/UP, com o heartbeat mais recente de ≤ 1 min)"

echo "== 7. nada mais foi tocado"
[ "$(started "$AUTHELIA")" = "$S_AUTH0" ] && [ "$(started "$CADDY")" = "$S_CADDY0" ] && [ "$(started "$LLDAP")" = "$S_LLDAP0" ] && pass "Authelia, Caddy e LLDAP sem reinício (mesmos StartedAt/RestartCount)" || fail "algum container mudou"
[ "$(sha "$PW")" = "$PW_SHA0" ] && pass "LDAP_PASSWORD intacto (senha não redefinida)" || fail "LDAP_PASSWORD mudou"
[ "$(backend)" != ldap ] && [ "$(sha "$ENVF")" = "$SHA_ENV0" ] && pass "backend do Authelia continua file; accessgateway.env intacto" || fail "backend/env"
[ "$(sha "$APP/scripts/lib/common.sh")" = "$SHA_COMMON0" ] && [ "$(sha "$APP/compose.yml")" = "$SHA_COMPOSE0" ] && pass "common.sh e compose.yml intactos" || fail "common.sh/compose.yml"
bash "$APP/scripts/lldap-service-account.sh" status > /dev/null 2>&1 && pass "conta técnica continua autenticando (status OK)" || fail "status final da conta"
echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"
[ "$FAIL" = 0 ] || echo "Se necessário, rollback do monitor: sudo bash $MON/install.sh --revert"
[ "$FAIL" = 0 ]
