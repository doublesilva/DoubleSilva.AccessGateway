#!/usr/bin/env bash
# T09.3.9b.4 — Atualização SELETIVA do monitor LLDAP com a verificação de isolamento das contas técnicas.
# Instala (com backup) apenas: lldap-health-push, accessgateway-lldap-health.service (RuntimeDirectory), lldap-service-account.sh
# (compatível com o grupo service-accounts) e, se ainda não existir, lldap-service-group.sh. Reaproveita o timer e o monitor Push
# existentes. NÃO cria nem altera grupos/usuários (não roda `lldap-service-group.sh apply`), não toca Authelia/Caddy/Compose/backend,
# não reinicia containers, não altera o token/monitor do Kuma.
#
#   sudo bash run.sh --check | --apply | --rollback
# Arquivos ao lado deste roteiro: lldap-health-push, accessgateway-lldap-health.service, lldap-service-account.sh, lldap-service-group.sh
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
APP="${APP_DIR:-$ROOT/app}"
MON="$APP/infra/lldap-monitor"
UNIT=accessgateway-lldap-health
SBIN=/usr/local/sbin/$UNIT
LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"
AUTHELIA="${GREEN_AUTHELIA:-accessgateway-authelia}"
CADDY="${GREEN_CADDY:-accessgateway-caddy}"
ENVF="${GATEWAY_ENV_FILE:-$ROOT/accessgateway.env}"
PW="$ROOT/secrets/authelia/LDAP_PASSWORD"
BK=/root/t09.3.9b.4-backup
# [arquivo]=hash novo ; hashes anteriores aceitos
declare -A NEW=(
  [lldap-health-push]=b2616479d23a87253e22f6a3830cfe954f679cc6dce5b5a3cd37375e74f897ba
  [accessgateway-lldap-health.service]=c55a4ac8a5ab1359006b78040481d7a10dd66bb90e812775df2edcd9ad90666a
  [lldap-service-account.sh]=62ec1376b4bb4938e0ea70c5adf44e645b0805125719d152ea0d3c42e60b90b4
  [lldap-service-group.sh]=6002fa7cfb6060c0325f26c0bb0dfcf1e7843bf3e04949d5e26873479c7953dc
)
declare -A OLD=(
  [lldap-health-push]=876c0502aad21ff3f44f2c74179b8359ab180cd0e971e82c4c06dbef4fc2a848
  [accessgateway-lldap-health.service]=38f2b487e3ff6bf2e1f0eb9f7710987cc9a833c7c4fb90bd3b81d92e304e90af
  [lldap-service-account.sh]=d1ae0f051e6e35a76f4e9598a25161d11279d30568e2f6efd870fffbe58c795e
)
declare -A DST=(
  [lldap-health-push]="$MON/lldap-health-push"
  [accessgateway-lldap-health.service]="$MON/accessgateway-lldap-health.service"
  [lldap-service-account.sh]="$APP/scripts/lldap-service-account.sh"
  [lldap-service-group.sh]="$APP/scripts/lldap-service-group.sh"
)
declare -A MODE=([lldap-health-push]=755 [accessgateway-lldap-health.service]=644 [lldap-service-account.sh]=755 [lldap-service-group.sh]=755)
FAIL=0
pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$1" 2> /dev/null || echo ausente; }
confirmed() { journalctl -u $UNIT.service --no-pager -o cat 2> /dev/null | grep -c 'enviado ao Kuma: status=up (HTTP 200, ok:true)' || true; }
systemd_installed() { [ -e "$SBIN" ] && [ -e /etc/systemd/system/$UNIT.timer ]; }
backend() { sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$ENVF" 2> /dev/null | tail -1 | tr -d "\"' \r"; }

MODE_=${1:---check}
case "$MODE_" in --check|--apply|--rollback) ;; *) echo "uso: sudo bash run.sh --check|--apply|--rollback" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }
if [ "$MODE_" != --check ]; then
  EV="/root/t09.3.9b.4-evidencia-$(date +%Y%m%dT%H%M%S).txt"; ( umask 077; : > "$EV" ); exec > >(tee -a "$EV") 2>&1; echo "evidência: $EV"
fi
echo "== T09.3.9b.4 ($MODE_) $(date --iso-8601=seconds)"

reinstall_monitor() { # reaplica script + units do repositório no systemd (reaproveita o timer e o push)
  local rc=0; bash "$MON/install.sh" --apply > /tmp/.9b4.$$ 2>&1 || rc=$?; sed 's/^/   /' /tmp/.9b4.$$; rm -f /tmp/.9b4.$$; return $rc
}

if [ "$MODE_" = --rollback ]; then
  for f in "${!DST[@]}"; do
    if [ -e "$BK/$f.absent" ]; then rm -f "${DST[$f]}"; pass "$f: removido (não existia antes)"
    elif [ -s "$BK/$f" ]; then install -m "${MODE[$f]}" -o root -g root "$BK/$f" "${DST[$f]}"; pass "$f: versão anterior restaurada"
    else echo "   $f: sem backup (nada a restaurar)"; fi
  done
  if systemd_installed; then reinstall_monitor && pass "monitor reinstalado com os arquivos anteriores" || fail "reinstalação"; fi
  rm -rf /run/accessgateway-lldap-health
  echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"; [ "$FAIL" = 0 ]; exit
fi

echo "== 1. pacote e arquivos instalados"
for f in "${!NEW[@]}"; do
  [ "$(sha "$HERE/$f")" = "${NEW[$f]}" ] && pass "$f do pacote = ${NEW[$f]:0:12}…" || fail "$f do pacote difere do aprovado"
done
for f in "${!DST[@]}"; do
  d="${DST[$f]}"
  if [ ! -e "$d" ]; then
    if [ -z "${OLD[$f]:-}" ]; then pass "$f: ainda não instalado (arquivo novo)"; else fail "$f ausente em $d (pré-requisito das tarefas anteriores)"; fi
  else
    c=$(sha "$d")
    if [ "$c" = "${NEW[$f]}" ]; then pass "$f: já é a versão nova"
    elif [ "$c" = "${OLD[$f]:-x}" ]; then pass "$f: versão anterior conhecida (${c:0:12}…)"
    else fail "$f instalado com hash DESCONHECIDO (${c:0:12}…): recusado"; fi
  fi
done

echo "== 2. estado atual (somente leitura)"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$LLDAP" 2> /dev/null)" = healthy ] && pass "$LLDAP healthy" || fail "$LLDAP não está healthy"
echo "   backend do Authelia: '$(backend)' (vazio = file): a verificação de isolamento só vale com ldap (antes do cutover o monitor ignora o grupo)"
if systemd_installed; then
  echo "   monitor no systemd: instalado; timer $(systemctl is-active $UNIT.timer 2>&1 || true); heartbeats confirmados no journal: $(confirmed)"
else echo "   monitor no systemd: NÃO instalado (o --apply só atualiza os arquivos do repositório)"; fi
[ -s /etc/accessgateway/lldap-kuma-push.conf ] && pass "arquivo de push presente ($(stat -c '%U:%G %a' /etc/accessgateway/lldap-kuma-push.conf))" || echo "   arquivo de push ausente (monitor ainda não ativado)"
[ "$FAIL" = 0 ] || { echo "RECUSADO: nada foi alterado"; exit 1; }
[ "$MODE_" = --apply ] || { echo "CHECK concluído: nada foi alterado."; exit 0; }

echo "== 3. backup e instalação seletiva"
S_L=$(started "$LLDAP"); S_A=$(started "$AUTHELIA"); S_C=$(started "$CADDY"); PW_SHA=$(sha "$PW"); ENV_SHA=$(sha "$ENVF")
mkdir -p "$BK"; chmod 700 "$BK"
for f in "${!DST[@]}"; do
  d="${DST[$f]}"
  [ "$(sha "$HERE/$f")" != "$( [ -e "$d" ] && sha "$d" || echo none)" ] || { echo "   $f: já atualizado"; continue; }
  if [ -e "$d" ]; then cp -p "$d" "$BK/$f"; else : > "$BK/$f.absent"; fi
  install -m "${MODE[$f]}" -o root -g root "$HERE/$f" "$d"
  [ "$(sha "$d")" = "${NEW[$f]}" ] && pass "$f instalado (${MODE[$f]} root:root; anterior em $BK)" || fail "$f: hash após instalar"
done
[ "$FAIL" = 0 ] || { echo "ABORTADO: use --rollback"; exit 1; }

echo "== 4. reinstalação do monitor (reaproveita o timer e o push)"
if systemd_installed; then
  N0=$(confirmed)
  reinstall_monitor && pass "install.sh --apply" || fail "install.sh --apply"
  cmp -s "$MON/lldap-health-push" "$SBIN" && pass "$SBIN = versão nova" || fail "$SBIN difere"
  [ "$(systemctl show $UNIT.service -p RuntimeDirectory --value)" = accessgateway-lldap-health ] && pass "unit com RuntimeDirectory (estado do cache do isolamento)" || fail "RuntimeDirectory ausente na unit"
  for _ in $(seq 1 100); do [ "$(confirmed)" -gt "$N0" ] && break; sleep 1; done
  [ "$(confirmed)" -gt "$N0" ] && pass "heartbeat CONFIRMADO pelo Kuma (HTTP 200, ok:true) com a versão nova" || { fail "nenhum heartbeat confirmado em 100 s"; journalctl -u $UNIT.service -n 4 --no-pager -o cat | sed 's/^/   /'; }
  [ "$(systemctl is-active $UNIT.timer)" = active ] && pass "timer ativo" || fail "timer"
  journalctl -u $UNIT --no-pager -o cat | grep -qE 'api/push/[A-Za-z0-9]+' && fail "token no journal" || pass "token ausente do journal"
else
  echo "   monitor fora do systemd: nada a reinstalar"
fi

echo "== 5. verificação de isolamento (informativa; não altera nada)"
R=0; LLDAP_ISOLATION=always LLDAP_MONITOR_DRY_RUN=1 bash "$MON/lldap-health-push" > /tmp/.9b4i.$$ 2>&1 || R=$?; sed 's/^/   /' /tmp/.9b4i.$$; rm -f /tmp/.9b4i.$$
echo "   (exit $R: 0 = isolamento correto agora. Antes do cutover, \"DOWN service-accounts-incompleto\" aqui é esperado — o grupo ainda não foi criado — e NÃO afeta o monitor real, que com o backend file ignora essa checagem)"
rm -rf /run/accessgateway-lldap-health   # o dry-run não deve deixar estado que mascare a primeira checagem real

echo "== 6. nada mais foi tocado"
[ "$(started "$LLDAP")" = "$S_L" ] && [ "$(started "$AUTHELIA")" = "$S_A" ] && [ "$(started "$CADDY")" = "$S_C" ] && pass "LLDAP, Authelia e Caddy sem reinício" || fail "container mudou"
[ "$(sha "$PW")" = "$PW_SHA" ] && [ "$(sha "$ENVF")" = "$ENV_SHA" ] && pass "LDAP_PASSWORD e accessgateway.env intactos (backend: '$(backend)')" || fail "segredo/env mudou"
bash "$APP/scripts/lldap-service-account.sh" status > /dev/null 2>&1 && pass "lldap-service-account.sh status OK (conta técnica autentica, mesmo com service-accounts)" || fail "status da conta técnica"
echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"
[ "$FAIL" = 0 ] || echo "Rollback: sudo bash $0 --rollback"
[ "$FAIL" = 0 ]
