#!/usr/bin/env bash
# T09.3.9a.8.1 — Corrige a entrega do push do monitor LLDAP ao Uptime Kuma SEM alterar o Caddy:
#   1. instala o lldap-health-push revisado (só conta como entregue HTTP 200 {"ok":true}; 302 = falha);
#   2. troca, no arquivo de push, o host kuma.home.doublesilva.com (SSO → 302) pelo alias kuma.home (rota só de push,
#      T07.6.1), sem ler nem exibir o token;
#   3. se o monitor já estiver instalado no systemd, reinstala o script (install.sh --apply) e confere um heartbeat
#      CONFIRMADO pelo Kuma.
# Não toca Caddy, Authelia, LLDAP, conta técnica, senhas, Compose nem containers.
#
#   sudo bash run.sh --check | --apply | --rollback
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP=/srv/accessgateway/app
MON=$APP/infra/lldap-monitor
PUSH=/etc/accessgateway/lldap-kuma-push.conf
SBIN=/usr/local/sbin/accessgateway-lldap-health
UNIT=accessgateway-lldap-health
H_OLD=f5c1b37fc7280663c6acaa309636f7aabef78c02f303876a1c169ff52b0d132a   # instalado na T09.3.9a.7
H_NEW=876c0502aad21ff3f44f2c74179b8359ab180cd0e971e82c4c06dbef4fc2a848   # revisado (T09.3.9a.8.1)
B_MON=/root/lldap-health-push.pre-9a81
B_PUSH=/root/lldap-kuma-push.conf.pre-9a81
FAIL=0
pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }
push_host() { sed -n 's#^url = "https://\([^/"]*\)/.*#\1#p' "$PUSH" 2> /dev/null | head -1; }
confirmed() { journalctl -u $UNIT.service --no-pager -o cat 2> /dev/null | grep -c 'enviado ao Kuma: status=up (HTTP 200, ok:true)' || true; }
systemd_installed() { [ -e "$SBIN" ] && [ -e /etc/systemd/system/$UNIT.timer ]; }

MODE=${1:---check}
case "$MODE" in --check|--apply|--rollback) ;; *) echo "uso: sudo bash run.sh --check|--apply|--rollback" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }
if [ "$MODE" != --check ]; then
  EV="/root/t09.3.9a.8.1-evidencia-$(date +%Y%m%dT%H%M%S).txt"; ( umask 077; : > "$EV" ); exec > >(tee -a "$EV") 2>&1; echo "evidência: $EV"
fi
echo "== T09.3.9a.8.1 ($MODE) $(date --iso-8601=seconds)"

if [ "$MODE" = --rollback ]; then
  [ -s "$B_MON" ] && install -m 755 -o root -g root "$B_MON" "$MON/lldap-health-push" && pass "lldap-health-push anterior restaurado" || echo "   (sem backup do script)"
  [ -s "$B_PUSH" ] && install -m 600 -o root -g root "$B_PUSH" "$PUSH" && pass "arquivo de push anterior restaurado" || echo "   (sem backup do arquivo de push)"
  if systemd_installed; then bash "$MON/install.sh" --apply > /dev/null 2>&1 && pass "monitor reinstalado com os arquivos anteriores" || fail "reinstalação"; fi
  echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"; [ "$FAIL" = 0 ]; exit
fi

echo "== 1. arquivos"
[ "$(sha "$HERE/lldap-health-push")" = "$H_NEW" ] && pass "lldap-health-push do pacote = ${H_NEW:0:12}…" || fail "lldap-health-push do pacote difere do aprovado"
CUR=$(sha "$MON/lldap-health-push" 2> /dev/null || echo ausente)
case "$CUR" in
  "$H_OLD") pass "instalado em $MON: versão da T09.3.9a.7 (aceita 302 como entregue — a corrigir)" ;;
  "$H_NEW") pass "instalado em $MON: já é a versão revisada" ;;
  *) fail "lldap-health-push instalado com hash desconhecido (${CUR:0:12}…)" ;;
esac

echo "== 2. arquivo de push (o token nunca é lido nem exibido)"
if [ -s "$PUSH" ]; then
  [ "$(stat -c '%U:%G %a' "$PUSH")" = "root:root 600" ] && pass "$PUSH root:root 600" || fail "$PUSH: $(stat -c '%U:%G %a' "$PUSH") (esperado root:root 600)"
  H=$(push_host)
  case "$H" in
    kuma.home) pass "host do push: kuma.home (rota de push sem SSO)" ;;
    kuma.home.doublesilva.com) echo "   host do push: kuma.home.doublesilva.com (SSO → 302): será trocado por kuma.home no --apply" ;;
    *) fail "host do push inesperado: '$H'" ;;
  esac
  grep -qE '^url = "https://[A-Za-z0-9.-]+/api/push/[A-Za-z0-9]+"$' "$PUSH" && pass "formato url = \"https://<host>/api/push/<token>\" (sem query)" || fail "formato inesperado do $PUSH (deve terminar no token, sem ?status=...)"
else
  fail "$PUSH ausente"
fi

echo "== 3. monitor no systemd"
if systemd_installed; then
  echo "   instalado; timer: $(systemctl is-active $UNIT.timer 2>&1 || true); script: $( [ "$(sha "$SBIN")" = "$H_OLD" ] && echo 'versão T09.3.9a.7' || { [ "$(sha "$SBIN")" = "$H_NEW" ] && echo 'já revisado' || echo 'hash desconhecido'; } )"
  echo "   heartbeats CONFIRMADOS pelo Kuma até agora no journal: $(confirmed)"
else
  echo "   não instalado: o --apply só atualiza os arquivos; a ativação segue pelo roteiro da T09.3.9a.8"
fi
[ "$FAIL" = 0 ] || { echo "RECUSADO: nada foi alterado"; exit 1; }
[ "$MODE" = --apply ] || { echo "CHECK concluído: nada foi alterado."; exit 0; }

echo "== 4. aplicação"
if [ "$CUR" = "$H_OLD" ]; then
  cp -p "$MON/lldap-health-push" "$B_MON" && install -m 755 -o root -g root "$HERE/lldap-health-push" "$MON/lldap-health-push"
  [ "$(sha "$MON/lldap-health-push")" = "$H_NEW" ] && pass "lldap-health-push revisado instalado em $MON (anterior em $B_MON)" || fail "instalação do script"
fi
if [ "$(push_host)" = kuma.home.doublesilva.com ]; then
  ( umask 077; cp -p "$PUSH" "$B_PUSH" )
  sed -i 's#^url = "https://kuma\.home\.doublesilva\.com/#url = "https://kuma.home/#' "$PUSH"
  chown root:root "$PUSH"; chmod 600 "$PUSH"
  [ "$(push_host)" = kuma.home ] && [ "$(stat -c '%U:%G %a' "$PUSH")" = "root:root 600" ] && pass "host do push trocado para kuma.home (token intacto; anterior em $B_PUSH)" || fail "troca do host"
fi
[ "$FAIL" = 0 ] || { echo "ABORTADO: use --rollback"; exit 1; }
if ! systemd_installed; then echo "== RESULTADO: PASS (arquivos prontos; ative pelo roteiro da T09.3.9a.8)"; exit 0; fi

echo "== 5. reinstalação do monitor e heartbeat confirmado"
N0=$(confirmed)
RC=0; bash "$MON/install.sh" --apply > /tmp/.9a81.$$ 2>&1 || RC=$?; sed 's/^/   /' /tmp/.9a81.$$; rm -f /tmp/.9a81.$$
[ "$RC" = 0 ] && pass "install.sh --apply (script revisado em $SBIN)" || fail "install.sh --apply"
[ "$(sha "$SBIN")" = "$H_NEW" ] && pass "$SBIN = versão revisada" || fail "$SBIN"
for _ in $(seq 1 100); do [ "$(confirmed)" -gt "$N0" ] && break; sleep 1; done
[ "$(confirmed)" -gt "$N0" ] && pass "heartbeat CONFIRMADO pelo Kuma (HTTP 200, ok:true)" || { fail "nenhum heartbeat confirmado em 100 s"; journalctl -u $UNIT.service -n 4 --no-pager -o cat | sed 's/^/   /'; }
[ "$(systemctl is-active $UNIT.timer)" = active ] && pass "timer ativo" || fail "timer"
journalctl -u $UNIT --no-pager -o cat | grep -qE 'api/push/[A-Za-z0-9]+' && fail "token apareceu no journal" || pass "o token não aparece no journal"
echo "   (confira no Kuma: 'LLDAP — AccessGateway' UP, com heartbeat a cada ~1 min)"
echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"
[ "$FAIL" = 0 ] || echo "Rollback: sudo bash $0 --rollback"
[ "$FAIL" = 0 ]
