#!/usr/bin/env bash
# Saldo360 em produção: acrescenta o redirect_uri https://saldo360.home.doublesilva.com/signin-oidc ao client OIDC
# "saldo360" do Authelia da Green e recria SOMENTE o accessgateway-authelia. Caddy, LLDAP, Blue e backend (file) intactos.
#
#   sudo bash run.sh --check     confere hashes, diff (só 2 linhas), validate-config com os segredos reais; NÃO altera nada
#   sudo bash run.sh --apply     backup + instalação + recriação do Authelia + verificações (evidência em /root, 600)
#   sudo bash run.sh --rollback  restaura o configuration.yml anterior e recria o Authelia
#
# Efeito colateral do --apply/--rollback: sessões ativas do Authelia são encerradas (sessão em memória); todos fazem login de novo.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT=/srv/accessgateway
APP=$ROOT/app
CONF=$APP/authelia/configuration.yml
BACKUP=/root/authelia-configuration.yml.pre-saldo360
ENVF=$ROOT/accessgateway.env
AUTHELIA=accessgateway-authelia
CADDY=accessgateway-caddy
LLDAP=accessgateway-lldap
IMAGE=authelia/authelia@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54
H_OLD=0cf2f397cbe2a7157eee745fa8823170c8406811cea745df618ca454de41f547   # instalado (release d940161 / 32e6aea)
H_NEW=7ebf701142c5c897fb9f9bf2f31148f1e00fdf8596b597462b40605ccdeb7c9c   # com o redirect de produção do Saldo360
NEW="$HERE/configuration.yml"
CA=/etc/homeautomation/certs/caddy-local-root.crt
AUTH=https://auth.home.doublesilva.com
FAIL=0
pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$1" 2> /dev/null || echo ausente; }
dc() { docker compose --env-file "$ENVF" --project-directory "$APP" -f "$APP/compose.yml" "$@"; }
probe() { # redirect_uri → "código destino" da autorização sem sessão (somente leitura)
  local v c r
  v=$(head -c 48 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')
  c=$(printf %s "$v" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n')
  r=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$1")
  curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 10 --cacert "$CA" --connect-to auth.home.doublesilva.com:443:127.0.0.1:443 \
    "$AUTH/api/oidc/authorization?client_id=saldo360&redirect_uri=$r&response_type=code&scope=openid&state=saldo360check&code_challenge=$c&code_challenge_method=S256" || echo 000
}
accepted() { [[ "$(probe "$1")" == 30[23]" $AUTH/?flow=openid_connect&flow_id="* ]]; }
wait_healthy() { for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$AUTHELIA" 2> /dev/null)" = healthy ] && return 0; sleep 1; done; return 1; }
validate() { # arquivo → validate-config com os segredos reais (somente leitura; sem rede; /data descartável)
  docker run --rm --network none --read-only --tmpfs /data --tmpfs /tmp \
    -v "$1:/config/configuration.yml:ro" -v "$ROOT/secrets/authelia:/secrets:ro" \
    -e X_AUTHELIA_CONFIG_FILTERS=template \
    -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE=/secrets/JWT_SECRET \
    -e AUTHELIA_SESSION_SECRET_FILE=/secrets/SESSION_SECRET \
    -e AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/secrets/STORAGE_ENCRYPTION_KEY \
    "$IMAGE" authelia validate-config --config /config/configuration.yml
}
recreate() { dc up -d --no-deps --force-recreate authelia; wait_healthy; }

MODE=${1:---check}
case "$MODE" in --check|--apply|--rollback) ;; *) echo "uso: sudo bash run.sh --check|--apply|--rollback" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }
if [ "$MODE" != --check ]; then
  EV="/root/saldo360-oidc-evidencia-$(date +%Y%m%dT%H%M%S).txt"; ( umask 077; : > "$EV" ); exec > >(tee -a "$EV") 2>&1; echo "evidência: $EV"
fi
echo "== Saldo360 OIDC ($MODE) $(date --iso-8601=seconds)"

if [ "$MODE" = --rollback ]; then
  [ -s "$BACKUP" ] && [ "$(sha "$BACKUP")" = "$H_OLD" ] || { echo "ERRO: $BACKUP ausente ou diferente do original"; exit 1; }
  S_CADDY0=$(started "$CADDY")
  install -m "$(stat -c %a "$BACKUP")" -o "$(stat -c %u "$BACKUP")" -g "$(stat -c %g "$BACKUP")" "$BACKUP" "$CONF"
  [ "$(sha "$CONF")" = "$H_OLD" ] && pass "configuration.yml anterior restaurado" || fail "restauração"
  recreate > /dev/null 2>&1 && pass "Authelia recriado e healthy" || fail "Authelia não ficou healthy"
  [ "$(started "$CADDY")" = "$S_CADDY0" ] && pass "Caddy não reiniciado" || fail "Caddy mudou"
  ! accepted https://saldo360.home.doublesilva.com/signin-oidc && pass "redirect de produção do Saldo360 voltou a ser recusado (estado anterior)" || fail "redirect ainda aceito"
  echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"; [ "$FAIL" = 0 ]; exit
fi

echo "== 1. arquivos"
[ "$(sha "$NEW")" = "$H_NEW" ] && pass "configuration.yml novo = $H_NEW" || fail "configuration.yml novo difere do aprovado"
CUR=$(sha "$CONF")
if [ "$CUR" = "$H_OLD" ]; then pass "configuration.yml instalado = versão conhecida (${H_OLD:0:12}…)"
elif [ "$CUR" = "$H_NEW" ]; then pass "configuration.yml instalado já é o novo (nada a instalar)"
else fail "configuration.yml instalado DESCONHECIDO (${CUR:0:12}…): recusado"; fi
# diff sai com 1 quando há diferença: capturar antes (com pipefail, "diff | grep" falharia mesmo com o grep encontrando)
DIFF=$(diff "$CONF" "$NEW" || true)
D=$(grep -c '^[<>]' <<< "$DIFF" || true)
[ "$CUR" = "$H_NEW" ] || { [ "$D" = 3 ] && grep -q "^> *- 'https://saldo360.home.doublesilva.com/signin-oidc'$" <<< "$DIFF" && pass "diferença: só o comentário e o redirect do Saldo360" || fail "diferença inesperada ($D linhas)"; }
[ -z "$DIFF" ] || sed 's/^/   /' <<< "$DIFF"

echo "== 2. validate-config com os segredos reais"
validate "$NEW" > /tmp/.saldo360-val.$$ 2>&1 && pass "authelia validate-config: configuração nova válida" || { fail "validate-config"; sed 's/^/   /' /tmp/.saldo360-val.$$; }
rm -f /tmp/.saldo360-val.$$

echo "== 3. estado atual"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$AUTHELIA")" = healthy ] && pass "$AUTHELIA healthy" || fail "$AUTHELIA não está healthy"
B=$(sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$ENVF" | tail -1 | tr -d "\"' \r"); [ "$B" != ldap ] && pass "backend do Authelia: file" || fail "backend é ldap (este roteiro usa o compose.yml sem overlay)"
accepted http://localhost:5173/signin-oidc && pass "redirect de desenvolvimento aceito (client saldo360 existe)" || fail "client saldo360 não aceita nem o redirect atual"
if accepted https://saldo360.home.doublesilva.com/signin-oidc; then pass "redirect de produção JÁ aceito"; else echo "   redirect de produção hoje: recusado (esperado antes do --apply)"; fi
[ "$FAIL" = 0 ] || { echo "RECUSADO: nada foi alterado"; exit 1; }
[ "$MODE" = --apply ] || { echo "CHECK concluído: nada foi alterado. --apply recria o Authelia (encerra as sessões)."; exit 0; }
[ "$CUR" != "$H_NEW" ] || { echo "Nada a fazer: o arquivo já é o novo."; exit 0; }

echo "== 4. backup, instalação e recriação do Authelia"
S_CADDY0=$(started "$CADDY"); S_LLDAP0=$(started "$LLDAP"); S_AUTH0=$(started "$AUTHELIA")
cp -p "$CONF" "$BACKUP" && chmod 600 "$BACKUP" && pass "backup em $BACKUP"
install -m "$(stat -c %a "$CONF")" -o "$(stat -c %u "$CONF")" -g "$(stat -c %g "$CONF")" "$NEW" "$CONF"
[ "$(sha "$CONF")" = "$H_NEW" ] && pass "instalado (dono/modo preservados: $(stat -c '%U:%G %a' "$CONF"))" || fail "instalação"
if recreate > /tmp/.saldo360-up.$$ 2>&1; then pass "Authelia recriado e healthy"; else
  fail "Authelia não ficou healthy: $(tail -3 /tmp/.saldo360-up.$$)"
  echo "REVERTENDO automaticamente"; install -m "$(stat -c %a "$BACKUP")" "$BACKUP" "$CONF"; recreate > /dev/null 2>&1 && echo "   Authelia de volta à configuração anterior (healthy)" || echo "   ERRO CRÍTICO: verifique 'docker logs $AUTHELIA'"
  exit 1
fi
rm -f /tmp/.saldo360-up.$$

echo "== 5. verificações"
accepted https://saldo360.home.doublesilva.com/signin-oidc && pass "redirect de produção do Saldo360 ACEITO (portal de login, fluxo OIDC)" || fail "redirect de produção ainda recusado"
accepted http://localhost:5173/signin-oidc && pass "redirect de desenvolvimento continua aceito" || fail "redirect de desenvolvimento"
GATEWAY_HTTPS_PORT=443 bash "$APP/scripts/oidc-clients-check.sh" > /tmp/.saldo360-oidc.$$ 2>&1 && pass "oidc-clients-check (demais clients): $(tail -1 /tmp/.saldo360-oidc.$$)" || { fail "oidc-clients-check"; grep FAIL /tmp/.saldo360-oidc.$$ | head -5; }
rm -f /tmp/.saldo360-oidc.$$
[ "$(started "$CADDY")" = "$S_CADDY0" ] && pass "Caddy não reiniciado" || fail "Caddy mudou"
[ "$(started "$LLDAP")" = "$S_LLDAP0" ] && pass "LLDAP não reiniciado" || fail "LLDAP mudou"
[ "$(started "$AUTHELIA")" != "$S_AUTH0" ] && pass "Authelia recriado (novo StartedAt)" || fail "Authelia não foi recriado"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$CA" --connect-to saldo360.home.doublesilva.com:443:127.0.0.1:443 https://saldo360.home.doublesilva.com/ || echo 000)
[ "$code" = 200 ] && pass "https://saldo360.home.doublesilva.com/ responde 200 pelo Caddy" || fail "saldo360.home: $code"
echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"
[ "$FAIL" = 0 ] || echo "Rollback: sudo bash $0 --rollback"
[ "$FAIL" = 0 ]
