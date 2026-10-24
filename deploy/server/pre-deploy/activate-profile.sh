#!/usr/bin/env bash
# T09.10.8 — Ativa em PRODUÇÃO o perfil compartilhado (Meu Perfil + GET /api/me) DEPOIS do Deploy da release com a 16ª migration:
#   1. Authelia: acrescenta a audience "accessgateway-profile" aos clientes gateway-admin-bff e saldo360 (o saldo360 também passa a emitir access token JWT RS256);
#      NADA mais muda no Authelia (nenhuma linha existente é alterada ou removida; os demais clientes, o Caddy e o LLDAP não são tocados). Recria SÓ o accessgateway-authelia.
#   2. api.env / bff.env: acrescenta o bloco de perfil (clientes gateway-admin-bff = cpf + cpf:write; saldo360 = cpf) e Bff__ProfileEnabled=true; recria SÓ a API e o BFF
#      (mesma imagem já implantada; sem build, sem migration).
#   activate-profile.sh --check      confere tudo (hashes, validate-config com os segredos reais, release implantada, estado atual); NÃO altera nada
#   activate-profile.sh --apply      backup + Authelia + env + recriações + verificações; qualquer falha => REVERSÃO AUTOMÁTICA
#   activate-profile.sh --rollback   restaura os arquivos do backup e recria Authelia, API e BFF
# Efeito colateral: as sessões ativas do Authelia (em memória) são encerradas (todos entram de novo) e API/BFF reiniciam por alguns segundos.
# As configurações novas do Authelia vêm da MESMA release (authelia/configuration*.yml) e ficam ao lado deste script no pacote.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
MODE=${1:---check}
case "$MODE" in --check | --apply | --rollback) ;; *) echo "uso: activate-profile.sh --check | --apply | --rollback" >&2; exit 2 ;; esac
need_root
ROOT=${AGW_ROOT:-/srv/accessgateway}; APP=$ROOT/app; ENVF=$ROOT/accessgateway.env
ETC=${AGW_APP_ETC:-/etc/accessgateway/app}; API_ENV=$ETC/api.env; BFF_ENV=$ETC/bff.env
CONF_L=$APP/authelia/configuration.ldap.yml; CONF_F=$APP/authelia/configuration.yml
NEW_L=$HERE/configuration.ldap.yml; NEW_F=$HERE/configuration.yml
H_OLD_L=31d45a9a490de1ce818c2608f248badd43bb78d0c1fb67d9156530a165da95a4   # instalado hoje (T09.10.6: cliente gateway-admin-bff)
H_OLD_F=b2572b51f48b9832ddab2d5ebdfceb9bb8db6beae20c70059feed1c9983ab22d
H_NEW_L=5aec15db0f14655995b5b6c9a55eec4a61b014d82b4fcc5e95a1381ac5ee3d29   # com a audience de perfil
H_NEW_F=2d078f9ec2ea47a21933fe8cb70f3b6de93fb5d19a1d942697e6ad6a7bd9f689
BK=${AGW_PROFILE_BACKUP:-/root/accessgateway-profile-t09.10.8}
STATE_DIR=${AGW_DEPLOY_STATE:-/var/lib/accessgateway-deploy}; COMPOSE_APP=${AGW_APP_COMPOSE:-/etc/accessgateway/deploy/compose.yml}
AUTHELIA=accessgateway-authelia; CADDY=accessgateway-caddy; LLDAP=accessgateway-lldap
API_C=accessgateway-app-accessgateway-api-1; BFF_C=accessgateway-app-accessgateway-bff-1
CA=/etc/accessgateway/ca/caddy-root.crt; AUTH=https://auth.home.doublesilva.com
REDIRECT=https://gateway.home.doublesilva.com/bff/callback
MARK_BEGIN='# >>> T09.10.8 perfil (activate-profile.sh) >>>'; MARK_END='# <<< T09.10.8 perfil <<<'
API_BLOCK='AdminApi__Profile__Audience=accessgateway-profile
AdminApi__Profile__Clients__0__ClientId=gateway-admin-bff
AdminApi__Profile__Clients__0__Attributes__0=cpf
AdminApi__Profile__Clients__0__Attributes__1=cpf:write
AdminApi__Profile__Clients__1__ClientId=saldo360
AdminApi__Profile__Clients__1__Attributes__0=cpf'
BFF_BLOCK='Bff__ProfileEnabled=true'
dc() { docker compose --env-file "$ENVF" --project-directory "$APP" -f "$APP/compose.yml" -f "$APP/compose.lldap.yml" --profile lldap "$@"; }
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$1" 2> /dev/null || echo ausente; }
wait_healthy() { for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2> /dev/null)" = healthy ] && return 0; sleep 1; done; return 1; }
recreate_authelia() { dc up -d --no-deps --force-recreate authelia > /dev/null 2>&1 && wait_healthy "$AUTHELIA"; }
deployed_tag() { head -c 12 "$STATE_DIR/deployed-sha" 2> /dev/null || true; }
recreate_app() { # só API e BFF, com a imagem JÁ implantada (sem build); a nova configuração entra pelo env_file
  AGW_IMAGE_TAG=$(deployed_tag) docker compose -p accessgateway-app -f "$COMPOSE_APP" up -d --no-deps --force-recreate accessgateway-api accessgateway-bff > /dev/null 2>&1 \
    && wait_healthy "$API_C" && wait_healthy "$BFF_C"
}
c() { curl -sS --max-time 10 --cacert "$CA" --connect-to auth.home.doublesilva.com:443:127.0.0.1:443 "$@"; }
code() { curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$@" 2> /dev/null || echo 000; }
VERIFIER=$(head -c 48 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'); CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n')
urlenc() { python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
authorize() { c -o /dev/null -w '%{http_code} %{redirect_url}' "$AUTH/api/oidc/authorization?client_id=$1&redirect_uri=$(urlenc "$2")&response_type=code&scope=openid&state=$OIDC_STATE&code_challenge=$CHALLENGE&code_challenge_method=S256" || echo "000 "; }
accepted() { [[ "$(authorize "$1" "$2")" == 30[23]" $AUTH/?flow=openid_connect&flow_id="* ]]; }
validate() { # <arquivo-ldap> -> validate-config com os segredos REAIS, em memória (cópia em tmpfs do contêiner), sem rede
  docker run --rm --network none --read-only --tmpfs /tmp --tmpfs /secrets:mode=0700 --tmpfs /data \
    -v "$1:/config/configuration.yml:ro" -v "$ROOT/secrets/authelia:/real:ro" \
    -e X_AUTHELIA_CONFIG_FILTERS=template \
    -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE=/secrets/JWT_SECRET -e AUTHELIA_SESSION_SECRET_FILE=/secrets/SESSION_SECRET \
    -e AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/secrets/STORAGE_ENCRYPTION_KEY -e AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD_FILE=/secrets/LDAP_PASSWORD \
    --entrypoint sh "$AUTHELIA_IMAGE" -c 'cp -a /real/. /secrets/ && authelia validate-config --config /config/configuration.yml'
}
# --- bloco gerenciado nos .env: idempotente, preserva dono e modo, nunca mexe fora dos marcadores ---
has_block() { grep -qF "$MARK_BEGIN" "$1"; }
add_block() { # <arquivo> <conteúdo>
  local f=$1 tmp; tmp=$(mktemp "$f.XXXXXX")
  { cat "$f"; [ -z "$(tail -c1 "$f")" ] || echo; printf '%s\n%s\n%s\n' "$MARK_BEGIN" "$2" "$MARK_END"; } > "$tmp"
  install -m "$(stat -c %a "$f")" -o "$(stat -c %u "$f")" -g "$(stat -c %g "$f")" "$tmp" "$f"; rm -f "$tmp"
}
restore() { # reverte Authelia, api.env e bff.env e recria o que mudou
  [ -s "$BK/configuration.ldap.yml.prev" ] && install -m 644 -o root -g root "$BK/configuration.ldap.yml.prev" "$CONF_L"
  [ -s "$BK/configuration.yml.prev" ] && install -m 644 -o root -g root "$BK/configuration.yml.prev" "$CONF_F"
  for pair in "api.env.prev:$API_ENV" "bff.env.prev:$BFF_ENV"; do
    [ -s "$BK/${pair%%:*}" ] && install -m "$(stat -c %a "${pair#*:}")" -o "$(stat -c %u "${pair#*:}")" -g "$(stat -c %g "${pair#*:}")" "$BK/${pair%%:*}" "${pair#*:}"
  done
  recreate_authelia && recreate_app
}

if [ "$MODE" = --rollback ]; then
  [ -s "$BK/configuration.ldap.yml.prev" ] || { echo "ERRO: backup ausente em $BK" >&2; exit 1; }
  S_CADDY0=$(started "$CADDY"); restore && ok "arquivos anteriores restaurados; Authelia, API e BFF recriados e healthy" || bad "restauração"
  [ "$(started "$CADDY")" = "$S_CADDY0" ] && ok "Caddy não reiniciado" || bad "Caddy mudou"
  ! has_block "$API_ENV" && ! has_block "$BFF_ENV" && ok "blocos de perfil removidos dos .env" || bad "bloco ainda presente"
  finish profile-rollback
fi

echo "== 1. arquivos e hashes do Authelia"
[ "$(sha "$NEW_L")" = "$H_NEW_L" ] && [ "$(sha "$NEW_F")" = "$H_NEW_F" ] && ok "configurações novas = hashes aprovados (${H_NEW_L:0:12}…, ${H_NEW_F:0:12}…)" || bad "configurações novas diferem das aprovadas"
for pair in "$CONF_L:$H_OLD_L:$H_NEW_L:ldap" "$CONF_F:$H_OLD_F:$H_NEW_F:file"; do
  IFS=: read -r f old new tag <<< "$pair"; cur=$(sha "$f")
  if [ "$cur" = "$old" ]; then ok "instalado ($tag) = versão conhecida (${old:0:12}…)"; elif [ "$cur" = "$new" ]; then ok "instalado ($tag) já é o novo"; else bad "instalado ($tag) DESCONHECIDO (${cur:0:12}…): recusado"; fi
done
D=$(diff "$CONF_L" "$NEW_L" || true); REMOVED=$(grep -E '^<' <<< "$D" || true)
[ -z "$REMOVED" ] && ok "diff do config LDAP: somente linhas ACRESCENTADAS (nenhuma linha existente removida ou alterada)" || bad "o diff remove/altera linhas existentes"
nc_old=$(grep -c '^      - client_id:' "$CONF_L" || true); nc_new=$(grep -c '^      - client_id:' "$NEW_L" || true)
[ "$nc_old" = "$nc_new" ] && ok "mesmo número de clientes ($nc_old); nenhum acrescentado ou removido" || bad "contagem de clientes mudou ($nc_old -> $nc_new)"
for cl in homeautomation-panel homeautomation-outhome jarvis-home; do
  [ "$(client_block_hash "$CONF_L" "$cl")" = "$(client_block_hash "$NEW_L" "$cl")" ] && ok "cliente $cl: bloco idêntico entre o instalado e o novo" || bad "cliente $cl alterado"
done

echo "== 2. validate-config com os segredos reais (em memória, sem rede)"
validate "$NEW_L" > /tmp/.agw-val.$$ 2>&1 && ok "authelia validate-config: configuração LDAP nova válida" || { bad "validate-config"; sed 's/^/   /' /tmp/.agw-val.$$ | tail -n 5; }
rm -f /tmp/.agw-val.$$

echo "== 3. release implantada e estado atual"
[ -s "$STATE_DIR/deployed-sha" ] && ok "release implantada: $(deployed_tag)" || bad "nenhuma release implantada ($STATE_DIR/deployed-sha)"
[ "$(code http://127.0.0.1:5700/api/me)" = 401 ] && ok "a API implantada já tem /api/me (401 sem token, não 404): release com o perfil" || bad "API sem /api/me: faça o Deploy da release com a 16ª migration ANTES"
[ "$(code http://127.0.0.1:5700/health/ready)" = 200 ] && [ "$(code http://127.0.0.1:5800/bff/user)" = 401 ] && ok "API e BFF saudáveis" || bad "API/BFF não saudáveis"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$AUTHELIA")" = healthy ] && ok "$AUTHELIA healthy" || bad "$AUTHELIA não está healthy"
for f in "$API_ENV" "$BFF_ENV"; do [ -f "$f" ] && ok "$(basename "$f") presente" || bad "$f ausente"; done
if has_block "$API_ENV" && has_block "$BFF_ENV"; then ok "blocos de perfil já presentes nos .env"; elif ! has_block "$API_ENV" && ! has_block "$BFF_ENV"; then ok "blocos de perfil ainda ausentes (estado anterior)"; else bad "blocos de perfil só em um dos .env"; fi
outside() { awk -v b="$MARK_BEGIN" -v e="$MARK_END" '$0==b{s=1;next} $0==e{s=0;next} !s' "$1"; }
if outside "$API_ENV" | grep -qE '^AdminApi__Profile__' || outside "$BFF_ENV" | grep -qE '^Bff__ProfileEnabled'; then bad "há configuração de perfil FORA do bloco gerenciado"; else ok "nenhuma configuração de perfil fora do bloco gerenciado"; fi
for pair in "homeautomation-panel|https://panel.home.doublesilva.com/signin-oidc" "homeautomation-outhome|https://casa.home/signin-oidc" "saldo360|https://saldo360.home.doublesilva.com/signin-oidc" "gateway-admin-bff|$REDIRECT"; do
  accepted "${pair%%|*}" "${pair#*|}" && ok "cliente ${pair%%|*}: aceito (baseline)" || bad "cliente ${pair%%|*} NÃO aceito antes da mudança"
done
[ "$FAIL" = 0 ] || { echo "RECUSADO: nada foi alterado"; exit 1; }
[ "$MODE" = --apply ] || { say "CHECK concluído: nada foi alterado. --apply recria Authelia (encerra as sessões), API e BFF; falha => reversão automática."; exit 0; }

if [ "$(sha "$CONF_L")" = "$H_NEW_L" ] && has_block "$API_ENV" && has_block "$BFF_ENV"; then echo "Nada a fazer: o perfil já está ativado (Authelia novo e blocos presentes)."; exit 0; fi

echo "== 4. backup"
mkdir -p "$BK"; chmod 700 "$BK"
# o backup é do estado ANTERIOR à ativação: uma execução interrompida e repetida nunca o sobrescreve
if [ ! -s "$BK/api.env.prev" ]; then
  cp -p "$CONF_L" "$BK/configuration.ldap.yml.prev"; cp -p "$CONF_F" "$BK/configuration.yml.prev"; cp -p "$API_ENV" "$BK/api.env.prev"; cp -p "$BFF_ENV" "$BK/bff.env.prev"
  ok "backup em $BK (root 0700): Authelia (2 arquivos), api.env, bff.env"
else ok "backup anterior preservado em $BK (execução repetida)"; fi
S_CADDY0=$(started "$CADDY"); S_LLDAP0=$(started "$LLDAP"); S_AUTH0=$(started "$AUTHELIA"); S_API0=$(started "$API_C")

echo "== 5. Authelia"
AUTH_RECREATED=0
if [ "$(sha "$CONF_L")" != "$H_NEW_L" ]; then
  AUTH_RECREATED=1
  install -m 644 -o root -g root "$NEW_L" "$CONF_L"; install -m 644 -o root -g root "$NEW_F" "$CONF_F"
  [ "$(sha "$CONF_L")" = "$H_NEW_L" ] && [ "$(sha "$CONF_F")" = "$H_NEW_F" ] && ok "configurações instaladas" || bad "instalação"
  if recreate_authelia; then ok "Authelia recriado e healthy"; else bad "Authelia NÃO ficou healthy: REVERTENDO"; restore && say "tudo de volta ao estado anterior" || say "ATENÇÃO: reversão não ficou healthy"; finish profile; fi
else ok "Authelia já na configuração nova"; fi
for pair in "gateway-admin-bff|$REDIRECT" "saldo360|https://saldo360.home.doublesilva.com/signin-oidc" "homeautomation-panel|https://panel.home.doublesilva.com/signin-oidc" "homeautomation-outhome|https://casa.home/signin-oidc"; do
  accepted "${pair%%|*}" "${pair#*|}" && ok "cliente ${pair%%|*} aceito depois da mudança" || bad "cliente ${pair%%|*} RECUSADO"
done
GATEWAY_HTTPS_PORT=443 bash "$APP/scripts/oidc-clients-check.sh" > /tmp/.agw-oidc.$$ 2>&1 && ok "oidc-clients-check (demais clientes): $(tail -n 1 /tmp/.agw-oidc.$$)" || { bad "oidc-clients-check"; tail -n 6 /tmp/.agw-oidc.$$; }
rm -f /tmp/.agw-oidc.$$
if [ "$FAIL" != 0 ]; then say "FALHA no Authelia: executando a reversão automática"; restore && say "reversão concluída"; finish profile; fi

echo "== 6. API e BFF"
has_block "$API_ENV" || add_block "$API_ENV" "$API_BLOCK"
has_block "$BFF_ENV" || add_block "$BFF_ENV" "$BFF_BLOCK"
ok "blocos acrescentados (api.env: 2 clientes; bff.env: ProfileEnabled)"
if recreate_app; then ok "API e BFF recriados (imagem $(deployed_tag)) e healthy"; else bad "API/BFF NÃO ficaram healthy"; fi
[ "$(code http://127.0.0.1:5700/api/me)" = 401 ] && ok "API: /api/me sem token = 401" || bad "API /api/me: $(code http://127.0.0.1:5700/api/me)"
[ "$(code -H 'Authorization: Bearer lixo' http://127.0.0.1:5700/api/me)" = 401 ] && ok "API: /api/me com token lixo = 401" || bad "API aceitou token lixo"
[ "$(code http://127.0.0.1:5800/api/me)" = 401 ] && ok "BFF: /api/me sem sessão = 401 (ProfileEnabled ativo; antes era 404)" || bad "BFF /api/me: $(code http://127.0.0.1:5800/api/me)"
[ "$(code http://127.0.0.1:5800/api/admin/users)" = 401 ] && ok "BFF: administração sem sessão continua 401" || bad "BFF administração"
[ "$(code http://127.0.0.1:5800/bff/user)" = 401 ] && [ "$(code http://127.0.0.1:5700/health/ready)" = 200 ] && ok "saúde da API e do BFF" || bad "saúde"
echo "== 7. nada mais mudou"
[ "$(started "$CADDY")" = "$S_CADDY0" ] && ok "Caddy não reiniciado" || bad "Caddy mudou"
[ "$(started "$LLDAP")" = "$S_LLDAP0" ] && ok "LLDAP não reiniciado" || bad "LLDAP mudou"
[ "$(started "$API_C")" != "$S_API0" ] && { [ "$AUTH_RECREATED" = 0 ] || [ "$(started "$AUTHELIA")" != "$S_AUTH0" ]; } && ok "Authelia (quando mudou), API e BFF foram recriados" || bad "recriações inesperadas"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$CA" --connect-to saldo360.home.doublesilva.com:443:127.0.0.1:443 https://saldo360.home.doublesilva.com/ || echo 000)
[ "$code" = 200 ] && ok "https://saldo360.home.doublesilva.com/ responde 200" || bad "saldo360.home: $code"
if [ "$FAIL" != 0 ]; then say "FALHA após a mudança: executando a reversão automática"; restore && say "reversão concluída"; fi
say "Falta só a confirmação no navegador (docs/T09.10.8-ativacao.md, passo 4). Reverter: sudo bash $0 --rollback"
finish profile
