#!/usr/bin/env bash
# T09.10.6 — Ativa no Authelia de PRODUÇÃO o cliente OIDC "gateway-admin-bff" (+ claims_policy "accessgateway"), sem tocar nos demais clientes, no Caddy nem no LLDAP.
# Modelo do roteiro do Saldo360 (docs/saldo360-oidc/run.sh): hashes conhecidos, validate-config com os segredos REAIS, backup, recriação SOMENTE do accessgateway-authelia,
# verificações (incluindo o oidc-clients-check dos demais clientes) e REVERSÃO AUTOMÁTICA em caso de falha.
#   authelia-client.sh --check      confere tudo (hashes, validate-config com segredos reais, digest, estado atual); NÃO altera nada
#   authelia-client.sh --apply      backup + digest + configurações + recriação do Authelia + verificações
#   authelia-client.sh --rollback   restaura os arquivos anteriores, remove o digest e recria o Authelia
# Efeito colateral do --apply/--rollback: as sessões ativas do Authelia (em memória) são encerradas; todos entram de novo. Interrupção de alguns segundos do forward_auth.
# Os arquivos de configuração novos vêm do repositório (authelia/configuration*.yml, mesma release) e ficam ao lado deste script no pacote.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
MODE=${1:---check}
case "$MODE" in --check | --apply | --rollback) ;; *) echo "uso: authelia-client.sh --check | --apply | --rollback" >&2; exit 2 ;; esac
need_root
ROOT=/srv/accessgateway; APP=$ROOT/app; ENVF=$ROOT/accessgateway.env
CONF_L=$APP/authelia/configuration.ldap.yml; CONF_F=$APP/authelia/configuration.yml
NEW_L=$HERE/configuration.ldap.yml; NEW_F=$HERE/configuration.yml
H_OLD_L=af63ec4a487eeda501a99b5a60fc542d41ff8a2216c043aedab60d4f9c1a6ee7   # instalado hoje (== repositório antes da T09.10.6)
H_OLD_F=7ebf701142c5c897fb9f9bf2f31148f1e00fdf8596b597462b40605ccdeb7c9c
H_NEW_L=31d45a9a490de1ce818c2608f248badd43bb78d0c1fb67d9156530a165da95a4   # com o cliente gateway-admin-bff
H_NEW_F=b2572b51f48b9832ddab2d5ebdfceb9bb8db6beae20c70059feed1c9983ab22d
DIG_SRC=/etc/accessgateway/app/authelia/gateway-admin-bff.digest; SEC_SRC=/etc/accessgateway/app/secrets/bff/bff-client.secret
CLIENTS=$ROOT/secrets/authelia/oidc/clients; DIG_DST=$CLIENTS/gateway-admin-bff.digest; SIBLING=$CLIENTS/saldo360.digest
BK=/root/accessgateway-authelia-t09.10.6
AUTHELIA=accessgateway-authelia; CADDY=accessgateway-caddy; LLDAP=accessgateway-lldap
CA=/etc/accessgateway/ca/caddy-root.crt; AUTH=https://auth.home.doublesilva.com
REDIRECT=https://gateway.home.doublesilva.com/bff/callback
dc() { docker compose --env-file "$ENVF" --project-directory "$APP" -f "$APP/compose.yml" -f "$APP/compose.lldap.yml" --profile lldap "$@"; }
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$1" 2> /dev/null || echo ausente; }
wait_healthy() { for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$AUTHELIA" 2> /dev/null)" = healthy ] && return 0; sleep 1; done; return 1; }
recreate() { dc up -d --no-deps --force-recreate authelia > /dev/null 2>&1 && wait_healthy; }
c() { curl -sS --max-time 10 --cacert "$CA" --connect-to auth.home.doublesilva.com:443:127.0.0.1:443 "$@"; }
VERIFIER=$(head -c 48 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'); CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n')
urlenc() { python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
authorize() { c -o /dev/null -w '%{http_code} %{redirect_url}' "$AUTH/api/oidc/authorization?client_id=$1&redirect_uri=$(urlenc "$2")&response_type=code&scope=openid&state=t091006&code_challenge=$CHALLENGE&code_challenge_method=S256" || echo 000; }
accepted() { [[ "$(authorize "$1" "$2")" == 30[23]" $AUTH/?flow=openid_connect&flow_id="* ]]; }
# PAR com client_secret_post: o segredo vai ao curl por STDIN (config), lido do arquivo; nunca por argv. Segredo "errado" para o controle negativo.
par() { # <arquivo-do-segredo|-> -> código HTTP
  local secret=segredo-errado-proposital
  [ "$1" = - ] || secret=$(tr -d '\r\n' < "$1" | sed 's/[\\"]/\\&/g')
  { printf 'data-urlencode = "client_id=gateway-admin-bff"\n'; printf 'data-urlencode = "client_secret=%s"\n' "$secret"; printf 'data-urlencode = "redirect_uri=%s"\n' "$REDIRECT"
    printf 'data = "response_type=code&scope=openid%%20profile%%20email%%20groups&state=t091006&code_challenge=%s&code_challenge_method=S256"\n' "$CHALLENGE"; } \
    | c --config - -o /dev/null -w '%{http_code}' "$AUTH/api/oidc/pushed-authorization-request" || echo 000
}
validate() { # <arquivo-ldap> -> validate-config com os segredos REAIS, em memória (cópia em tmpfs do contêiner), sem rede, com o digest NOVO
  docker run --rm --network none --read-only --tmpfs /tmp --tmpfs /secrets:mode=0700 --tmpfs /data \
    -v "$1:/config/configuration.yml:ro" -v "$ROOT/secrets/authelia:/real:ro" -v "$DIG_SRC:/newdigest:ro" \
    -e X_AUTHELIA_CONFIG_FILTERS=template \
    -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE=/secrets/JWT_SECRET -e AUTHELIA_SESSION_SECRET_FILE=/secrets/SESSION_SECRET \
    -e AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/secrets/STORAGE_ENCRYPTION_KEY -e AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD_FILE=/secrets/LDAP_PASSWORD \
    --entrypoint sh "$AUTHELIA_IMAGE" -c 'cp -a /real/. /secrets/ && cp /newdigest /secrets/oidc/clients/gateway-admin-bff.digest && authelia validate-config --config /config/configuration.yml'
}
restore() { # reverte arquivos e digest e recria o Authelia
  [ -s "$BK/configuration.ldap.yml.prev" ] && install -m 644 -o root -g root "$BK/configuration.ldap.yml.prev" "$CONF_L"
  [ -s "$BK/configuration.yml.prev" ] && install -m 644 -o root -g root "$BK/configuration.yml.prev" "$CONF_F"
  [ ! -f "$BK/digest.created" ] || rm -f "$DIG_DST"
  recreate
}

if [ "$MODE" = --rollback ]; then
  [ -s "$BK/configuration.ldap.yml.prev" ] || { echo "ERRO: backup ausente em $BK" >&2; exit 1; }
  S_CADDY0=$(started "$CADDY"); restore && ok "arquivos anteriores restaurados; digest removido; Authelia recriado e healthy" || bad "restauração"
  [ "$(started "$CADDY")" = "$S_CADDY0" ] && ok "Caddy não reiniciado" || bad "Caddy mudou"
  ! accepted gateway-admin-bff "$REDIRECT" && ok "cliente gateway-admin-bff voltou a ser recusado (estado anterior)" || bad "cliente ainda aceito"
  finish authelia-rollback
fi

echo "== 1. arquivos e hashes"
[ "$(sha "$NEW_L")" = "$H_NEW_L" ] && [ "$(sha "$NEW_F")" = "$H_NEW_F" ] && ok "configurações novas = hashes aprovados (${H_NEW_L:0:12}…, ${H_NEW_F:0:12}…)" || bad "configurações novas diferem das aprovadas"
for pair in "$CONF_L:$H_OLD_L:$H_NEW_L:ldap" "$CONF_F:$H_OLD_F:$H_NEW_F:file"; do
  IFS=: read -r f old new tag <<< "$pair"; cur=$(sha "$f")
  if [ "$cur" = "$old" ]; then ok "instalado ($tag) = versão conhecida (${old:0:12}…)"; elif [ "$cur" = "$new" ]; then ok "instalado ($tag) já é o novo"; else bad "instalado ($tag) DESCONHECIDO (${cur:0:12}…): recusado"; fi
done
D=$(diff "$CONF_L" "$NEW_L" || true); REMOVED=$(grep -E '^<' <<< "$D" || true)
[ -z "$REMOVED" ] && ok "diff do config LDAP: somente linhas ACRESCENTADAS (nenhuma linha existente removida ou alterada)" || bad "o diff remove/altera linhas existentes"
nc_old=$(grep -c '^      - client_id:' "$CONF_L" || true); nc_new=$(grep -c '^      - client_id:' "$NEW_L" || true)
if [ "$nc_new" = "$((nc_old + 1))" ] || { [ "$(sha "$CONF_L")" = "$H_NEW_L" ] && [ "$nc_new" = "$nc_old" ]; }; then ok "exatamente 1 cliente acrescentado ($nc_old -> $nc_new); os existentes permanecem"; else bad "contagem de clientes inesperada ($nc_old -> $nc_new)"; fi
for cl in homeautomation-panel homeautomation-outhome jarvis-home saldo360; do
  diff <(sed -n "/client_id: '$cl'/,/^      - client_id:/p" "$CONF_L" | sed '$d') <(sed -n "/client_id: '$cl'/,/^      - client_id:/p" "$NEW_L" | sed '$d') > /dev/null && ok "cliente $cl: bloco idêntico" || bad "cliente $cl alterado"
done

echo "== 2. digest e segredo do BFF"
[ -s "$DIG_SRC" ] && [[ "$(cat "$DIG_SRC")" == '$pbkdf2-sha512$'* ]] && ok "digest PBKDF2-SHA512 presente em $DIG_SRC" || bad "digest ausente/inválido"
[ -s "$SEC_SRC" ] && ok "segredo do cliente do BFF presente (não é impresso)" || bad "segredo do BFF ausente"
[ -f "$SIBLING" ] && ok "padrão de dono/modo dos digests existentes: $(stat -c '%U:%G %a' "$SIBLING")" || bad "digest irmão ausente: $SIBLING"
[ ! -e "$DIG_DST" ] || [ "$(sha "$DIG_DST")" = "$(sha "$DIG_SRC")" ] && ok "destino do digest livre ou idêntico" || bad "já existe um digest DIFERENTE em $DIG_DST"

echo "== 3. validate-config com os segredos reais (em memória, sem rede)"
validate "$NEW_L" > /tmp/.agw-val.$$ 2>&1 && ok "authelia validate-config: configuração LDAP nova válida" || { bad "validate-config"; sed 's/^/   /' /tmp/.agw-val.$$ | tail -n 5; }
rm -f /tmp/.agw-val.$$

echo "== 4. estado atual"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$AUTHELIA")" = healthy ] && ok "$AUTHELIA healthy" || bad "$AUTHELIA não está healthy"
[ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$AUTHELIA")" = "$APP/compose.yml,$APP/compose.lldap.yml" ] && ok "Authelia roda com o overlay LLDAP (mesmos arquivos compose que este roteiro usa)" || bad "arquivos compose do Authelia diferem do esperado"
if [ "$(sha "$CONF_L")" = "$H_NEW_L" ] && accepted gateway-admin-bff "$REDIRECT"; then ok "cliente gateway-admin-bff JÁ ativo"; else
  accepted gateway-admin-bff "$REDIRECT" && bad "cliente já aceito sem a configuração nova?" || ok "estado anterior comprovado: gateway-admin-bff ainda recusado"
fi
for pair in "homeautomation-panel|https://panel.home.doublesilva.com/signin-oidc" "homeautomation-outhome|https://casa.home/signin-oidc" "saldo360|https://saldo360.home.doublesilva.com/signin-oidc"; do
  accepted "${pair%%|*}" "${pair#*|}" && ok "cliente existente ${pair%%|*}: aceito (baseline)" || bad "cliente existente ${pair%%|*} NÃO aceito antes da mudança"
done
[ "$FAIL" = 0 ] || { echo "RECUSADO: nada foi alterado"; exit 1; }
[ "$MODE" = --apply ] || { say "CHECK concluído: nada foi alterado. --apply recria o Authelia (encerra as sessões; falha => reversão automática)."; exit 0; }
[ "$(sha "$CONF_L")" != "$H_NEW_L" ] || { echo "Nada a fazer: a configuração nova já está instalada."; exit 0; }

echo "== 5. backup, instalação e recriação do Authelia"
mkdir -p "$BK"; chmod 700 "$BK"
cp -p "$CONF_L" "$BK/configuration.ldap.yml.prev"; cp -p "$CONF_F" "$BK/configuration.yml.prev"; ok "backup em $BK (root 0700)"
S_CADDY0=$(started "$CADDY"); S_LLDAP0=$(started "$LLDAP"); S_AUTH0=$(started "$AUTHELIA")
if [ ! -e "$DIG_DST" ]; then install -m "$(stat -c %a "$SIBLING")" -o "$(stat -c %u "$SIBLING")" -g "$(stat -c %g "$SIBLING")" "$DIG_SRC" "$DIG_DST"; : > "$BK/digest.created"; fi
ok "digest instalado ($(stat -c '%U:%G %a' "$DIG_DST"))"
install -m 644 -o root -g root "$NEW_L" "$CONF_L"; install -m 644 -o root -g root "$NEW_F" "$CONF_F"
[ "$(sha "$CONF_L")" = "$H_NEW_L" ] && [ "$(sha "$CONF_F")" = "$H_NEW_F" ] && ok "configurações instaladas" || bad "instalação"
if recreate; then ok "Authelia recriado e healthy"; else
  bad "Authelia NÃO ficou healthy: REVERTENDO"; restore && say "Authelia de volta à configuração anterior (healthy)" || say "ATENÇÃO: reversão não ficou healthy: verifique $AUTHELIA"
  finish authelia
fi

echo "== 6. verificações"
accepted gateway-admin-bff "$REDIRECT" && ok "gateway-admin-bff + redirect HTTPS aceitos (portal de login, fluxo OIDC)" || bad "gateway-admin-bff recusado"
! accepted gateway-admin-bff https://exemplo.invalid/bff/callback && ok "controle: redirect_uri não cadastrado recusado" || bad "redirect_uri arbitrário aceito"
[ "$(par "$SEC_SRC")" = 201 ] && ok "o segredo armazenado confere com o digest instalado (PAR 201, client_secret_post)" || bad "PAR com o segredo real não retornou 201"
[ "$(par -)" = 401 ] && ok "controle: segredo errado recusado (401)" || bad "controle de segredo errado"
GATEWAY_HTTPS_PORT=443 bash "$APP/scripts/oidc-clients-check.sh" > /tmp/.agw-oidc.$$ 2>&1 && ok "oidc-clients-check (demais clientes): $(tail -n 1 /tmp/.agw-oidc.$$)" || { bad "oidc-clients-check"; tail -n 6 /tmp/.agw-oidc.$$ | sed 's/^/   /'; }
rm -f /tmp/.agw-oidc.$$
[ "$(started "$CADDY")" = "$S_CADDY0" ] && ok "Caddy não reiniciado" || bad "Caddy mudou"
[ "$(started "$LLDAP")" = "$S_LLDAP0" ] && ok "LLDAP não reiniciado" || bad "LLDAP mudou"
[ "$(started "$AUTHELIA")" != "$S_AUTH0" ] && ok "Authelia recriado (novo StartedAt)" || bad "Authelia não foi recriado"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$CA" --connect-to saldo360.home.doublesilva.com:443:127.0.0.1:443 https://saldo360.home.doublesilva.com/ || echo 000)
[ "$code" = 200 ] && ok "https://saldo360.home.doublesilva.com/ responde 200 pelo Caddy" || bad "saldo360.home: $code"
if [ "$FAIL" != 0 ]; then say "FALHA após a mudança: executando a reversão automática"; restore && say "reversão concluída (Authelia healthy)"; fi
say "Reverter manualmente: sudo bash $0 --rollback"
finish authelia
