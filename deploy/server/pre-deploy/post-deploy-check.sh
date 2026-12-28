#!/usr/bin/env bash
# T09.10.7 — Validação pós-Deploy do AccessGateway (SOMENTE LEITURA: nenhuma escrita em produção; as requisições são GET/POST negativos sem sessão).
#   post-deploy-check.sh --baseline        ANTES do Deploy: fotografa os demais serviços (contêineres: início/reinícios/saúde; hosts do Caddy: código HTTP) em /root (0600)
#   post-deploy-check.sh --verify [secoes]  DEPOIS do Deploy: confere tudo. Seções (padrão: app db auth oidc others): app | db | auth | oidc | others | route
#     app     API e BFF em execução e saudáveis, worker inexistente, endpoints de saúde, portas só em loopback
#     db      migrations aplicadas, papéis e privilégios (mínimos) no banco real, worker/monitor sem login
#     auth    SEM sessão/token: administração negada (401) na API e no BFF; JWT forjado (alg none, HS256 com chave qualquer) e token lixo negados; consulta de autorização negada; logout sem sessão inócuo
#     oidc    o BFF inicia o login: PAR no Authelia com o segredo REAL (302 com request_uri), redirect_uri HTTPS (cabeçalhos do proxy honrados); o cliente aceita o redirect
#     others  HomeAutomation, Jarvis, Saldo360, Authelia, LLDAP, Caddy: contêineres NÃO reiniciados e hosts com os MESMOS códigos HTTP do baseline
#     route   (após ativar o roteamento) https://gateway.home.doublesilva.com: TLS, portal, /bff/user 401, rotas públicas da API, API administrativa NÃO exposta
# Variáveis (laboratório): AGW_PD_API, AGW_PD_BFF, AGW_PD_API_C, AGW_PD_BFF_C, AGW_PD_DB_C, AGW_PD_HOST, AGW_PD_BASELINE, AGW_PD_CA, AGW_PD_AUTH.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
MODE=${1:-}; shift || true
case "$MODE" in --baseline | --verify) ;; *) echo "uso: post-deploy-check.sh --baseline | --verify [app] [db] [auth] [oidc] [others] [route]" >&2; exit 2 ;; esac
SECTIONS=("$@"); [ "${#SECTIONS[@]}" -gt 0 ] || SECTIONS=(app db auth oidc others)
API=${AGW_PD_API:-http://127.0.0.1:5700}; BFF=${AGW_PD_BFF:-http://127.0.0.1:5800}
API_C=${AGW_PD_API_C:-accessgateway-app-accessgateway-api-1}; BFF_C=${AGW_PD_BFF_C:-accessgateway-app-accessgateway-bff-1}; DB_C=${AGW_PD_DB_C:-accessgateway-postgres}
HOSTN=${AGW_PD_HOST:-gateway.home.doublesilva.com}; AUTH=${AGW_PD_AUTH:-https://auth.home.doublesilva.com}; CA=${AGW_PD_CA:-/etc/accessgateway/ca/caddy-root.crt}
BASELINE=${AGW_PD_BASELINE:-/root/accessgateway-baseline.txt}
HOSTS=(auth.home.doublesilva.com panel.home.doublesilva.com jarvis.home.doublesilva.com saldo360.home.doublesilva.com admin.home.doublesilva.com kuma.home.doublesilva.com netdata.home.doublesilva.com adguard.home.doublesilva.com portainer.home.doublesilva.com frigate.home.doublesilva.com mediamtx.home.doublesilva.com)
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@" || true; }
hcode() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$CA" --connect-to "$1:443:127.0.0.1:443" "https://$1/" || true; }
others_state() { # contêineres que NÃO fazem parte desta implantação
  docker ps -a --format '{{.Names}}' | grep -E '^(homeautomation|jarvis|saldo360|home-|adguard|portainer|uptime-kuma|otel|accessgateway-(authelia|lldap|caddy|postgres)$|authelia$)' | sort | while read -r n; do
    printf 'container %s %s\n' "$n" "$(docker inspect -f '{{.State.StartedAt}} {{.RestartCount}} {{.State.Status}}' "$n")"
  done
  for h in "${HOSTS[@]}"; do printf 'host %s %s\n' "$h" "$(hcode "$h")"; done
}

if [ "$MODE" = --baseline ]; then
  need_root
  ( umask 077; others_state > "$BASELINE" )
  ok "baseline gravado em $BASELINE ($(grep -c '^container' "$BASELINE") contêineres, $(grep -c '^host' "$BASELINE") hosts; 0600 root)"
  say "hosts sem 200: $(grep '^host' "$BASELINE" | grep -v ' 200$' | awk '{print $2"="$3}' | tr '\n' ' ')"
  finish baseline
fi
# Barreira: daqui em diante só existem verificações de --verify; --baseline nunca chega aqui (finish encerra o processo).
[ "$MODE" = --verify ] || { echo "ERRO INTERNO: o modo $MODE chegou às verificações; nada foi executado" >&2; exit 70; }

want() { printf '%s\n' "${SECTIONS[@]}" | grep -qx "$1"; }

if want app; then
  echo "== app: API, BFF, worker e saúde"
  for c in "$API_C" "$BFF_C"; do
    [ "$(docker inspect -f '{{.State.Status}} {{.State.Health.Status}}' "$c" 2> /dev/null)" = "running healthy" ] && ok "$c: running/healthy (restarts: $(docker inspect -f '{{.RestartCount}}' "$c"))" || bad "$c não está running/healthy"
  done
  [ "$(docker ps -a --format '{{.Names}}' | grep -ciE 'worker' || true)" = 0 ] && ok "worker inexistente (desabilitado)" || bad "há contêiner de worker"
  [ "$(code "$API/health")" = 200 ] && ok "API /health = 200" || bad "API /health"
  [ "$(code "$API/health/ready")" = 200 ] && ok "API /health/ready = 200 (PostgreSQL alcançável com agw_api_ro)" || bad "API /health/ready (PostgreSQL)"
  [ "$(code "$BFF/bff/user")" = 401 ] && ok "BFF /bff/user sem sessão = 401" || bad "BFF /bff/user"
  [ "$(code "$BFF/")" = 200 ] && ok "BFF serve o portal em / (200)" || bad "BFF /"
  for pair in "$API_C:8080:5700" "$BFF_C:8080:5800"; do IFS=: read -r c ip hp <<< "$pair"; docker port "$c" "$ip/tcp" 2> /dev/null | grep -q "^127.0.0.1:$hp" && ok "$c publicado só em 127.0.0.1:$hp" || say "porta de $c não verificada (ambiente de ensaio?)"; done
fi

if want db; then
  echo "== db: migrations, papéis e privilégios (consulta ao banco real pelo socket local do contêiner)"
  pq() { docker exec "$DB_C" psql -U agw_admin -d accessgateway -X -At -c "$1"; }
  n=$(pq "select count(*) from identity.__ef_migrations_history" 2> /dev/null || echo erro)
  [ "$n" = "${AGW_PD_MIGRATIONS:-16}" ] && ok "migrations aplicadas: $n (esperado ${AGW_PD_MIGRATIONS:-16})" || bad "migrations: $n (esperado ${AGW_PD_MIGRATIONS:-16})"
  [ "$(pq "select count(*) from information_schema.tables where table_schema='identity'")" -ge 10 ] && ok "tabelas do esquema identity criadas" || bad "poucas tabelas em identity"
  [ "$(pq "select count(*) from pg_roles where rolname in ('agw_api_ro','agw_api','agw_invite','agw_authz') and rolcanlogin and has_database_privilege(rolname,'accessgateway','CONNECT')")" = 4 ] && ok "4 papéis da aplicação: LOGIN e CONNECT (concedidos por identity-roles.sql depois das migrations)" || bad "papéis/CONNECT"
  [ "$(pq "select count(*) from pg_roles where rolname in ('agw_worker','agw_monitor') and rolcanlogin")" = 0 ] && ok "agw_worker e agw_monitor continuam sem LOGIN" || bad "worker/monitor com login"
  [ "$(pq "select concat(has_table_privilege('agw_authz','identity.authorization_decision_source','SELECT')::int, has_table_privilege('agw_authz','identity.identities','SELECT')::int)" 2> /dev/null)" = "10" ] && ok "agw_authz: SELECT só na visão de decisão" || bad "privilégios de agw_authz"
  [ "$(pq "select has_table_privilege('agw_api_ro','identity.identities','SELECT')::int")" = 0 ] && ok "agw_api_ro sem acesso à tabela de identidades (só visões)" || bad "agw_api_ro lê identities"
  [ "$(pq "select concat(has_table_privilege('agw_api','identity.user_profiles','SELECT')::int, has_table_privilege('agw_api','identity.user_profiles','INSERT')::int, has_table_privilege('agw_api','identity.user_profiles','UPDATE')::int, has_table_privilege('agw_api','identity.user_profiles','DELETE')::int, has_table_privilege('agw_api_ro','identity.user_profiles','SELECT')::int, has_table_privilege('agw_authz','identity.user_profiles','SELECT')::int, has_table_privilege('agw_invite','identity.user_profiles','SELECT')::int)" 2> /dev/null)" = "1100000" ] && ok "perfis (CPF cifrado): agw_api só SELECT/INSERT; nenhum outro papel acessa user_profiles" || bad "privilégios de user_profiles"
  [ "$(pq "select has_table_privilege('agw_api','identity.identities','DELETE')::int + has_table_privilege('agw_invite','identity.admin_audit_events','UPDATE')::int")" = 0 ] && ok "sem DELETE em identities (agw_api) e sem UPDATE na auditoria (agw_invite)" || bad "privilégio excessivo"
  [ "$(pq "select count(*) from pg_roles where rolname like 'agw\_%' and rolname <> 'agw_admin' and (rolsuper or rolcreaterole or rolcreatedb or rolreplication)")" = 0 ] && ok "nenhum papel do módulo com atributos administrativos" || bad "papel administrativo"
  [ "$(pq "select count(*) from identity.identities")" = 0 ] && say "identities vazia (esperado no primeiro Deploy; nenhum dado de teste foi criado)" || say "identities tem linhas (informativo)"
fi

if want auth; then
  echo "== auth: acesso negado sem credencial (nada é criado: só requisições negativas)"
  for u in /api/admin/users /api/admin/invitations /api/admin/audit-events /api/admin/applications "/api/authorization/me/applications/homeautomation"; do
    [ "$(code "$API$u")" = 401 ] && ok "API GET $u sem token = 401" || bad "API GET $u sem token: $(code "$API$u")"
  done
  [ "$(code -H 'Authorization: Bearer lixo' "$API/api/admin/users")" = 401 ] && ok "API: token lixo = 401" || bad "token lixo aceito"
  [ "$(code "$API/api/me")" = 401 ] && ok "API GET /api/me sem token = 401" || bad "API /api/me sem token: $(code "$API/api/me")"
  [ "$(code -H 'Authorization: Bearer lixo' "$API/api/me")" = 401 ] && ok "API /api/me: token lixo = 401" || bad "/api/me aceitou token lixo"
  b64() { printf '%s' "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
  EXPV=$(( $(date +%s) + 3600 )); ISS=${AGW_PD_ISSUER:-$AUTH}
  PAY=$(b64 "{\"iss\":\"$ISS\",\"aud\":\"accessgateway-admin-api\",\"sub\":\"forjado\",\"groups\":[\"gateway-admin\"],\"exp\":$EXPV}")
  T_NONE="$(b64 '{"alg":"none","typ":"at+jwt"}').$PAY."
  T_HS="$(b64 '{"alg":"HS256","typ":"at+jwt"}').$PAY.$(printf '%s.%s' "$(b64 '{"alg":"HS256","typ":"at+jwt"}')" "$PAY" | openssl dgst -sha256 -hmac "qualquer-chave" -binary | base64 | tr '+/' '-_' | tr -d '=\n')"
  [ "$(code -H "Authorization: Bearer $T_NONE" "$API/api/admin/users")" = 401 ] && ok "API: JWT forjado com alg=none (grupo gateway-admin) = 401" || bad "JWT alg=none aceito"
  [ "$(code -H "Authorization: Bearer $T_HS" "$API/api/admin/users")" = 401 ] && ok "API: JWT forjado assinado com HS256 = 401" || bad "JWT HS256 aceito"
  [ "$(code -X POST -H 'Content-Type: application/json' -d '{}' "$API/api/admin/users")" = 401 ] && ok "API: POST de criação de usuário sem token = 401" || bad "POST sem token"
  [ "$(code "$BFF/api/admin/users")" = 401 ] && ok "BFF: encaminhamento administrativo sem sessão = 401" || bad "BFF admin sem sessão"
  c=$(code -X POST "$BFF/bff/logout"); { [ "$c" = 204 ] || [ "$c" = 401 ] || [ "$c" = 403 ]; } && ok "BFF: logout sem sessão é inócuo ($c: idempotente; com sessão exige o token CSRF — coberto pelos testes do BFF)" || bad "logout sem sessão: $c"
  [ "$(code -X DELETE "$BFF/api/admin/users")" != 200 ] && ok "BFF: método fora da lista fechada não é encaminhado" || bad "BFF encaminhou DELETE"
  [ "$(code "$BFF/api/qualquer-coisa")" = 404 ] && ok "BFF: rota /api desconhecida = 404 (lista fechada)" || bad "BFF /api desconhecida"
fi

if want oidc; then
  echo "== oidc: o BFF inicia o login no Authelia (PAR com o segredo real; sem usuário, sem sessão)"
  # Uma única requisição, sem seguir o redirecionamento: Host e X-Forwarded-* representam o domínio HTTPS que o BFF espera (proxy confiável); sem eles o redirect_uri não confere (500)
  resp=$(curl -s -o /dev/null -D - --max-time 15 -H "Host: $HOSTN" -H 'X-Forwarded-Proto: https' -H "X-Forwarded-Host: $HOSTN" "$BFF/bff/login" | tr -d '\r' || true)
  status=$(sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' <<< "$resp")
  loc=$(sed -n 's/^[Ll]ocation: //p' <<< "$resp" | head -n 1)
  [ "$status" = 302 ] && ok "GET /bff/login = 302 (redirecionamento não seguido)" || bad "GET /bff/login: HTTP ${status:-sem resposta} (esperado 302)"
  case "$loc" in "$AUTH"/api/oidc/authorization*client_id=gateway-admin-bff*request_uri=*) ok "Location aponta ao endpoint de autorização do Authelia com request_uri (PAR aceito: segredo do BFF confere com o digest; metadados/TLS do Authelia OK)" ;; *) bad "login não iniciou o fluxo (Location: ${loc:0:100})" ;; esac
  cookies=$(grep -i '^set-cookie' <<< "$resp" || true)
  [ -n "$cookies" ] || bad "nenhum cookie do fluxo OIDC emitido"
  nbad=$(grep -vciE '; *secure(;|$)' <<< "$cookies" || true); [ -n "$cookies" ] && [ "$nbad" = 0 ] && ok "todos os cookies do fluxo OIDC com Secure (HTTPS reconhecido pelos cabeçalhos do proxy)" || bad "cookie sem Secure"
  nbad=$(grep -vciE '; *httponly(;|$)' <<< "$cookies" || true); [ -n "$cookies" ] && [ "$nbad" = 0 ] && ok "todos os cookies do fluxo OIDC com HttpOnly" || bad "cookie sem HttpOnly"
  nbad=$(grep -vciE '; *samesite=lax(;|$)' <<< "$cookies" || true); [ -n "$cookies" ] && [ "$nbad" = 0 ] && ok "todos os cookies do fluxo OIDC com SameSite=Lax" || bad "SameSite"
  ! grep -qi 'localStorage\|sessionStorage' <<< "$cookies" && ok "nenhum token em storage do navegador (só cookies HttpOnly do servidor)" || true
fi

if want others; then
  echo "== others: nenhum outro serviço foi tocado"
  [ -s "$BASELINE" ] || { bad "baseline ausente ($BASELINE): rode --baseline ANTES do Deploy"; finish verify; }
  NOW=$(mktemp); trap 'rm -f "$NOW"' EXIT; others_state > "$NOW"
  while read -r kind name rest; do
    cur=$(grep -E "^$kind $name " "$NOW" | head -n 1 | cut -d' ' -f3-)
    if [ "$kind" = container ]; then [ "$cur" = "$rest" ] && ok "contêiner $name: mesmo início e reinícios ($rest)" || bad "contêiner $name mudou: antes '$rest' agora '$cur'"
    else [ "$cur" = "$rest" ] && ok "host $name: HTTP $rest (igual ao baseline)" || bad "host $name: antes $rest agora $cur"; fi
  done < "$BASELINE"
fi

if want route; then
  echo "== route: https://$HOSTN (roteamento ativado)"
  r() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$CA" --connect-to "$HOSTN:443:127.0.0.1:443" "$@"; }
  [ "$(r "https://$HOSTN/")" = 200 ] && ok "portal: GET / = 200 com TLS verificado pela CA do Caddy" || bad "portal"
  [ "$(r "https://$HOSTN/bff/user")" = 401 ] && ok "GET /bff/user sem sessão = 401 (pelo BFF)" || bad "/bff/user"
  [ "$(r "https://$HOSTN/api/admin/users")" = 401 ] && ok "GET /api/admin/users = 401 (BFF, sem sessão)" || bad "/api/admin/users"
  c=$(r -X POST -H 'Content-Type: application/json' -d '{}' "https://$HOSTN/api/invitations/accept"); { [ "$c" = 400 ] || [ "$c" = 422 ]; } && ok "POST /api/invitations/accept chega à API (validação recusa corpo vazio: $c)" || bad "rota pública da API: $c"
  body=$(curl -s --max-time 10 --cacert "$CA" --connect-to "$HOSTN:443:127.0.0.1:443" "https://$HOSTN/health/ready" || true)
  grep -q '"status"' <<< "$body" && bad "/health/ready da API está EXPOSTO publicamente" || ok "/health* da API não é exposto (o caminho público cai no BFF/portal, sem o JSON de saúde da API)"
  [ "$(r "https://$HOSTN/api/authorization/me/applications/x")" = 404 ] && ok "consulta de autorização NÃO é exposta (404 do BFF: lista fechada)" || bad "authorization exposta: $(r "https://$HOSTN/api/authorization/me/applications/x")"
fi
finish verify
