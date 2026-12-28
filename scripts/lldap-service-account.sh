#!/usr/bin/env bash
# Conta técnica "authelia" do LLDAP e seu segredo LDAP_PASSWORD (T09.3.9a.6), INDEPENDENTE da migração de usuários.
# Não altera o Authelia, o backend (file), o Caddy nem o users_database.yml; só o LLDAP e secrets/authelia/LDAP_PASSWORD.
#
#   lldap-service-account.sh status                  somente leitura; sai 1 se algo faltar
#   lldap-service-account.sh apply [--reset-password]
#       idempotente: gera LDAP_PASSWORD se faltar (48 alfanuméricos, root 600), cria a conta "authelia" se faltar, a coloca em
#       lldap_password_manager (único grupo; NÃO é lldap_admin) e define a senha a partir do arquivo quando a conta ou o
#       segredo são novos (ou com --reset-password). Termina provando o bind LDAP com o segredo. Não cria outros grupos
#       nem usuários.
#   lldap-service-account.sh revert [--yes]          remove a conta e o segredo (sem --yes: só mostra o plano). Recusa se o
#       backend do Authelia for ldap.
#
# Por que lldap_password_manager: é o mínimo para o Authelia trocar a senha de OUTROS usuários (LDAP Password Modify).
# Sem lldap_admin: a conta não cria usuários/grupos nem altera a configuração do LLDAP.
# Segurança: senhas só pela entrada padrão do `docker exec` (nunca em argv, ambiente do host ou log); o token de admin
# é obtido DENTRO do container. Só depende de log/warn/die/require_root do common.sh (qualquer versão).
# Variáveis: GATEWAY_ROOT, GREEN_LLDAP, GATEWAY_ENV_FILE, LLDAP_BASE_DN, ALLOW_NON_ROOT=1 (testes).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
: "${GREEN_LLDAP:=accessgateway-lldap}"
: "${GATEWAY_ROOT:=/srv/accessgateway}"
: "${GATEWAY_ENV_FILE:=$GATEWAY_ROOT/accessgateway.env}"

ACCOUNT=authelia
GROUP=lldap_password_manager
EMAIL=authelia-service@home.doublesilva.com
BASE_DN="${LLDAP_BASE_DN:-dc=home,dc=doublesilva,dc=com}"
LDAP_PASSWORD_FILE="$GATEWAY_ROOT/secrets/authelia/LDAP_PASSWORD"

[ "${ALLOW_NON_ROOT:-}" = 1 ] || require_root
umask 077

gql() { # filtro jq; consulta JSON pela entrada padrão; token de admin obtido dentro do container
  docker exec -i -e F="${1:-.}" "$GREEN_LLDAP" sh -c '
    Q=$(cat)
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token) \
      || { echo "login do admin no LLDAP falhou" >&2; exit 1; }
    R=$(printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql) \
      || { echo "GraphQL falhou" >&2; exit 1; }
    printf %s "$R" | jq -e "has(\"errors\") | not" > /dev/null || { printf "%s\n" "$R" | jq -c .errors >&2; exit 1; }
    printf %s "$R" | jq -r "$F"'
}
set_password() { # senha pela entrada padrão
  docker exec -i -e U="$ACCOUNT" "$GREEN_LLDAP" sh -c '
    P=$(cat)
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token) || exit 1
    LLDAP_USER_PASSWORD="$P" /app/lldap_set_password -b http://localhost:17170 -t "$T" -u "$U" > /dev/null'
}
# Bind LDAP simples (a MESMA operação que o Authelia faz), pelo nc do próprio container: 0 se aceito. Senha pela entrada padrão.
ldap_bind() {
  # A requisição BER é montada AQUI (bash) e enviada ao nc do container pela entrada padrão: a senha não passa por argv.
  local P dn="uid=$ACCOUNT,ou=people,$BASE_DN" dl pl body msg r
  P=$(cat); dl=${#dn}; pl=${#P}; body=$((3 + 2 + dl + 2 + pl)); msg=$((3 + 2 + body))
  [ "$pl" -gt 0 ] && [ "$msg" -lt 126 ] || return 3
  hb() { printf "$(printf '\\x%02x' "$1")"; }
  r=$({ hb 48; hb "$msg"; hb 2; hb 1; hb 1; hb 96; hb "$body"; hb 2; hb 1; hb 3; hb 4; hb "$dl"; printf %s "$dn"; hb 128; hb "$pl"; printf %s "$P"; sleep 1; } \
    | docker exec -i "$GREEN_LLDAP" nc -w 3 127.0.0.1 3890 2> /dev/null | od -An -tx1 | tr -d ' \n')
  case "$r" in *610?0a0100*) return 0 ;; *) return 1 ;; esac
}
user_exists() { [ "$(printf '{"query":"{users{id}}"}' | gql "any(.data.users[]; .id == \"$ACCOUNT\")")" = true ]; }
group_id() { printf '{"query":"{groups{id displayName}}"}' | gql ".data.groups[] | select(.displayName == \"$GROUP\") | .id"; }
# O grupo service-accounts (isolamento, T09.3.9b.2; gerido por lldap-service-group.sh) é permitido além de lldap_password_manager e não conta aqui.
member_groups() { printf '{"query":"{user(userId:\\"%s\\"){groups{displayName}}}"}' "$ACCOUNT" | gql '[.data.user.groups[].displayName | select(. != "service-accounts")] | sort | join(",")'; }
random_password() { local v; v=$(head -c 2048 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9'); printf %s "${v:0:${1:-48}}"; }
require_lldap() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$GREEN_LLDAP" 2> /dev/null)" = healthy ] || die "$GREEN_LLDAP não está healthy"
}
env_backend() { sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$GATEWAY_ENV_FILE" 2> /dev/null | tail -1 | tr -d "\"' \r"; }

cmd_status() {
  local bad=0 mode
  say() { printf '%s\n' "$1"; case "$1" in "[FALTA]"*) bad=1 ;; esac; }
  if [ "$(docker inspect -f '{{.State.Health.Status}}' "$GREEN_LLDAP" 2> /dev/null)" = healthy ]; then say "[OK] $GREEN_LLDAP healthy"; else say "[FALTA] $GREEN_LLDAP não está healthy"; return 1; fi
  if [ -s "$LDAP_PASSWORD_FILE" ]; then
    mode=$(stat -c '%U:%G %a' "$LDAP_PASSWORD_FILE")
    if [ "$mode" = "root:root 600" ] || [ "${ALLOW_NON_ROOT:-}" = 1 ]; then say "[OK] secrets/authelia/LDAP_PASSWORD presente ($mode, $(wc -c < "$LDAP_PASSWORD_FILE") bytes)"; else say "[FALTA] LDAP_PASSWORD com dono/modo $mode (esperado root:root 600)"; fi
  else say "[FALTA] secrets/authelia/LDAP_PASSWORD ausente"; fi
  if user_exists; then
    say "[OK] conta $ACCOUNT existe"
    mode=$(member_groups)
    if [ "$mode" = "$GROUP" ]; then say "[OK] grupos da conta: $mode (sem lldap_admin)"; else say "[FALTA] grupos da conta: '$mode' (esperado: $GROUP)"; fi
    if [ -s "$LDAP_PASSWORD_FILE" ]; then
      if ldap_bind < "$LDAP_PASSWORD_FILE"; then say "[OK] bind LDAP da conta com o segredo atual"; else say "[FALTA] bind LDAP recusado com o segredo atual"; fi
    fi
  else say "[FALTA] conta $ACCOUNT não existe"; fi
  return $bad
}

cmd_apply() {
  local reset=0 new_secret=0 created=0
  case "${1:-}" in --reset-password) reset=1 ;; "") ;; *) die "opção inválida: $1" ;; esac
  require_lldap
  [ -d "$(dirname "$LDAP_PASSWORD_FILE")" ] || die "diretório ausente: $(dirname "$LDAP_PASSWORD_FILE")"
  if [ ! -s "$LDAP_PASSWORD_FILE" ]; then
    random_password 48 > "$LDAP_PASSWORD_FILE.new"; chmod 600 "$LDAP_PASSWORD_FILE.new"
    [ "${ALLOW_NON_ROOT:-}" = 1 ] || chown root:root "$LDAP_PASSWORD_FILE.new"
    mv -f "$LDAP_PASSWORD_FILE.new" "$LDAP_PASSWORD_FILE"
    new_secret=1; log "segredo secrets/authelia/LDAP_PASSWORD gerado (48 caracteres, valor não exibido)"
  else
    [ "$(wc -c < "$LDAP_PASSWORD_FILE")" -ge 24 ] || die "LDAP_PASSWORD existente curto demais (<24): corrija ou remova o arquivo"
    log "segredo LDAP_PASSWORD: já existe (mantido)"
  fi
  if user_exists; then
    log "conta de serviço $ACCOUNT: já existe"
  else
    printf '{"query":"mutation{createUser(user:{id:\\"%s\\",email:\\"%s\\",displayName:\\"Authelia (conta de serviço)\\"}){id}}"}' "$ACCOUNT" "$EMAIL" | gql > /dev/null
    log "conta de serviço $ACCOUNT: criada"; created=1
  fi
  if [ "$(member_groups)" != "$GROUP" ]; then
    local gid; gid=$(group_id); [ -n "$gid" ] || die "grupo $GROUP não existe no LLDAP (grupo nativo; LLDAP íntegro?)"
    if ! member_groups | grep -qw "$GROUP"; then
      printf '{"query":"mutation{addUserToGroup(userId:\\"%s\\",groupId:%s){ok}}"}' "$ACCOUNT" "$gid" | gql > /dev/null
      log "conta $ACCOUNT adicionada a $GROUP"
    fi
  fi
  [ "$(member_groups)" = "$GROUP" ] || die "a conta $ACCOUNT tem grupos além de $GROUP ($(member_groups)): revise (mínimo privilégio)"
  if [ "$created" = 1 ] || [ "$new_secret" = 1 ] || [ "$reset" = 1 ]; then
    set_password < "$LDAP_PASSWORD_FILE"; log "senha da conta definida a partir de LDAP_PASSWORD"
  fi
  if ldap_bind < "$LDAP_PASSWORD_FILE"; then log "[OK] bind LDAP da conta $ACCOUNT com LDAP_PASSWORD"
  else die "o bind LDAP da conta $ACCOUNT falhou com LDAP_PASSWORD (use: apply --reset-password)"; fi
}

cmd_revert() {
  local yes=0
  [ "${1:-}" = --yes ] && yes=1
  [ "$(env_backend)" != ldap ] || die "o backend do Authelia é ldap: a conta é usada agora; volte ao backend file antes (authelia-backend.sh to-file)"
  require_lldap
  if [ "$yes" != 1 ]; then
    log "PLANO (nada alterado): removeria a conta $ACCOUNT do LLDAP ($(user_exists && echo existe || echo ausente)) e $LDAP_PASSWORD_FILE ($( [ -e "$LDAP_PASSWORD_FILE" ] && echo presente || echo ausente)). Confirme com --yes."
    return 0
  fi
  if user_exists; then
    printf '{"query":"mutation{deleteUser(userId:\\"%s\\"){ok}}"}' "$ACCOUNT" | gql > /dev/null; log "conta $ACCOUNT removida"
  else log "conta $ACCOUNT: já ausente"; fi
  if [ -e "$LDAP_PASSWORD_FILE" ]; then rm -f "$LDAP_PASSWORD_FILE"; log "segredo LDAP_PASSWORD removido"; fi
}

CMD=${1:-}; shift || true
case "$CMD" in
  status) cmd_status ;;
  apply) cmd_apply "$@" ;;
  revert) cmd_revert "$@" ;;
  *) die "uso: lldap-service-account.sh status | apply [--reset-password] | revert [--yes]" ;;
esac
