#!/usr/bin/env bash
# Contas técnicas do AccessGateway no LLDAP (T09.4.3), independentes de `authelia` (que este script NUNCA toca) e da migração de usuários:
#
#   gateway-api  GraphQL administrativo        grupos EXATOS: lldap_admin + service-accounts        segredo secrets/gateway-api/LLDAP_ADMIN_PASSWORD
#   gateway-pw   LDAP Password Modify          grupos EXATOS: lldap_password_manager + service-accounts   segredo secrets/gateway-pw/LDAP_PASSWORD
#
#   lldap-gateway-accounts.sh status                 somente leitura; sai 1 se algo faltar ou sobrar
#   lldap-gateway-accounts.sh apply [--reset-password gateway-api|gateway-pw|all]
#       idempotente: gera cada segredo se faltar (48 alfanuméricos, root 600, valores independentes), cria a conta se faltar, coloca-a
#       PRIMEIRO em service-accounts e SÓ DEPOIS no grupo privilegiado, define a senha a partir do arquivo (conta/segredo novos ou
#       --reset-password) e prova o bind LDAP. RECUSA, sem alterar nada, conta com associação além das esperadas (nunca remove ninguém).
#       Exige que o grupo service-accounts já exista (lldap-service-group.sh apply): sem ele o users_filter do Authelia NÃO bloqueia o login.
#   lldap-gateway-accounts.sh revert [--yes]         remove as duas contas e seus segredos (sem --yes: só mostra o plano)
#
# Segurança: senhas só pela entrada padrão do `docker exec` (nunca em argv, ambiente do host ou log); o token de admin nasce DENTRO do
# container. Não altera o Authelia, o Caddy, o Compose, os clientes OIDC nem a conta `authelia`.
# Variáveis: GATEWAY_ROOT, GREEN_LLDAP, LLDAP_BASE_DN, LLDAP_SERVICE_MAIL_DOMAIN, ALLOW_NON_ROOT=1 (testes).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
: "${GREEN_LLDAP:=accessgateway-lldap}"
: "${GATEWAY_ROOT:=/srv/accessgateway}"

ISOLATION=service-accounts
BASE_DN="${LLDAP_BASE_DN:-dc=home,dc=doublesilva,dc=com}"
MAIL_DOMAIN="${LLDAP_SERVICE_MAIL_DOMAIN:-home.doublesilva.com}"
ACCOUNTS=(gateway-api gateway-pw)
declare -A PRIV=([gateway-api]=lldap_admin [gateway-pw]=lldap_password_manager)
declare -A SECRET=([gateway-api]="$GATEWAY_ROOT/secrets/gateway-api/LLDAP_ADMIN_PASSWORD" [gateway-pw]="$GATEWAY_ROOT/secrets/gateway-pw/LDAP_PASSWORD")
declare -A NEWSEC=()
declare -A TITLE=([gateway-api]="AccessGateway API (GraphQL, conta técnica)" [gateway-pw]="AccessGateway senhas (LDAP, conta técnica)")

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
set_password() { # conta; senha pela entrada padrão
  docker exec -i -e U="$1" "$GREEN_LLDAP" sh -c '
    P=$(cat)
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token) || exit 1
    LLDAP_USER_PASSWORD="$P" /app/lldap_set_password -b http://localhost:17170 -t "$T" -u "$U" > /dev/null'
}
# Bind LDAP simples pelo nc do container (a requisição BER nasce aqui; a senha não passa por argv): 0 se aceito.
ldap_bind() { # conta; senha pela entrada padrão
  local P dn="uid=$1,ou=people,$BASE_DN" dl pl body msg r
  P=$(cat); dl=${#dn}; pl=${#P}; body=$((3 + 2 + dl + 2 + pl)); msg=$((3 + 2 + body))
  [ "$pl" -gt 0 ] && [ "$msg" -lt 126 ] || return 3
  hb() { printf "$(printf '\\x%02x' "$1")"; }
  r=$({ hb 48; hb "$msg"; hb 2; hb 1; hb 1; hb 96; hb "$body"; hb 2; hb 1; hb 3; hb 4; hb "$dl"; printf %s "$dn"; hb 128; hb "$pl"; printf %s "$P"; sleep 1; } \
    | docker exec -i "$GREEN_LLDAP" nc -w 3 127.0.0.1 3890 2> /dev/null | od -An -tx1 | tr -d ' \n')
  case "$r" in *610?0a0100*) return 0 ;; *) return 1 ;; esac
}
users() { printf '{"query":"{users{id}}"}' | gql '.data.users[].id'; }
user_exists() { users | grep -qx "$1"; }
group_id() { printf '{"query":"{groups{id displayName}}"}' | gql ".data.groups[] | select(.displayName == \"$1\") | .id"; }
member_groups() { printf '{"query":"{user(userId:\\"%s\\"){groups{displayName}}}"}' "$1" | gql '[.data.user.groups[].displayName] | sort | join(",")'; }
expected_groups() { printf '%s\n%s\n' "${PRIV[$1]}" "$ISOLATION" | sort | paste -sd, -; }
random_password() { local v; v=$(head -c 2048 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9'); printf %s "${v:0:${1:-48}}"; }
require_lldap() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$GREEN_LLDAP" 2> /dev/null)" = healthy ] || die "$GREEN_LLDAP não está healthy"; }
file_mode() { stat -c '%U:%G %a' "$1"; }

cmd_status() {
  local bad=0 a mode g
  say() { printf '%s\n' "$1"; case "$1" in "[FALTA]"*|"[INESPERADO]"*) bad=1 ;; esac; }
  if [ "$(docker inspect -f '{{.State.Health.Status}}' "$GREEN_LLDAP" 2> /dev/null)" = healthy ]; then say "[OK] $GREEN_LLDAP healthy"; else say "[FALTA] $GREEN_LLDAP não está healthy"; return 1; fi
  if [ -n "$(group_id "$ISOLATION")" ]; then say "[OK] grupo $ISOLATION existe"; else say "[FALTA] grupo $ISOLATION não existe (o users_filter não bloqueia as contas técnicas)"; fi
  for a in "${ACCOUNTS[@]}"; do
    if [ -s "${SECRET[$a]}" ]; then
      mode=$(file_mode "${SECRET[$a]}")
      if [ "$mode" = "root:root 600" ] || { [ "${ALLOW_NON_ROOT:-}" = 1 ] && [ "${mode#* }" = 600 ]; }; then say "[OK] ${SECRET[$a]#"$GATEWAY_ROOT"/} presente ($mode, $(wc -c < "${SECRET[$a]}") bytes)"
      else say "[FALTA] ${SECRET[$a]#"$GATEWAY_ROOT"/} com dono/modo $mode (esperado root:root 600)"; fi
      [ "$(wc -c < "${SECRET[$a]}")" -ge 24 ] || say "[FALTA] segredo de $a curto demais (<24)"
    else say "[FALTA] ${SECRET[$a]#"$GATEWAY_ROOT"/} ausente"; fi
    if user_exists "$a"; then
      say "[OK] conta $a existe"
      g=$(member_groups "$a")
      if [ "$g" = "$(expected_groups "$a")" ]; then say "[OK] grupos de $a: $g"
      else say "[INESPERADO] grupos de $a: '$g' (esperado exatamente: $(expected_groups "$a"))"; fi
      if [ -s "${SECRET[$a]}" ]; then
        if ldap_bind "$a" < "${SECRET[$a]}"; then say "[OK] bind LDAP de $a com o segredo atual"; else say "[FALTA] bind LDAP de $a recusado com o segredo atual"; fi
      fi
    else say "[FALTA] conta $a não existe"; fi
  done
  if [ -s "${SECRET[gateway-api]}" ] && [ -s "${SECRET[gateway-pw]}" ]; then
    if cmp -s "${SECRET[gateway-api]}" "${SECRET[gateway-pw]}"; then say "[INESPERADO] os dois segredos são IGUAIS (devem ser independentes)"; else say "[OK] segredos independentes (valores diferentes)"; fi
  fi
  return $bad
}

cmd_apply() {
  local reset="" a g gid created new
  case "${1:-}" in
    --reset-password) reset=${2:-}; case "$reset" in gateway-api | gateway-pw | all) ;; *) die "use: --reset-password gateway-api|gateway-pw|all" ;; esac ;;
    "") ;;
    *) die "opção inválida: $1" ;;
  esac
  require_lldap
  [ -n "$(group_id "$ISOLATION")" ] || die "o grupo $ISOLATION não existe: rode antes lldap-service-group.sh apply (sem ele a conta com privilégio poderia logar no portal)"
  # 1) recusa ANTES de qualquer alteração: associação além das esperadas
  for a in "${ACCOUNTS[@]}"; do
    if user_exists "$a"; then
      for g in $(member_groups "$a" | tr ',' ' '); do
        case " ${PRIV[$a]} $ISOLATION " in *" $g "*) ;; *) die "a conta $a tem a associação inesperada '$g' (esperado: ${PRIV[$a]} e $ISOLATION): revise (mínimo privilégio); nada foi alterado" ;; esac
      done
    fi
  done
  for a in "${ACCOUNTS[@]}"; do
    if [ -s "${SECRET[$a]}" ] && [ "$(wc -c < "${SECRET[$a]}")" -lt 24 ]; then die "segredo de $a existente curto demais (<24): corrija ou remova o arquivo"; fi
  done
  # 2) segredos independentes
  for a in "${ACCOUNTS[@]}"; do
    new=0
    mkdir -p "$(dirname "${SECRET[$a]}")"; chmod 700 "$(dirname "${SECRET[$a]}")"
    if [ ! -s "${SECRET[$a]}" ]; then
      random_password 48 > "${SECRET[$a]}.new"; chmod 600 "${SECRET[$a]}.new"
      [ "${ALLOW_NON_ROOT:-}" = 1 ] || chown root:root "${SECRET[$a]}.new" "$(dirname "${SECRET[$a]}")"
      mv -f "${SECRET[$a]}.new" "${SECRET[$a]}"; new=1
      log "segredo de $a gerado (48 caracteres, valor não exibido)"
    else log "segredo de $a: já existe (mantido)"; fi
    NEWSEC[$a]=$new
  done
  if cmp -s "${SECRET[gateway-api]}" "${SECRET[gateway-pw]}"; then die "os dois segredos são iguais: remova um deles e rode apply de novo"; fi
  # 3) contas e grupos: isolamento primeiro, privilégio depois
  for a in "${ACCOUNTS[@]}"; do
    created=0
    if user_exists "$a"; then log "conta $a: já existe"
    else
      printf '{"query":"mutation{createUser(user:{id:\\"%s\\",email:\\"%s@%s\\",displayName:\\"%s\\"}){id}}"}' "$a" "$a" "$MAIL_DOMAIN" "${TITLE[$a]}" | gql > /dev/null
      log "conta $a: criada"; created=1
    fi
    for g in "$ISOLATION" "${PRIV[$a]}"; do
      if ! member_groups "$a" | tr ',' '\n' | grep -qx "$g"; then
        gid=$(group_id "$g"); [ -n "$gid" ] || die "grupo $g não existe no LLDAP"
        printf '{"query":"mutation{addUserToGroup(userId:\\"%s\\",groupId:%s){ok}}"}' "$a" "$gid" | gql > /dev/null
        log "conta $a adicionada a $g"
      fi
    done
    [ "$(member_groups "$a")" = "$(expected_groups "$a")" ] || die "grupos de $a: '$(member_groups "$a")' (esperado: $(expected_groups "$a"))"
    new=${NEWSEC[$a]}
    if [ "$created" = 1 ] || [ "$new" = 1 ] || [ "$reset" = all ] || [ "$reset" = "$a" ]; then
      set_password "$a" < "${SECRET[$a]}"; log "senha de $a definida a partir do arquivo de segredo"
    fi
    if ldap_bind "$a" < "${SECRET[$a]}"; then log "[OK] bind LDAP de $a com o segredo"
    else die "o bind LDAP de $a falhou com o segredo (use: apply --reset-password $a)"; fi
  done
}

cmd_revert() {
  local a yes=0
  [ "${1:-}" = --yes ] && yes=1
  require_lldap
  if [ "$yes" != 1 ]; then
    for a in "${ACCOUNTS[@]}"; do
      log "PLANO (nada alterado): removeria a conta $a ($(user_exists "$a" && echo existe || echo ausente)) e ${SECRET[$a]} ($([ -e "${SECRET[$a]}" ] && echo presente || echo ausente)). Confirme com --yes."
    done
    return 0
  fi
  for a in "${ACCOUNTS[@]}"; do
    if user_exists "$a"; then printf '{"query":"mutation{deleteUser(userId:\\"%s\\"){ok}}"}' "$a" | gql > /dev/null; log "conta $a removida"; else log "conta $a: já ausente"; fi
    if [ -e "${SECRET[$a]}" ]; then rm -f "${SECRET[$a]}"; rmdir "$(dirname "${SECRET[$a]}")" 2> /dev/null || true; log "segredo de $a removido"; fi
  done
}

CMD=${1:-}; shift || true
case "$CMD" in
  status) cmd_status ;;
  apply) cmd_apply "$@" ;;
  revert) cmd_revert "$@" ;;
  *) die "uso: lldap-gateway-accounts.sh status | apply [--reset-password gateway-api|gateway-pw|all] | revert [--yes]" ;;
esac
