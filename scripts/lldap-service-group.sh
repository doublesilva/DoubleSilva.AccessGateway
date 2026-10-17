#!/usr/bin/env bash
# Grupo `service-accounts` do LLDAP (T09.3.9b.2): contas técnicas ficam fora do login interativo e da emissão de tokens OIDC
# (authelia/configuration.ldap.yml exclui esse grupo no users_filter). Se o grupo não existir, o filtro NÃO bloqueia ninguém
# (falha aberta): rode `status` antes do cutover e depois de qualquer mudança de contas técnicas.
#
#   lldap-service-group.sh status    somente leitura; sai 1 se o grupo não existir, faltar uma conta técnica esperada,
#                                    houver membro inesperado (conta humana) ou uma conta esperada não existir
#   lldap-service-group.sh apply     cria o grupo se faltar e associa as contas técnicas esperadas (idempotente; nunca remove ninguém)
#
# Contas esperadas: SERVICE_ACCOUNTS (padrão "authelia"). Acrescente a conta do AccessGateway API quando ela existir.
# Senha do admin só dentro do container (nada em argv/log do host). Não altera Authelia, Caddy, Compose nem o backend.
# Variáveis: GREEN_LLDAP, SERVICE_ACCOUNTS, ALLOW_NON_ROOT=1 (testes).
set -Eeuo pipefail
GREEN_LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"
SERVICE_ACCOUNTS="${SERVICE_ACCOUNTS:-authelia}"
GROUP=service-accounts
[ "${ALLOW_NON_ROOT:-}" = 1 ] || [ "$(id -u)" = 0 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

gql() { # filtro jq; consulta JSON pela entrada padrão; o token de admin nasce dentro do container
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
[ "$(docker inspect -f '{{.State.Health.Status}}' "$GREEN_LLDAP" 2> /dev/null)" = healthy ] || { echo "ERRO: $GREEN_LLDAP não está healthy" >&2; exit 1; }
group_id() { printf '{"query":"{groups{id displayName}}"}' | gql ".data.groups[] | select(.displayName == \"$GROUP\") | .id"; }
members() { printf '{"query":"{groups{displayName users{id}}}"}' | gql "[.data.groups[] | select(.displayName == \"$GROUP\") | .users[].id] | sort | .[]"; }
user_exists() { [ "$(printf '{"query":"{users{id}}"}' | gql "any(.data.users[]; .id == \"$1\")")" = true ]; }

case "${1:-}" in
  status)
    bad=0
    gid=$(group_id)
    if [ -z "$gid" ]; then echo "[FALTA] grupo $GROUP não existe (o users_filter NÃO está bloqueando as contas técnicas)"; exit 1; fi
    echo "[OK] grupo $GROUP existe (id $gid)"
    have=$(members)
    for a in $SERVICE_ACCOUNTS; do
      if ! user_exists "$a"; then echo "[FALTA] a conta esperada '$a' não existe no LLDAP"; bad=1
      elif grep -qx "$a" <<< "$have"; then echo "[OK] '$a' está em $GROUP"
      else echo "[FALTA] '$a' NÃO está em $GROUP: ela consegue login interativo e token OIDC"; bad=1; fi
    done
    for m in $have; do
      case " $SERVICE_ACCOUNTS " in *" $m "*) ;; *) echo "[INESPERADO] '$m' está em $GROUP mas não é uma conta técnica esperada: ele NÃO consegue logar no portal"; bad=1 ;; esac
    done
    exit $bad
    ;;
  apply)
    gid=$(group_id)
    if [ -z "$gid" ]; then
      printf '{"query":"mutation{createGroup(name:\\"%s\\"){id}}"}' "$GROUP" | gql > /dev/null; log "grupo $GROUP criado"; gid=$(group_id)
    else log "grupo $GROUP já existe"; fi
    have=$(members)
    for a in $SERVICE_ACCOUNTS; do
      user_exists "$a" || { echo "ERRO: a conta '$a' não existe no LLDAP (rode antes lldap-service-account.sh apply)" >&2; exit 1; }
      if grep -qx "$a" <<< "$have"; then log "'$a' já está em $GROUP"
      else printf '{"query":"mutation{addUserToGroup(userId:\\"%s\\",groupId:%s){ok}}"}' "$a" "$gid" | gql > /dev/null; log "'$a' adicionada a $GROUP"; fi
    done
    ;;
  *) echo "uso: lldap-service-group.sh status | apply" >&2; exit 2 ;;
esac
