#!/usr/bin/env bash
# Grupo `service-accounts` do LLDAP (T09.3.9b.2/3): contas técnicas ficam fora do login interativo e da emissão de tokens OIDC
# (authelia/configuration.ldap.yml exclui esse grupo no users_filter). Se o grupo não existir, o filtro NÃO bloqueia ninguém
# (falha aberta); por isso `status` é pré-condição OBRIGATÓRIA do `authelia-backend.sh to-ldap`.
#
#   lldap-service-group.sh status    somente leitura
#   lldap-service-group.sh apply     cria o grupo se faltar e associa as contas técnicas (idempotente; nunca remove ninguém)
#
# Contrato de saída de `status` (o authelia-backend.sh bloqueia em qualquer valor diferente de 0):
#   0  grupo existe; toda conta OBRIGATÓRIA existe e está no grupo; toda conta OPCIONAL que existe está no grupo;
#      nenhum outro membro
#   1  BLOQUEIO: grupo ausente · conta obrigatória ausente ou fora do grupo · conta opcional existente fora do grupo ·
#      membro inesperado (conta humana) · LLDAP indisponível/sem healthy · erro de consulta (fail-closed)
#   2  uso incorreto / sem privilégio
# Cada linha de diagnóstico começa com [OK], [FALTA], [INESPERADO] ou [--] (opcional que não existe: ignorada).
#
# Contas OBRIGATÓRIAS: SERVICE_ACCOUNTS (padrão "authelia"). OPCIONAIS (só valem se existirem no LLDAP):
# OPTIONAL_SERVICE_ACCOUNTS (padrão "gateway-api gateway-pw admin": as contas do AccessGateway (API GraphQL e senhas, T09.4.3) e o `admin` nativo do LLDAP, que
# também conseguiria logar no portal e obter token em clients sem restrição de grupo).
# Senha do admin só dentro do container (nada em argv/log do host). Não altera Authelia, Caddy, Compose nem o backend.
# Variáveis: GREEN_LLDAP, SERVICE_ACCOUNTS, OPTIONAL_SERVICE_ACCOUNTS, ALLOW_NON_ROOT=1 (testes).
set -Eeuo pipefail
GREEN_LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"
SERVICE_ACCOUNTS="${SERVICE_ACCOUNTS:-authelia}"
OPTIONAL_SERVICE_ACCOUNTS="${OPTIONAL_SERVICE_ACCOUNTS-gateway-api gateway-pw admin}"
GROUP=service-accounts
# qualquer erro inesperado (docker, curl, jq, GraphQL) vira BLOQUEIO (1), nunca "aprovado"
# shellcheck disable=SC2154  # rc é atribuída dentro da própria string do trap
trap 'rc=$?; [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || { echo "[FALTA] erro inesperado na consulta ao LLDAP (linha $LINENO): tratado como bloqueio" >&2; exit 1; }' ERR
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
if [ "$(docker inspect -f '{{.State.Health.Status}}' "$GREEN_LLDAP" 2> /dev/null)" != healthy ]; then
  echo "[FALTA] $GREEN_LLDAP não está healthy: não dá para verificar o grupo $GROUP (bloqueio)" >&2; exit 1
fi
group_id() { printf '{"query":"{groups{id displayName}}"}' | gql ".data.groups[] | select(.displayName == \"$GROUP\") | .id"; }
members() { printf '{"query":"{groups{displayName users{id}}}"}' | gql "[.data.groups[] | select(.displayName == \"$GROUP\") | .users[].id] | sort | .[]"; }
all_users() { printf '{"query":"{users{id}}"}' | gql '.data.users[].id'; }

case "${1:-}" in
  status)
    bad=0
    gid=$(group_id)
    if [ -z "$gid" ]; then echo "[FALTA] grupo $GROUP não existe (o users_filter NÃO está bloqueando as contas técnicas)"; exit 1; fi
    echo "[OK] grupo $GROUP existe (id $gid)"
    have=$(members); users=$(all_users)
    for a in $SERVICE_ACCOUNTS; do
      if ! grep -qx "$a" <<< "$users"; then echo "[FALTA] a conta obrigatória '$a' não existe no LLDAP"; bad=1
      elif grep -qx "$a" <<< "$have"; then echo "[OK] '$a' está em $GROUP"
      else echo "[FALTA] '$a' NÃO está em $GROUP: ela consegue login interativo e token OIDC"; bad=1; fi
    done
    for a in $OPTIONAL_SERVICE_ACCOUNTS; do
      if ! grep -qx "$a" <<< "$users"; then echo "[--] conta opcional '$a' não existe: ignorada"
      elif grep -qx "$a" <<< "$have"; then echo "[OK] '$a' está em $GROUP"
      else echo "[FALTA] a conta técnica '$a' existe e NÃO está em $GROUP: ela consegue login interativo e token OIDC"; bad=1; fi
    done
    for m in $have; do
      case " $SERVICE_ACCOUNTS $OPTIONAL_SERVICE_ACCOUNTS " in *" $m "*) ;; *) echo "[INESPERADO] '$m' está em $GROUP mas não é uma conta técnica conhecida: ele NÃO consegue logar no portal"; bad=1 ;; esac
    done
    exit $bad
    ;;
  apply)
    gid=$(group_id)
    if [ -z "$gid" ]; then
      printf '{"query":"mutation{createGroup(name:\\"%s\\"){id}}"}' "$GROUP" | gql > /dev/null; log "grupo $GROUP criado"; gid=$(group_id)
    else log "grupo $GROUP já existe"; fi
    have=$(members); users=$(all_users)
    for a in $SERVICE_ACCOUNTS $OPTIONAL_SERVICE_ACCOUNTS; do
      if ! grep -qx "$a" <<< "$users"; then
        case " $SERVICE_ACCOUNTS " in *" $a "*) echo "ERRO: a conta obrigatória '$a' não existe no LLDAP (rode antes lldap-service-account.sh apply)" >&2; exit 1 ;; esac
        log "conta opcional '$a' não existe: ignorada"; continue
      fi
      if grep -qx "$a" <<< "$have"; then log "'$a' já está em $GROUP"
      else printf '{"query":"mutation{addUserToGroup(userId:\\"%s\\",groupId:%s){ok}}"}' "$a" "$gid" | gql > /dev/null; log "'$a' adicionada a $GROUP"; fi
    done
    ;;
  *) echo "uso: lldap-service-group.sh status | apply" >&2; exit 2 ;;
esac
