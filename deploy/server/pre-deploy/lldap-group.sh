#!/usr/bin/env bash
# T09.10.6 — Grupo administrativo "gateway-admin" no LLDAP de produção.
#   lldap-group.sh [--check]                       SOMENTE LEITURA: informa se o grupo existe e quem são os membros (para você conferir que é o administrador autorizado)
#   lldap-group.sh --create-group --member <uid>   AÇÃO EXPLÍCITA do operador: cria o grupo gateway-admin (se não existir) e adiciona UM usuário humano já existente.
#                                                  Nunca cria contas, nunca adiciona contas técnicas (admin, authelia, gateway-*, service-accounts) e não altera nenhum outro grupo.
# A consulta GraphQL roda DENTRO do contêiner do LLDAP (o segredo do admin nunca sai dele), como em scripts/lldap-gateway-accounts.sh.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
MODE=--check; MEMBER=""
while [ $# -gt 0 ]; do case "$1" in --check) shift ;; --create-group) MODE=--create-group; shift ;; --member) MEMBER=${2:-}; shift 2 ;; *) echo "uso: lldap-group.sh [--check] | --create-group --member <uid>" >&2; exit 2 ;; esac; done
need_root
LLDAP=${AGW_LLDAP_CONTAINER:-accessgateway-lldap}; GROUP=gateway-admin
docker inspect -f '{{.State.Status}}' "$LLDAP" 2> /dev/null | grep -q running && ok "$LLDAP em execução" || { bad "$LLDAP não está em execução"; finish lldap-group; }
gql() { # JSON da consulta pela entrada padrão -> JSON da resposta
  docker exec -i "$LLDAP" sh -c '
    Q=$(cat)
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token) || exit 1
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql'
}
py() { docker run --rm -i "$PYTHON_IMAGE" python -c "$1"; }
state() { # imprime "nomes|membros do gateway-admin|id do gateway-admin"
  local R
  R=$(printf '%s' '{"query":"{ groups { id displayName users { id } } }"}' | gql 2> /dev/null) || return 1
  py 'import json,sys
d=json.load(sys.stdin)["data"]["groups"]
g=[x for x in d if x["displayName"]=="gateway-admin"]
print("%s|%s|%s" % (" ".join(sorted(x["displayName"] for x in d)), " ".join(sorted(u["id"] for x in g for u in x["users"])), g[0]["id"] if g else ""))' <<< "$R"
}
S=$(state) || { bad "consulta ao LLDAP falhou (login do admin ou GraphQL)"; finish lldap-group; }
IFS='|' read -r names members gid <<< "$S"
say "grupos existentes: $names"

if [ "$MODE" = --create-group ]; then
  [[ "$MEMBER" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || { bad "informe --member <uid> (usuário humano existente)"; finish lldap-group; }
  case "$MEMBER" in admin | authelia | gateway-* | guest) bad "conta técnica/administrativa não pode ser administradora do portal: $MEMBER"; finish lldap-group ;; esac
  U=$(printf '{"query":"{ user(userId: \\"%s\\") { id groups { displayName } } }"}' "$MEMBER" | gql 2> /dev/null || true)
  ug=$(py 'import json,sys
d=json.load(sys.stdin)
u=(d.get("data") or {}).get("user")
print("" if not u else " ".join(sorted(g["displayName"] for g in u["groups"])) or "-")' <<< "$U" 2> /dev/null || true)
  [ -n "$ug" ] && ok "usuário $MEMBER existe (grupos atuais: $ug)" || { bad "usuário $MEMBER não existe no LLDAP (esta ação não cria contas)"; finish lldap-group; }
  case " $ug " in *" service-accounts "* | *" lldap_admin "*) bad "$MEMBER pertence a grupo técnico/administrativo do LLDAP: recusado"; finish lldap-group ;; esac
  if [ -z "$gid" ]; then
    printf '{"query":"mutation{createGroup(name:\\"%s\\"){id}}"}' "$GROUP" | gql > /dev/null && ok "grupo $GROUP criado" || { bad "falha ao criar o grupo"; finish lldap-group; }
    S=$(state); IFS='|' read -r names members gid <<< "$S"
  else ok "grupo $GROUP já existia (id $gid)"; fi
  case " $members " in *" $MEMBER "*) ok "$MEMBER já é membro de $GROUP" ;; *)
    printf '{"query":"mutation{addUserToGroup(userId:\\"%s\\",groupId:%s){ok}}"}' "$MEMBER" "$gid" | gql > /dev/null && ok "$MEMBER adicionado a $GROUP" || { bad "falha ao adicionar $MEMBER"; finish lldap-group; } ;;
  esac
  S=$(state); IFS='|' read -r names members gid <<< "$S"
fi

if [[ " $names " == *" $GROUP "* ]]; then ok "grupo $GROUP EXISTE"; else bad "grupo $GROUP NÃO existe (rode: sudo bash lldap-group.sh --create-group --member <uid-do-administrador>)"; finish lldap-group; fi
n=$(wc -w <<< "$members")
[ "$n" -ge 1 ] && ok "$GROUP tem $n membro(s): $members  <- confirme que é(são) o(s) administrador(es) autorizado(s)" || bad "$GROUP existe mas está VAZIO: ninguém conseguirá entrar no portal administrativo"
for m in $members; do case "$m" in gateway-* | authelia | admin) bad "membro técnico/administrativo em $GROUP: $m" ;; esac; done
for g in home-admin home-user; do [[ " $names " == *" $g "* ]] && say "grupo $g existe e NÃO é usado pelo AccessGateway (separação do contrato T09.3.9b.1)"; done
finish lldap-group
