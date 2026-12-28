#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2015  # programas jq têm "$" literal; A && B || C é intencional nas guardas
# Esquema LLDAP do provisionamento de identidades (T09.5.11): atributos personalizados exigidos pelo AccessGateway e grupos de segurança.
#
#   LLDAP_CONTAINER=<contêiner> lldap-identity-schema.sh --check    SOMENTE LEITURA: não executa nenhuma mutação GraphQL
#   LLDAP_CONTAINER=<contêiner> LLDAP_SCHEMA_LAB=1 lldap-identity-schema.sh --apply    cria só os atributos AUSENTES (idempotente); LABORATÓRIO
#
# O contêiner NÃO tem padrão: é preciso nomear o alvo. `--apply` só roda em laboratório: exige LLDAP_SCHEMA_LAB=1 e RECUSA contêineres cujo nome
# começa com "accessgateway-" (produção). Nesta tarefa o `--check` também não foi executado na produção.
#
# Contrato (STRING, valor único, sem lista). Marcadores do gateway: invisíveis e não editáveis (só o admin escreve/lê via GraphQL, T09.5.10):
#   gateway-person-id  gateway-profile-version  gateway-access-version  gateway-profile-applying  gateway-access-applying   (visible=false editable=false)
#   phone                                                                                                                   (visible=true  editable=true)
# Grupos que PRECISAM existir (nunca são criados aqui): gateway-disabled, service-accounts.
#
# Códigos de saída:
#   0  esquema completo e compatível (check) / nada a fazer ou aplicado com sucesso (apply)
#   1  INCOMPLETO: faltam atributos, mas grupos e definições existentes estão corretos (o `--apply` resolve)
#   2  uso incorreto ou alvo recusado (sem LLDAP_CONTAINER, apply fora do laboratório, apply na produção)
#   3  BLOQUEIO: atributo existente com definição incompatível OU grupo obrigatório ausente. `--apply` recusa e não cria nada
#   4  ERRO fail-closed: LLDAP indisponível, login recusado, permissão insuficiente, resposta inesperada ou falha durante a criação
#
# Segurança: nunca remove ou altera atributo, grupo, usuário, senha ou associação; não cria nem altera contas; não toca no filtro do Authelia. Presença
# de `gateway-disabled` NÃO comprova o bloqueio efetivo: isso é validado no Authelia (tests/identity-lldap). A senha do admin fica em ARQUIVO dentro do
# contêiner (LLDAP_ADMIN_PASSWORD_FILE, padrão /secrets/ADMIN_PASSWORD) e nunca aparece em argumento, variável do host ou saída.
# Único efeito de escrita do `--check`: o login do admin cria o registro de sessão do próprio LLDAP (igual a lldap-service-group.sh status).
set -Eeuo pipefail

CONTAINER="${LLDAP_CONTAINER:-}"
ADMIN_USER="${LLDAP_ADMIN_USER:-admin}"
PASS_FILE="${LLDAP_ADMIN_PASSWORD_FILE:-/secrets/ADMIN_PASSWORD}"
REQUIRED_GROUPS="gateway-disabled service-accounts"
EXPECTED='[
  {"name":"gateway-person-id","visible":false,"editable":false},
  {"name":"gateway-profile-version","visible":false,"editable":false},
  {"name":"gateway-access-version","visible":false,"editable":false},
  {"name":"gateway-profile-applying","visible":false,"editable":false},
  {"name":"gateway-access-applying","visible":false,"editable":false},
  {"name":"phone","visible":true,"editable":true}
]'

say() { printf '%s\n' "$*"; }
die() { local code=$1; shift; say "$*" >&2; exit "$code"; }
# erro inesperado = fail-closed (4); usos e bloqueios já saem com seus próprios códigos
trap 'rc=$?; [ "$rc" -le 4 ] || { say "[ERRO] falha inesperada (linha $LINENO)" >&2; exit 4; }' ERR

MODE="${1:-}"
case "$MODE" in --check | --apply) ;; *) die 2 "uso: LLDAP_CONTAINER=<contêiner> $0 --check | --apply (apply: só laboratório, LLDAP_SCHEMA_LAB=1)" ;; esac
[ $# -eq 1 ] || die 2 "uso: apenas um modo por vez"
[ -n "$CONTAINER" ] || die 2 "defina LLDAP_CONTAINER (não há alvo padrão, para não atingir a produção por engano)"
if [ "$MODE" = --apply ]; then
  [ "${LLDAP_SCHEMA_LAB:-}" = 1 ] || die 2 "--apply é exclusivo de laboratório: defina LLDAP_SCHEMA_LAB=1 (não autorizado em produção nesta etapa)"
  case "$CONTAINER" in accessgateway-*) die 2 "RECUSADO: '$CONTAINER' parece ser a produção; --apply não é permitido aqui" ;; esac
fi
if [ -n "${LLDAP_SCHEMA_LAB_FAIL_AFTER:-}" ]; then # gancho de TESTE: interrompe o apply depois de N criações
  [ "${LLDAP_SCHEMA_LAB:-}" = 1 ] && [[ "${LLDAP_SCHEMA_LAB_FAIL_AFTER}" =~ ^[0-9]+$ ]] || die 2 "LLDAP_SCHEMA_LAB_FAIL_AFTER só vale em laboratório e é numérico"
fi
[ "$(docker inspect -f '{{.State.Health.Status}}' "$CONTAINER" 2> /dev/null || echo ausente)" = healthy ] \
  || die 4 "[ERRO] $CONTAINER ausente ou não healthy: nada foi verificado (bloqueio)"

jqc() { docker exec -i "$CONTAINER" jq "$@"; }

# Executa UMA consulta/mutação GraphQL como o admin (token só dentro do contêiner). stdin: JSON {query}. stdout: resposta JSON.
gql() {
  docker exec -i -e U="$ADMIN_USER" -e P="$PASS_FILE" "$CONTAINER" sh -c '
    Q=$(cat)
    T=$(jq -n --arg u "$U" --rawfile p "$P" "{username:\$u,password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token) || { echo LOGIN >&2; exit 21; }
    { [ -n "$T" ] && [ "$T" != null ]; } || { echo LOGIN >&2; exit 21; }
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql || { echo HTTP >&2; exit 22; }'
}

# Executa e valida: devolve a resposta; sai com 4 em erro de transporte, login, permissão ou erro GraphQL (exceto $2=tolerate).
run_gql() { # corpo-json [tolerar-texto]
  local resp msg
  if ! resp=$(printf '%s' "$1" | gql 2> /dev/null); then die 4 "[ERRO] não foi possível consultar o LLDAP (login recusado ou serviço indisponível)"; fi
  if printf '%s' "$resp" | jqc -e 'has("errors")' > /dev/null 2>&1; then
    msg=$(printf '%s' "$resp" | jqc -r '.errors[0].message' | cut -c1-160)
    if [ -n "${2:-}" ] && [[ "$msg" == *"$2"* ]]; then printf '%s' "$resp"; return 0; fi
    case "$msg" in
      *Unauthorized* | *Insufficient* | *insufficient*) die 4 "[ERRO] permissão insuficiente da conta '$ADMIN_USER' para esta operação (precisa de lldap_admin)" ;;
      *) die 4 "[ERRO] o LLDAP recusou a operação: $msg" ;;
    esac
  fi
  printf '%s' "$resp"
}

# Avalia atributos e grupos. Imprime o diagnóstico e devolve 0/1/3 pela tabela de códigos.
evaluate() {
  local schema groups st name detail missing=0 incompatible=0 group_missing=0 names g
  MISSING_ROWS=()
  schema=$(run_gql '{"query":"{schema{userSchema{attributes{name attributeType isList isVisible isEditable isHardcoded}}}}"}') || exit 4
  groups=$(run_gql '{"query":"{groups{displayName}}"}') || exit 4
  printf '%s' "$schema" | jqc -e '.data.schema.userSchema.attributes | type == "array"' > /dev/null || die 4 "[ERRO] resposta inesperada do esquema"
  while IFS=$'\t' read -r st name detail; do
    case "$st" in
      OK) say "[OK] atributo $name ($detail)" ;;
      MISSING) say "[FALTA] atributo $name ausente (o --apply cria)"; missing=$((missing + 1)); MISSING_ROWS+=("$name $detail") ;;
      INCOMPATIBLE) say "[INCOMPATIVEL] atributo $name existe com outra definição ($detail): NÃO será alterado; revisão manual"; incompatible=$((incompatible + 1)) ;;
      *) die 4 "[ERRO] resultado inesperado da avaliação" ;;
    esac
  done < <(printf '%s' "$schema" | jqc -r --argjson exp "$EXPECTED" '
    .data.schema.userSchema.attributes as $have | $exp[] | . as $e
    | ($have | map(select((.name | ascii_downcase) == $e.name)) | first) as $h
    | if $h == null then "MISSING\t\($e.name)\t\($e.visible) \($e.editable)"
      elif ($h.attributeType == "STRING" and $h.isList == false and $h.isHardcoded == false and $h.isVisible == $e.visible and $h.isEditable == $e.editable)
        then "OK\t\($e.name)\tSTRING, valor único, visível=\($e.visible), editável=\($e.editable)"
      else "INCOMPATIBLE\t\($e.name)\t\($h.attributeType) lista=\($h.isList) nativo=\($h.isHardcoded) visível=\($h.isVisible) editável=\($h.isEditable); esperado STRING lista=false visível=\($e.visible) editável=\($e.editable)"
      end')
  names=$(printf '%s' "$groups" | jqc -r '.data.groups[].displayName | ascii_downcase')
  for g in $REQUIRED_GROUPS; do
    if grep -qx "$g" <<< "$names"; then say "[OK] grupo $g existe"
    else say "[FALTA] grupo $g NÃO existe (BLOQUEIO: crie e valide o bloqueio antes; este script não cria grupos)"; group_missing=$((group_missing + 1)); fi
  done
  say "[--] a presença de gateway-disabled não comprova o bloqueio efetivo no Authelia: valide o users_filter em teste de login"
  EVAL_MISSING=$missing
  if [ "$incompatible" -gt 0 ] || [ "$group_missing" -gt 0 ]; then return 3; fi
  if [ "$missing" -gt 0 ]; then return 1; fi
  return 0
}

create_attribute() { # nome visível editável (do contrato; nada vem de entrada externa)
  local body
  body=$(jqc -n -c --arg q "mutation{addUserAttribute(name:\"$1\",attributeType:STRING,isList:false,isVisible:$2,isEditable:$3){ok}}" '{query:$q}' < /dev/null)
  run_gql "$body" "UNIQUE constraint failed" > /dev/null # corrida com outra criação: tolerada, a reavaliação confirma
}

EVAL_MISSING=0
MISSING_ROWS=()
rc=0
evaluate || rc=$?
if [ "$MODE" = --check ]; then
  case "$rc" in
    0) say "RESULTADO: esquema completo e compatível" ;;
    1) say "RESULTADO: INCOMPLETO ($EVAL_MISSING atributo(s) ausente(s)); o --apply (laboratório) cria só os ausentes" ;;
    *) say "RESULTADO: BLOQUEIO (atributo incompatível e/ou grupo obrigatório ausente)" ;;
  esac
  exit "$rc"
fi

# --apply
if [ "$rc" -eq 3 ]; then say "RECUSADO: há atributo incompatível ou grupo obrigatório ausente; nada foi criado"; exit 3; fi
if [ "$rc" -eq 0 ]; then say "RESULTADO: nada a fazer (esquema já completo)"; exit 0; fi
created=0
for row in "${MISSING_ROWS[@]}"; do
  read -r name visible editable <<< "$row"
  say "[CRIA] atributo $name"
  create_attribute "$name" "$visible" "$editable"
  created=$((created + 1))
  if [ -n "${LLDAP_SCHEMA_LAB_FAIL_AFTER:-}" ] && [ "$created" -ge "$LLDAP_SCHEMA_LAB_FAIL_AFTER" ]; then
    die 4 "[ERRO] falha simulada (gancho de laboratório) depois de $created criação(ões); rode o --apply de novo"
  fi
done
say "[--] reavaliação final"
rc=0
evaluate || rc=$?
[ "$rc" -eq 0 ] || die 4 "[ERRO] após o apply o esquema ainda não está completo"
say "RESULTADO: aplicado ($created criado(s)); esquema completo e compatível"
exit 0
