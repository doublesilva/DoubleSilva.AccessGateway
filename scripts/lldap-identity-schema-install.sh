#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2015  # programas jq têm "$" literal; A && B || C é intencional nas guardas
# Instalação SELETIVA dos seis atributos do provisionamento de identidades no LLDAP de PRODUÇÃO (T09.5.13). PREPARADO — nunca executado em produção sem
# autorização explícita. Independe de lldap-identity-schema.sh (cuja trava contra --apply em produção permanece intacta); só o invoca em modo --check.
#
# Comandos (um por vez; cada um é um bloco isolado no procedimento):
#   lldap-identity-schema-install.sh inspect  [--restore-evidence <arquivo>]     SOMENTE LEITURA: elegibilidade + frase de autorização
#   lldap-identity-schema-install.sh install --authorize <frase> --restore-evidence <arquivo>     ALTERA o esquema (cria só os atributos ausentes)
#   lldap-identity-schema-install.sh verify                                       SOMENTE LEITURA: verificação posterior
#
# Alvo FIXO: o contêiner accessgateway-lldap (sem variável para trocá-lo). A autorização é uma frase exata ligada ao contêiner inspecionado:
#   INSTALAR-6-ATRIBUTOS-LLDAP:<12 primeiros caracteres do id do contêiner>      (o `inspect` a imprime; recriar o contêiner invalida a frase)
# Pré-condições (todas obrigatórias, verificadas pelo `inspect` e de novo pelo `install`):
#   - pacote íntegro (SHA256SUMS na raiz do pacote confere com os arquivos);  - imagem LLDAP exatamente a 0.6.3 identificada na T09.5.12;  - contêiner healthy;
#   - grupos gateway-disabled e service-accounts existentes;  - o esquema SEM os seis atributos é idêntico ao da T09.5.12 (10 nativos, 0 personalizados);
#   - nenhum dos seis existe com definição incompatível;  - backup mais recente do restic com até 26 h;  - evidência de restauração isolada íntegra (até 48 h).
# O `install` cria SOMENTE os atributos do contrato que faltam (a única mutação é addUserAttribute); não cria nem altera usuários, grupos, associações,
# senhas, contas técnicas ou atributos existentes; não remove nada; não reinicia nada; não toca em Authelia, Caddy ou Compose. Retoma com segurança
# depois de falha parcial (reexecutar cria só os que faltam). Depois compara usuários/grupos/associações com o instantâneo anterior e roda o --check.
#
# Códigos: 0 ok (inspect: elegível; install: concluído; verify: completo) · 10 inspect/install: já está completo (nada a fazer) · 2 uso/autorização/pacote recusado
#          3 BLOQUEIO (pré-condição não atendida) · 4 erro fail-closed (inclui divergência pós-instalação: investigar antes de qualquer outra ação)
# Variáveis de teste: ALLOW_NON_ROOT=1 (pula só a exigência de root); LLDAP_INSTALL_LAB=1 permite BACKUP_SNAPSHOTS_DIR (em produção o caminho é fixo).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$HERE/.." && pwd)"
TARGET=accessgateway-lldap
EXPECTED_IMAGE='lldap/lldap@sha256:2a8454b668c1aba7157e832eab0e242e1e7eb5fb7591d7e7774ba05286511ca8'
BASELINE_SCHEMA_SHA=1e4b3955a988f673 # esquema de usuário sem personalizados, medido na T09.5.12
REQUIRED_GROUPS="gateway-disabled service-accounts"
MAX_BACKUP_AGE_S=93600     # 26 h
MAX_EVIDENCE_AGE_S=172800  # 48 h
SNAP_DIR=/mnt/windows-backup/restic-home-server/snapshots
[ "${LLDAP_INSTALL_LAB:-}" = 1 ] && SNAP_DIR="${BACKUP_SNAPSHOTS_DIR:-$SNAP_DIR}"
EXPECTED='[
  {"name":"gateway-person-id","visible":false,"editable":false},
  {"name":"gateway-profile-version","visible":false,"editable":false},
  {"name":"gateway-access-version","visible":false,"editable":false},
  {"name":"gateway-profile-applying","visible":false,"editable":false},
  {"name":"gateway-access-applying","visible":false,"editable":false},
  {"name":"phone","visible":true,"editable":true}
]'
NAMES='["gateway-person-id","gateway-profile-version","gateway-access-version","gateway-profile-applying","gateway-access-applying","phone"]'

say() { printf '%s\n' "$*"; }
die() { local c=$1; shift; say "$*" >&2; exit "$c"; }
trap 'rc=$?; case $rc in 2 | 3 | 4 | 10) ;; *) say "[ERRO] falha inesperada (linha $LINENO)" >&2; exit 4 ;; esac' ERR

CMD="${1:-}"; [ $# -gt 0 ] && shift
AUTH="" EVIDENCE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --authorize) AUTH=${2:-}; shift 2 ;;
    --restore-evidence) EVIDENCE=${2:-}; shift 2 ;;
    *) die 2 "opção inválida: $1" ;;
  esac
done
case "$CMD" in inspect | install | verify) ;; *) die 2 "uso: $0 inspect|install|verify [--authorize <frase>] [--restore-evidence <arquivo>]" ;; esac
[ "${ALLOW_NON_ROOT:-}" = 1 ] || [ "$(id -u)" = 0 ] || die 2 "execute com sudo"

# ---- integridade do pacote: nenhum arquivo do pacote pode ter sido alterado
[ -f "$ROOT_DIR/SHA256SUMS" ] || die 2 "RECUSADO: sem SHA256SUMS (rode a partir do pacote gerado por scripts/build-lldap-schema-package.sh)"
(cd "$ROOT_DIR" && sha256sum -c --quiet SHA256SUMS > /dev/null 2>&1) || die 2 "RECUSADO: a integridade do pacote falhou (arquivo alterado)"
grep -q ' scripts/lldap-identity-schema-install.sh$' "$ROOT_DIR/SHA256SUMS" || die 2 "RECUSADO: este instalador não consta no SHA256SUMS"

jqc() { docker exec -i "$TARGET" jq "$@"; }
gql() {
  docker exec -i "$TARGET" sh -c '
    Q=$(cat)
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token) || { echo LOGIN >&2; exit 21; }
    { [ -n "$T" ] && [ "$T" != null ]; } || { echo LOGIN >&2; exit 21; }
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql || { echo HTTP >&2; exit 22; }'
}
run_gql() { # corpo-json -> resposta; erro/permissão = 4
  local resp msg
  resp=$(printf '%s' "$1" | gql 2> /dev/null) || die 4 "[ERRO] não foi possível consultar o LLDAP (login recusado ou serviço indisponível)"
  if printf '%s' "$resp" | jqc -e 'has("errors")' > /dev/null 2>&1; then
    msg=$(printf '%s' "$resp" | jqc -r '.errors[0].message' | cut -c1-160)
    case "$msg" in *Unauthorized* | *Insufficient*) die 4 "[ERRO] permissão insuficiente da conta admin" ;; *) die 4 "[ERRO] o LLDAP recusou a operação: $msg" ;; esac
  fi
  printf '%s' "$resp"
}

BLOCK=0
ok() { say "[OK] $*"; }
blk() { say "[BLOQUEIO] $*"; BLOCK=$((BLOCK + 1)); }
MISSING_ROWS=()
PRE_SNAPSHOT=""

take_snapshot() { # imprime e devolve (em PRE_SNAPSHOT/POST) usuários, grupos e associações; o esquema é tratado à parte
  local u g
  u=$(run_gql '{"query":"{users{id email displayName uuid creationDate attributes{name value} groups{displayName}}}"}' | jqc -S -c '.data.users|sort_by(.id)')
  g=$(run_gql '{"query":"{groups{id displayName users{id}}}"}' | jqc -S -c '.data.groups|sort_by(.id)')
  SNAP="users=$(printf %s "$u" | jqc length) sha=$(printf %s "$u" | sha256sum | cut -c1-16) groups=$(printf %s "$g" | jqc length) sha=$(printf %s "$g" | sha256sum | cut -c1-16) memberships=$(printf %s "$g" | jqc '[.[].users|length]|add // 0')"
}

# Avalia as pré-condições. $1 = backup|nobackup (verify não exige backup/evidência)
evaluate() {
  local need=$1 schema groups names g line st name detail cid age newest base_sha
  MISSING_ROWS=(); BLOCK=0
  docker inspect "$TARGET" > /dev/null 2>&1 || die 4 "[ERRO] contêiner $TARGET não existe"
  CID=$(docker inspect -f '{{.Id}}' "$TARGET"); cid=${CID:0:12}
  [ "$(docker inspect -f '{{.Config.Image}}' "$TARGET")" = "$EXPECTED_IMAGE" ] && ok "imagem exatamente a identificada na T09.5.12" || blk "imagem do LLDAP diferente da identificada na T09.5.12"
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$TARGET")" = healthy ] && ok "contêiner $TARGET healthy (id $cid)" || { blk "contêiner não está healthy"; return 0; }
  schema=$(run_gql '{"query":"{schema{userSchema{attributes{name attributeType isList isVisible isEditable isHardcoded}}}}"}')
  groups=$(run_gql '{"query":"{groups{displayName}}"}')
  names=$(printf '%s' "$groups" | jqc -r '.data.groups[].displayName | ascii_downcase')
  for g in $REQUIRED_GROUPS; do grep -qx "$g" <<< "$names" && ok "grupo $g existe" || blk "grupo $g NÃO existe (este procedimento não cria grupos)"; done
  base_sha=$(printf '%s' "$schema" | jqc -S -c --argjson n "$NAMES" '.data.schema.userSchema.attributes | map(select((.name | ascii_downcase) as $x | ($n | index($x)) == null)) | sort_by(.name)' | tr -d '\n' | sha256sum | cut -c1-16)
  [ "$base_sha" = "$BASELINE_SCHEMA_SHA" ] && ok "esquema (sem os seis atributos) idêntico ao da T09.5.12 (sha $base_sha)" || blk "o esquema DIVERGE da T09.5.12 (sha $base_sha, esperado $BASELINE_SCHEMA_SHA): investigue antes de qualquer instalação"
  while IFS=$'\t' read -r st name detail; do
    case "$st" in
      OK) ok "atributo $name já existe e é compatível ($detail)" ;;
      MISSING) say "[FALTA] atributo $name ausente (será criado)"; MISSING_ROWS+=("$name $detail") ;;
      INCOMPATIBLE) blk "atributo $name existe com outra definição ($detail): não será alterado" ;;
      *) die 4 "[ERRO] avaliação inesperada" ;;
    esac
  done < <(printf '%s' "$schema" | jqc -r --argjson exp "$EXPECTED" '
    .data.schema.userSchema.attributes as $have | $exp[] | . as $e
    | ($have | map(select((.name | ascii_downcase) == $e.name)) | first) as $h
    | if $h == null then "MISSING\t\($e.name)\t\($e.visible) \($e.editable)"
      elif ($h.attributeType == "STRING" and $h.isList == false and $h.isHardcoded == false and $h.isVisible == $e.visible and $h.isEditable == $e.editable)
        then "OK\t\($e.name)\tSTRING, valor único, visível=\($e.visible), editável=\($e.editable)"
      else "INCOMPATIBLE\t\($e.name)\t\($h.attributeType) lista=\($h.isList) nativo=\($h.isHardcoded) visível=\($h.isVisible) editável=\($h.isEditable)"
      end')
  [ "$need" = nobackup ] && return 0
  if [ -d "$SNAP_DIR" ]; then
    newest=$(find "$SNAP_DIR" -maxdepth 1 -type f -printf '%T@\n' 2> /dev/null | sort -n | tail -1 | cut -d. -f1)
    if [ -n "$newest" ]; then
      age=$(($(date +%s) - newest))
      [ "$age" -le "$MAX_BACKUP_AGE_S" ] && ok "backup restic mais recente com $((age / 3600)) h (limite $((MAX_BACKUP_AGE_S / 3600)) h)" || blk "backup restic desatualizado ($((age / 3600)) h; limite $((MAX_BACKUP_AGE_S / 3600)) h)"
    else blk "nenhum snapshot restic em $SNAP_DIR"; fi
  else blk "repositório de backup não encontrado em $SNAP_DIR (compartilhamento montado?)"; fi
  if [ -z "$EVIDENCE" ]; then blk "informe --restore-evidence <arquivo> (gerado por lldap-restore-isolated.sh --evidence-out)"
  elif [ ! -f "$EVIDENCE" ]; then blk "evidência de restauração ausente: $EVIDENCE"
  else
    line=$(grep -E '^TIMESTAMP=' "$EVIDENCE" | head -1 | cut -d= -f2)
    age=$(($(date +%s) - $(date -d "${line:-1970-01-01T00:00:00Z}" +%s 2> /dev/null || echo 0)))
    if grep -qx 'RESTORE_TEST=OK' "$EVIDENCE" && [ "$age" -le "$MAX_EVIDENCE_AGE_S" ] && [ "$age" -ge 0 ]; then
      grep -qx "SCHEMA_SHA=$BASELINE_SCHEMA_SHA" "$EVIDENCE" && ok "evidência de restauração isolada íntegra (há $((age / 3600)) h; esquema restaurado = T09.5.12)" \
        || blk "a restauração isolada mediu outro esquema que o da T09.5.12"
    else blk "evidência de restauração inválida ou antiga (> $((MAX_EVIDENCE_AGE_S / 3600)) h)"; fi
  fi
}

create_attribute() { # nome visível editável — valores vêm da tabela fixa acima
  local body
  body=$(jqc -n -c --arg q "mutation{addUserAttribute(name:\"$1\",attributeType:STRING,isList:false,isVisible:$2,isEditable:$3){ok}}" '{query:$q}' < /dev/null)
  run_gql "$body" > /dev/null
}

PHRASE=""
case "$CMD" in
  inspect)
    say "== INSPEÇÃO (somente leitura)"
    evaluate backup
    take_snapshot; say "[--] instantâneo: $SNAP"
    PHRASE="INSTALAR-6-ATRIBUTOS-LLDAP:${CID:0:12}"
    if [ "$BLOCK" -gt 0 ]; then say "RESULTADO: BLOQUEIO ($BLOCK pré-condição(ões) não atendida(s)); nada a instalar"; exit 3; fi
    if [ "${#MISSING_ROWS[@]}" -eq 0 ]; then say "RESULTADO: esquema já completo; nada a fazer"; exit 10; fi
    say "RESULTADO: ELEGÍVEL (${#MISSING_ROWS[@]} atributo(s) a criar). Frase de autorização para o install: $PHRASE"
    exit 0
    ;;
  verify)
    say "== VERIFICAÇÃO POSTERIOR (somente leitura)"
    evaluate nobackup
    take_snapshot; say "[--] instantâneo: $SNAP"
    [ "$BLOCK" -eq 0 ] || { say "RESULTADO: BLOQUEIO/DIVERGÊNCIA"; exit 3; }
    [ "${#MISSING_ROWS[@]}" -eq 0 ] || { say "RESULTADO: INCOMPLETO (${#MISSING_ROWS[@]} ausente(s))"; exit 3; }
    rc=0; LLDAP_CONTAINER="$TARGET" bash "$HERE/lldap-identity-schema.sh" --check > /dev/null 2>&1 || rc=$?
    [ "$rc" -eq 0 ] || { say "RESULTADO: o --check devolveu $rc"; exit 4; }
    say "RESULTADO: esquema completo e compatível (--check = 0)"
    exit 0
    ;;
  install)
    say "== INSTALAÇÃO (ALTERA O ESQUEMA)"
    evaluate backup
    PHRASE="INSTALAR-6-ATRIBUTOS-LLDAP:${CID:0:12}"
    [ "$BLOCK" -eq 0 ] || { say "RECUSADO: pré-condição(ões) não atendida(s); nada foi criado"; exit 3; }
    [ "${#MISSING_ROWS[@]}" -gt 0 ] || { say "RESULTADO: esquema já completo; nada a fazer"; exit 10; }
    [ "$AUTH" = "$PHRASE" ] || die 2 "RECUSADO: autorização ausente ou não corresponde ao contêiner inspecionado (rode 'inspect' e use a frase impressa)"
    take_snapshot; PRE_SNAPSHOT=$SNAP; say "[--] instantâneo ANTES: $PRE_SNAPSHOT"
    created=0
    for row in "${MISSING_ROWS[@]}"; do
      read -r name visible editable <<< "$row"
      say "[CRIA] atributo $name"
      create_attribute "$name" "$visible" "$editable" || die 4 "[ERRO] falha ao criar $name; reexecute 'inspect' e depois o 'install' (retoma só os que faltam)"
      created=$((created + 1))
    done
    say "[--] verificação posterior"
    evaluate nobackup
    take_snapshot
    [ "$BLOCK" -eq 0 ] && [ "${#MISSING_ROWS[@]}" -eq 0 ] || die 4 "[ERRO] após a instalação o esquema não está completo/compatível: NÃO prossiga; investigue"
    [ "$SNAP" = "$PRE_SNAPSHOT" ] || die 4 "[ERRO] usuários/grupos/associações DIFEREM do instantâneo anterior: investigue (antes: $PRE_SNAPSHOT; depois: $SNAP)"
    say "[OK] usuários, grupos e associações idênticos ao instantâneo anterior"
    rc=0; LLDAP_CONTAINER="$TARGET" bash "$HERE/lldap-identity-schema.sh" --check > /dev/null 2>&1 || rc=$?
    [ "$rc" -eq 0 ] || die 4 "[ERRO] o --check posterior devolveu $rc"
    say "[OK] lldap-identity-schema.sh --check = 0"
    say "RESULTADO: instalados $created atributo(s); esquema completo e compatível"
    exit 0
    ;;
esac
