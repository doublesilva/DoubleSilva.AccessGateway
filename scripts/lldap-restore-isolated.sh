#!/usr/bin/env bash
# Prova de RESTAURAÇÃO ISOLADA do banco do LLDAP (T09.5.13). Nunca toca no LLDAP de produção:
#   sobe um LLDAP descartável SEM REDE (--network none), só com as capabilities que o entrypoint do LLDAP exige, com uma CÓPIA do banco e da KEY_SEED em um
#   diretório temporário 700, mede o estado restaurado e remove tudo ao terminar.
#
#   lldap-restore-isolated.sh --db <users.db restaurado> --seed <KEY_SEED restaurada> [--snapshot-id <id>] [--snapshot-time <ISO-8601>]
#                             [--evidence-out <arquivo>] [--base-dn <dn>]
#
# Os arquivos vêm de um `restic restore` para um diretório temporário (INFRA-03), NÃO do banco vivo: o script recusa caminhos sob
# $GATEWAY_ROOT/data. A senha de admin e o JWT do contêiner de teste são aleatórios e descartáveis (a variável LLDAP_LDAP_USER_PASS redefine a senha
# do admin SÓ na cópia). Nada de segredo é impresso. A evidência (texto simples, sem dados pessoais) é lida pelo instalador:
#   RESTORE_TEST=OK · TIMESTAMP · SNAPSHOT_ID · SNAPSHOT_TIME · DB_SHA256 · USERS · GROUPS · MEMBERSHIPS · SCHEMA_SHA · CHECK_EXIT
# Códigos: 0 restauração íntegra e medida · 1 a cópia não restaura/é inválida · 2 uso incorreto.
# Variáveis: GATEWAY_ROOT, LLDAP_IMAGE/PYTHON_IMAGE (scripts/lib/images.sh).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/images.sh
. "$HERE/lib/images.sh"
GATEWAY_ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
DB="" SEED="" SNAP_ID="desconhecido" SNAP_TIME="" EVIDENCE="" BASE_DN="dc=home,dc=doublesilva,dc=com"
say() { printf '%s\n' "$*"; }
die() { local c=$1; shift; say "$*" >&2; exit "$c"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --db) DB=${2:-}; shift 2 ;;
    --seed) SEED=${2:-}; shift 2 ;;
    --snapshot-id) SNAP_ID=${2:-}; shift 2 ;;
    --snapshot-time) SNAP_TIME=${2:-}; shift 2 ;;
    --evidence-out) EVIDENCE=${2:-}; shift 2 ;;
    --base-dn) BASE_DN=${2:-}; shift 2 ;;
    *) die 2 "opção inválida: $1" ;;
  esac
done
[ -f "$DB" ] && [ -s "$SEED" ] || die 2 "uso: $0 --db <users.db> --seed <KEY_SEED> [--snapshot-id id] [--snapshot-time ISO] [--evidence-out arquivo]"
[[ "$SNAP_ID" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die 2 "--snapshot-id inválido"
[[ "$SNAP_TIME" =~ ^[0-9T:+Z.-]{0,40}$ ]] || die 2 "--snapshot-time inválido"
case "$(cd "$(dirname "$DB")" && pwd)/" in "$GATEWAY_ROOT"/data/*) die 2 "RECUSADO: $DB está sob $GATEWAY_ROOT/data (banco vivo). Use a cópia restaurada pelo restic." ;; esac
host_path() { (cd "$1" && (pwd -W 2> /dev/null || pwd)); }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }

W=$(mktemp -d)
NAME="lldap-restore-test-$$"
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() { docker rm -f "$NAME" "$NAME-reset" > /dev/null 2>&1 || true; [ -z "${W:-}" ] || rm -rf "$W"; }
trap cleanup EXIT
chmod 700 "$W"; mkdir -p "$W/data" "$W/secrets" "$W/in"
cp "$DB" "$W/in/users.db"; [ ! -f "$DB.json" ] || cp "$DB.json" "$W/in/users.db.json"
cp "$SEED" "$W/secrets/KEY_SEED"; rnd > "$W/secrets/JWT_SECRET"; rnd > "$W/secrets/ADMIN_PASSWORD"
# o LLDAP abre os segredos como o usuário "lldap" (uid 1000): a pasta montada precisa ser atravessável; o diretório pai $W (700) continua fechando o acesso no host
chmod 755 "$W/secrets"; chmod 444 "$W/secrets"/*; chmod 777 "$W/data"

say "[1/4] verificando a cópia (integridade do SQLite, tabelas, metadados)"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$(host_path "$W/in"):/src:ro" -v "$(host_path "$HERE/snapshot"):/app:ro" "$PYTHON_IMAGE" python /app/lldap_verify.py /src/users.db || die 1 "[ERRO] cópia inválida"
DB_SHA=$(sha256sum "$W/in/users.db" | cut -d' ' -f1)
cp "$W/in/users.db" "$W/data/users.db"; chmod 666 "$W/data/users.db"

say "[2/4] iniciando LLDAP isolado (--network none) com a cópia"
LLDAP_RUN=(--network none --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges
  -v "$(host_path "$W/data"):/data" -v "$(host_path "$W/secrets"):/secrets:ro"
  -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD -e LLDAP_LDAP_BASE_DN="$BASE_DN")
# 1ª partida (descartável): redefine a senha do admin SÓ nesta cópia — o LLDAP termina de propósito depois do reset; a senha original da produção é desconhecida aqui
docker run --rm --name "$NAME-reset" "${LLDAP_RUN[@]}" -e LLDAP_FORCE_LDAP_USER_PASS_RESET=true "$LLDAP_IMAGE" > /dev/null 2>&1 || true
docker run -d --name "$NAME" "${LLDAP_RUN[@]}" --health-cmd 'curl -sf http://localhost:17170/health' --health-interval 2s --health-retries 30 "$LLDAP_IMAGE" > /dev/null
ok=0
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] && { ok=1; break; }; sleep 1; done
[ "$ok" = 1 ] || { docker logs "$NAME" 2>&1 | tail -5 | cut -c1-200; die 1 "[ERRO] o LLDAP não ficou saudável com a cópia (KEY_SEED diferente da cópia?)"; }
[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$NAME")" = none ] || die 1 "[ERRO] contêiner de teste com rede"
say "[OK] LLDAP isolado saudável (sem rede)"

say "[3/4] medindo o estado restaurado"
gql() { # consulta GraphQL -> JSON (token só dentro do contêiner)
  printf '{"query":"%s"}' "$1" | docker exec -i "$NAME" sh -c '
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token) || exit 21
    curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql'
}
jqc() { docker exec -i "$NAME" jq "$@"; }
U=$(gql '{users{id}}' | jqc -S -c '.data.users|map(.id)|sort') || die 1 "[ERRO] consulta de usuários falhou"
G=$(gql '{groups{id displayName users{id}}}' | jqc -S -c '.data.groups|sort_by(.id)') || die 1 "[ERRO] consulta de grupos falhou"
S=$(gql '{schema{userSchema{attributes{name attributeType isList isVisible isEditable isHardcoded}}}}' | jqc -S -c '.data.schema.userSchema.attributes|sort_by(.name)') || die 1 "[ERRO] consulta do esquema falhou"
USERS=$(printf %s "$U" | jqc length); GROUPS_N=$(printf %s "$G" | jqc length)
MEMB=$(printf %s "$G" | jqc '[.[].users|length]|add // 0')
SCHEMA_SHA=$(printf %s "$S" | sha256sum | cut -c1-16)
CUSTOM=$(printf %s "$S" | jqc '[.[]|select(.isHardcoded==false)]|length')
GNAMES=$(printf %s "$G" | jqc -r '[.[].displayName]|sort|join(",")')
say "    usuários=$USERS grupos=$GROUPS_N associações=$MEMB atributos_de_esquema=$(printf %s "$S" | jqc length) personalizados=$CUSTOM esquema_sha=$SCHEMA_SHA"
say "    grupos: $GNAMES"

say "[4/4] --check do esquema sobre a restauração (somente leitura)"
CHECK=0
LLDAP_CONTAINER="$NAME" bash "$HERE/lldap-identity-schema.sh" --check > "$W/check.out" 2>&1 || CHECK=$?
sed 's/^/    /' "$W/check.out" | tail -12
say "    código do --check: $CHECK"

if [ -n "$EVIDENCE" ]; then
  umask 077
  {
    echo "RESTORE_TEST=OK"; echo "TIMESTAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "SNAPSHOT_ID=$SNAP_ID"; echo "SNAPSHOT_TIME=$SNAP_TIME"
    echo "DB_SHA256=$DB_SHA"; echo "USERS=$USERS"; echo "GROUPS=$GROUPS_N"; echo "MEMBERSHIPS=$MEMB"; echo "SCHEMA_SHA=$SCHEMA_SHA"; echo "CUSTOM_ATTRIBUTES=$CUSTOM"; echo "CHECK_EXIT=$CHECK"
  } > "$EVIDENCE"
  say "evidência gravada em $EVIDENCE"
fi
say "RESULTADO: restauração isolada íntegra (o contêiner e o diretório temporário serão removidos)"
exit 0
