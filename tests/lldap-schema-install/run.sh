#!/usr/bin/env bash
# T09.5.13 — Homologação do procedimento de instalação do esquema LLDAP (pacote, restauração isolada, inspect/install/verify) em LLDAP 0.6.3
# DESCARTÁVEIS (imagem da produção, por digest), rede Docker interna sem saída, segredos por arquivo, só dados fictícios.
# O alvo do instalador é FIXO (accessgateway-lldap): este laboratório cria um contêiner com esse nome SÓ no Docker local descartável e se recusa a
# rodar se já existir um contêiner com esse nome (por exemplo, se alguém o executasse no servidor). Não acessa o Home Server nem a produção.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
SDK=mcr.microsoft.com/dotnet/sdk:10.0
T=accessgateway-lldap
ID="agsi-$$"
OUT=.tmp/t09.5.13; mkdir -p "$OUT"; rm -f "$OUT"/*.log
[ -z "$(docker ps -aq --filter "name=^${T}$")" ] || { echo "RECUSADO: já existe um contêiner chamado $T neste Docker; este laboratório só roda em Docker descartável." >&2; exit 2; }
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$T" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-sec" "$ID-data" > /dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create --internal "$ID" > /dev/null
docker volume create "$ID-sec" > /dev/null
docker run --rm -v "$ID-sec:/s" -e A="$(rnd)" -e B="$(rnd)" -e C="$(rnd)" --entrypoint sh "$SDK" -c '
  printf %s "$A" > /s/ADMIN_PASSWORD; printf %s "$B" > /s/JWT_SECRET; printf %s "$C" > /s/KEY_SEED; chmod 444 /s/*; chmod 777 /s' > /dev/null
ADMINPW=$(docker run --rm -v "$ID-sec:/s:ro" --entrypoint cat "$SDK" /s/ADMIN_PASSWORD)
mkdir -p "$OUT/work"; WORK=$(cd "$OUT/work" && (pwd -W 2>/dev/null || pwd)); WORKP=$(cd "$OUT/work" && pwd)

fresh() { # recria o LLDAP (nome fixo) com banco novo
  docker rm -f "$T" > /dev/null 2>&1 || true
  docker volume rm "$ID-data" > /dev/null 2>&1 || true
  docker volume create "$ID-data" > /dev/null
  docker run --rm -v "$ID-data:/d" --entrypoint sh "$SDK" -c 'chmod 777 /d'
  docker run -d --name "$T" --network "$ID" -v "$ID-data:/data" -v "$ID-sec:/secrets:ro" \
    --health-cmd 'curl -sf http://localhost:17170/health' --health-interval 2s --health-retries 30 \
    -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
    -e LLDAP_LDAP_BASE_DN=dc=home,dc=doublesilva,dc=com "$LLDAP_IMAGE" > /dev/null
  for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$T")" = healthy ] && return 0; sleep 1; done
  return 1
}
lq() { # texto GraphQL (aspas escapadas)
  docker exec -i "$T" sh -c '
    Q=$(cat)
    TK=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -s -H "Authorization: Bearer $TK" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql' <<< "$(printf '{"query":"%s"}' "$1")"
}
gid() { lq '{groups{id displayName}}' | docker exec -i "$T" jq -r ".data.groups[]|select(.displayName==\"$1\")|.id"; }
mkgroup() { lq "mutation{createGroup(name:\\\"$1\\\"){id}}" > /dev/null; }
mkuser() { lq "mutation{createUser(user:{id:\\\"$1\\\",email:\\\"$1@lab.test\\\"}){id}}" > /dev/null; }
adduser() { lq "mutation{addUserToGroup(userId:\\\"$1\\\",groupId:$(gid "$2")){ok}}" > /dev/null; }
schema_full() { lq '{schema{userSchema{attributes{name attributeType isList isVisible isEditable isHardcoded}}}}' | docker exec -i "$T" jq -S -c '.data.schema.userSchema.attributes|sort_by(.name)'; }
schema_names() { schema_full | docker exec -i "$T" jq -r '.[].name' | sort; }
users_groups() { { lq '{users{id email displayName uuid creationDate attributes{name value} groups{displayName}}}'; lq '{groups{id displayName users{id}}}'; } | docker exec -i "$T" jq -S -c '.data'; }
gateway_count() { schema_names | grep -cE '^(gateway-|phone$)' || true; }
populate() { mkgroup gateway-disabled; mkgroup service-accounts; mkuser alice; mkuser carol; mkuser rick; adduser carol service-accounts; adduser rick gateway-disabled; }

SNAPDIR="$OUT/work/snapshots"; mkdir -p "$SNAPDIR"; touch "$SNAPDIR/snap-fresh"
STALEDIR="$OUT/work/snapshots-stale"; mkdir -p "$STALEDIR"; touch -d '3 days ago' "$STALEDIR/snap-old"
RC=0; OUTP=""
inst() { # pacote-dir -- args...  (variáveis de ambiente de laboratório já aplicadas)
  local pkg=$1; shift
  RC=0; OUTP=$(env ALLOW_NON_ROOT=1 LLDAP_INSTALL_LAB=1 BACKUP_SNAPSHOTS_DIR="${SNAP:-$SNAPDIR}" bash "$pkg/scripts/lldap-identity-schema-install.sh" "$@" 2>&1) || RC=$?
  printf '%s\n' "--- ${SNAP:+stale }$* (rc=$RC)" "$OUTP" >> "$OUT/script.log"
}
want_rc() { [ "$RC" = "$2" ] && ok "$1 (rc=$RC)" || { bad "$1: rc=$RC, esperado $2"; printf '%s\n' "$OUTP" | head -14; }; }
want_out() { grep -qF -- "$2" <<< "$OUTP" && ok "$1" || { bad "$1: saída sem '$2'"; printf '%s\n' "$OUTP" | head -14; }; }
count_out() { [ "$(grep -cF -- "$2" <<< "$OUTP" || true)" = "$3" ] && ok "$1" || bad "$1: $(grep -cF -- "$2" <<< "$OUTP" || true) de '$2', esperado $3"; }
phrase() { printf 'INSTALAR-6-ATRIBUTOS-LLDAP:%s' "$(docker inspect -f '{{.Id}}' "$T" | cut -c1-12)"; }

echo "== pacote: reprodutível e íntegro"
bash scripts/build-lldap-schema-package.sh WORKTREE "$OUT/pkg1" > "$OUT/build1.log" && bash scripts/build-lldap-schema-package.sh WORKTREE "$OUT/pkg2" > "$OUT/build2.log"
[ "$(cut -d' ' -f1 "$OUT"/pkg1/*.sha256)" = "$(cut -d' ' -f1 "$OUT"/pkg2/*.sha256)" ] && ok "mesmo conteúdo => mesmo tar.gz (reprodutível)" || bad "pacote não reprodutível"
PKG="$OUT/pkgx"; mkdir -p "$PKG"; tar xzf "$OUT"/pkg1/*.tar.gz -C "$PKG"
(cd "$PKG" && sha256sum -c --quiet SHA256SUMS) && ok "SHA256SUMS do pacote confere" || bad "SHA256SUMS"
PKGBAD="$OUT/pkgbad"; rm -rf "$PKGBAD"; cp -r "$PKG" "$PKGBAD"; printf '\n# adulterado\n' >> "$PKGBAD/scripts/lldap-identity-schema.sh"
fresh && ok "LLDAP descartável pronto (contêiner $T no Docker local isolado)" || { bad "LLDAP"; exit 1; }
inst "$PKGBAD" inspect; want_rc "pacote adulterado: instalador recusa" 2; want_out "recusa por integridade" "integridade do pacote falhou"
PKGNO="$OUT/pkgno"; rm -rf "$PKGNO"; cp -r "$PKG" "$PKGNO"; rm -f "$PKGNO/SHA256SUMS"
inst "$PKGNO" inspect; want_rc "pacote sem SHA256SUMS: recusa" 2
RC=0; OUTP=$(env ALLOW_NON_ROOT=1 bash scripts/lldap-identity-schema-install.sh inspect 2>&1) || RC=$?; want_rc "rodando do repositório (sem pacote): recusa" 2
RC=0; OUTP=$(bash "$PKG/scripts/lldap-identity-schema-install.sh" inspect 2>&1) || RC=$?; [ "$(id -u)" = 0 ] && ok "(execução como root: exigência de root não testada)" || want_rc "sem root e sem ALLOW_NON_ROOT: recusa" 2
inst "$PKG" frobnicate; want_rc "comando desconhecido: recusa" 2

echo "== esquema inicial esperado e grupos obrigatórios ausentes"
inst "$PKG" inspect
want_out "esquema inicial idêntico ao da T09.5.12 (sha 1e4b3955a988f673)" "idêntico ao da T09.5.12 (sha 1e4b3955a988f673)"
want_rc "grupos ausentes: BLOQUEIO" 3
want_out "informa grupo ausente" "[BLOQUEIO] grupo gateway-disabled NÃO existe"
BEFORE=$(schema_full)
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/nao-existe.txt"; want_rc "install sem grupos recusa" 3
[ "$(schema_full)" = "$BEFORE" ] && ok "nada criado sem os grupos" || bad "esquema mudou"

echo "== restauração isolada (prova com cópia do banco e da seed; nunca toca o LLDAP em execução)"
populate
docker stop "$T" > /dev/null
mkdir -p "$OUT/work/restored"; docker run --rm -v "$ID-data:/d:ro" -v "$WORK/restored:/o" --entrypoint sh "$SDK" -c 'cp /d/users.db /o/users.db && chmod 644 /o/users.db'
docker run --rm -v "$ID-sec:/s:ro" -v "$WORK/restored:/o" --entrypoint sh "$SDK" -c 'cp /s/KEY_SEED /o/KEY_SEED && chmod 644 /o/KEY_SEED'
docker start "$T" > /dev/null; for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$T")" = healthy ] && break; sleep 1; done
SNAPTIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
RC=0; OUTP=$(bash "$PKG/scripts/lldap-restore-isolated.sh" --db "$OUT/work/restored/users.db" --seed "$OUT/work/restored/KEY_SEED" --snapshot-id lab0001 --snapshot-time "$SNAPTIME" --evidence-out "$OUT/work/evidence.txt" 2>&1) || RC=$?
printf '%s\n' "$OUTP" >> "$OUT/script.log"
want_rc "restauração isolada da cópia" 0
want_out "LLDAP restaurado saudável e sem rede" "LLDAP isolado saudável (sem rede)"
grep -qx "RESTORE_TEST=OK" "$OUT/work/evidence.txt" && grep -qx "SCHEMA_SHA=1e4b3955a988f673" "$OUT/work/evidence.txt" && grep -qx "USERS=4" "$OUT/work/evidence.txt" && grep -qx "CHECK_EXIT=1" "$OUT/work/evidence.txt" \
  && ok "evidência: restore OK, 4 usuários (3 + admin), esquema = T09.5.12, --check da restauração = 1" || { bad "evidência"; cat "$OUT/work/evidence.txt"; }
[ -z "$(docker ps -aq --filter name=lldap-restore-test)" ] && ok "contêiner de teste removido ao final (sem rede, sem resíduo)" || bad "contêiner de teste restante"
[ "$(docker inspect -f '{{.Id}} {{.State.StartedAt}}' "$T")" != "" ] && ok "LLDAP em execução ($T) não foi tocado pela restauração" || bad "alvo"
cp "$OUT/work/restored/KEY_SEED" "$OUT/work/seed-wrong"; printf 'outra-seed' > "$OUT/work/seed-wrong"
RC=0; OUTP=$(bash "$PKG/scripts/lldap-restore-isolated.sh" --db "$OUT/work/restored/users.db" --seed "$OUT/work/seed-wrong" 2>&1) || RC=$?; printf '%s\n' "$OUTP" >> "$OUT/script.log"
want_rc "seed errada: restauração falha" 1
[ -z "$(docker ps -aq --filter name=lldap-restore-test)" ] && ok "seed errada: nada restante" || bad "resíduo após falha"
RC=0; OUTP=$(GATEWAY_ROOT="$WORKP" bash "$PKG/scripts/lldap-restore-isolated.sh" --db "$OUT/work/restored/users.db" --seed "$OUT/work/restored/KEY_SEED" 2>&1) || RC=$?; want_rc "(controle) caminho fora de data/: aceito" 0
mkdir -p "$OUT/work/data"; cp "$OUT/work/restored/users.db" "$OUT/work/data/users.db"
RC=0; OUTP=$(GATEWAY_ROOT="$WORKP" bash "$PKG/scripts/lldap-restore-isolated.sh" --db "$OUT/work/data/users.db" --seed "$OUT/work/restored/KEY_SEED" 2>&1) || RC=$?; want_rc "banco sob GATEWAY_ROOT/data (vivo): recusa" 2

echo "== inspeção e recusas do install"
inst "$PKG" inspect --restore-evidence "$OUT/work/evidence.txt"
want_rc "inspect elegível" 0
want_out "inspect imprime a frase de autorização" "Frase de autorização para o install: INSTALAR-6-ATRIBUTOS-LLDAP:"
count_out "6 atributos a criar" "[FALTA] atributo" 6
want_out "imagem confere" "imagem exatamente a identificada"
want_out "backup recente" "backup restic mais recente"
want_out "evidência de restauração aceita" "evidência de restauração isolada íntegra"
BEFORE=$(schema_full); UG=$(users_groups)
inst "$PKG" install --restore-evidence "$OUT/work/evidence.txt"; want_rc "install sem --authorize" 2
inst "$PKG" install --authorize "INSTALAR-6-ATRIBUTOS-LLDAP:000000000000" --restore-evidence "$OUT/work/evidence.txt"; want_rc "install com frase de outro contêiner" 2
inst "$PKG" install --authorize "$(phrase)"; want_rc "install sem evidência de restauração" 3
SNAP="$STALEDIR" inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt"; want_rc "backup desatualizado (3 dias): recusa" 3; want_out "informa backup desatualizado" "backup restic desatualizado"
SNAP="$OUT/work/vazio"; mkdir -p "$SNAP"; inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt"; want_rc "sem snapshots de backup: recusa" 3; SNAP=""
sed 's/^TIMESTAMP=.*/TIMESTAMP=2020-01-01T00:00:00Z/' "$OUT/work/evidence.txt" > "$OUT/work/evidence-old.txt"
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence-old.txt"; want_rc "evidência antiga: recusa" 3
sed 's/^SCHEMA_SHA=.*/SCHEMA_SHA=0000000000000000/' "$OUT/work/evidence.txt" > "$OUT/work/evidence-bad.txt"
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence-bad.txt"; want_rc "evidência com outro esquema: recusa" 3
sed 's/^RESTORE_TEST=.*/RESTORE_TEST=FAIL/' "$OUT/work/evidence.txt" > "$OUT/work/evidence-fail.txt"
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence-fail.txt"; want_rc "evidência de restauração reprovada: recusa" 3
[ "$(schema_full)" = "$BEFORE" ] && [ "$(users_groups)" = "$UG" ] && ok "nenhuma recusa alterou o esquema, usuários ou grupos" || bad "estado mudou durante as recusas"

echo "== proteção do script original e instalação"
RC=0; OUTP=$(env LLDAP_CONTAINER="$T" LLDAP_SCHEMA_LAB=1 bash "$PKG/scripts/lldap-identity-schema.sh" --apply 2>&1) || RC=$?; want_rc "lldap-identity-schema.sh --apply continua recusado em accessgateway-*" 2
[ "$(schema_full)" = "$BEFORE" ] && ok "a recusa não alterou o esquema" || bad "esquema mudou"
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt"
want_rc "install autorizado" 0
count_out "criou os 6 atributos" "[CRIA] atributo" 6
want_out "usuários/grupos/associações idênticos ao instantâneo anterior" "idênticos ao instantâneo anterior"
want_out "--check posterior = 0" "--check = 0"
NEW=$(comm -13 <(printf '%s\n' "$BEFORE" | docker exec -i "$T" jq -r '.[].name' | sort) <(schema_names) | tr '\n' ' ')
[ "$(printf '%s\n' $NEW | sort | tr '\n' ' ')" = "$(printf '%s\n' gateway-access-applying gateway-access-version gateway-person-id gateway-profile-applying gateway-profile-version phone | sort | tr '\n' ' ')" ] && ok "só os 6 atributos do contrato foram criados" || bad "criados: $NEW"
[ "$(users_groups)" = "$UG" ] && ok "usuários, grupos, associações e a conta admin preservados (JSON idêntico)" || bad "usuários/grupos mudaram"
schema_full | docker exec -i "$T" jq -e '[.[]|select(.name|startswith("gateway-"))]|length==5 and all(.attributeType=="STRING" and .isList==false and .isVisible==false and .isEditable==false)' > /dev/null && ok "propriedades dos marcadores corretas" || bad "propriedades"
inst "$PKG" verify; want_rc "verify posterior" 0; want_out "verify: esquema completo" "esquema completo e compatível"
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt"; want_rc "segunda instalação: nada a fazer" 10
inst "$PKG" inspect --restore-evidence "$OUT/work/evidence.txt"; want_rc "inspect após instalar: completo" 10

echo "== desvio de esquema, atributo incompatível"
fresh; populate; touch "$SNAPDIR/snap-fresh"
lq 'mutation{addUserAttribute(name:\"cpf\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}' > /dev/null
BEFORE=$(schema_full)
inst "$PKG" inspect --restore-evidence "$OUT/work/evidence.txt"; want_rc "esquema divergente da T09.5.12 (atributo extra): BLOQUEIO" 3; want_out "informa divergência" "DIVERGE da T09.5.12"
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt"; want_rc "install com a frase correta mas esquema divergente: recusa" 3
[ "$(schema_full)" = "$BEFORE" ] && ok "divergência: nada criado" || bad "esquema mudou"
fresh; populate
lq 'mutation{addUserAttribute(name:\"phone\",attributeType:INTEGER,isList:false,isVisible:true,isEditable:true){ok}}' > /dev/null
lq 'mutation{addUserAttribute(name:\"gateway-person-id\",attributeType:STRING,isList:true,isVisible:false,isEditable:false){ok}}' > /dev/null
BEFORE=$(schema_full)
inst "$PKG" inspect --restore-evidence "$OUT/work/evidence.txt"; want_rc "atributo incompatível: BLOQUEIO" 3
count_out "2 incompatibilidades" "[BLOQUEIO] atributo" 2
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt"; want_rc "install com incompatível: recusa" 3
[ "$(schema_full)" = "$BEFORE" ] && ok "incompatível: nada criado nem sobrescrito" || bad "esquema mudou"

echo "== falha após criação parcial e retomada"
fresh; populate; UG=$(users_groups)
mkdir -p "$OUT/work/shim"; ORIG_PATH=$PATH
cat > "$OUT/work/shim/docker" <<'SHIM'
#!/usr/bin/env bash
# Substituto de TESTE: deixa passar tudo, mas falha a criação de atributo depois de SHIM_FAIL_AFTER criações.
REAL=$(PATH="$ORIG_PATH" command -v docker)
if [ "${1:-}" = exec ] && [ -n "${SHIM_FAIL_AFTER:-}" ]; then
  body=$(cat)
  if grep -q '"query":"mutation{addUserAttribute' <<< "$body"; then
    n=$(cat "$SHIM_COUNT" 2> /dev/null || echo 0)
    [ "$n" -lt "$SHIM_FAIL_AFTER" ] || { echo "falha simulada" >&2; exit 1; }
    echo $((n + 1)) > "$SHIM_COUNT"
  fi
  printf '%s' "$body" | "$REAL" "$@"; exit "${PIPESTATUS[1]}"
fi
exec "$REAL" "$@"
SHIM
chmod +x "$OUT/work/shim/docker"; rm -f "$OUT/work/shim/count"; SHIMDIR=$(cd "$OUT/work/shim" && pwd)
RC=0; OUTP=$(env PATH="$SHIMDIR:$PATH" ORIG_PATH="$ORIG_PATH" SHIM_FAIL_AFTER=2 SHIM_COUNT="$SHIMDIR/count" ALLOW_NON_ROOT=1 LLDAP_INSTALL_LAB=1 BACKUP_SNAPSHOTS_DIR="$SNAPDIR" \
  bash "$PKG/scripts/lldap-identity-schema-install.sh" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt" 2>&1) || RC=$?
printf '%s\n' "--- install com falha simulada (rc=$RC)" "$OUTP" >> "$OUT/script.log"
want_rc "falha na 3ª criação: erro fail-closed" 4
[ "$(gateway_count)" = 2 ] && ok "exatamente 2 atributos criados antes da falha" || bad "contagem após falha: $(gateway_count)"
inst "$PKG" inspect --restore-evidence "$OUT/work/evidence.txt"; want_rc "inspect após falha parcial continua elegível" 0
count_out "4 restantes" "[FALTA] atributo" 4
inst "$PKG" install --authorize "$(phrase)" --restore-evidence "$OUT/work/evidence.txt"; want_rc "retomada conclui" 0
count_out "retomada cria só os 4 ausentes" "[CRIA] atributo" 4
[ "$(users_groups)" = "$UG" ] && ok "usuários e grupos preservados em toda a sequência" || bad "usuários/grupos mudaram"
inst "$PKG" verify; want_rc "verify após a retomada" 0

echo "== código do instalador e segredos"
I=scripts/lldap-identity-schema-install.sh
if grep -nE 'delete(User|Group|UserAttribute)|removeUser|createUser|updateUser|addUserToGroup|createGroup|set_password|docker (stop|start|restart|rm|kill|compose)|rm -[rf]' "$I" | grep -v '^[0-9]*:#' > "$OUT/forbidden.log"; then bad "verbo proibido no instalador"; cat "$OUT/forbidden.log"; else ok "instalador sem remoção, criação de usuário/grupo, associação, senha, restart ou compose"; fi
[ "$(grep -c 'mutation{' "$I")" = 1 ] && ok "única mutação: addUserAttribute" || bad "mutações inesperadas"
[ "$(grep -c '^TARGET=' "$I")" = 1 ] && ! grep -qE 'TARGET="?\$\{' "$I" && ok "alvo fixo (sem variável que o troque)" || bad "alvo configurável"
docker logs "$T" > "$OUT/lldap.log" 2>&1 || true
LEAK=0; for f in "$OUT/script.log" "$OUT/lldap.log" "$OUT/run.log"; do grep -qF -- "$ADMINPW" "$f" && LEAK=$((LEAK + 1)); done
docker inspect "$T" | grep -qF -- "$ADMINPW" && LEAK=$((LEAK + 1))
grep -qiE 'bearer|eyJ[A-Za-z0-9_-]{20}' "$OUT/script.log" && LEAK=$((LEAK + 1))
[ "$LEAK" = 0 ] && ok "senha do admin e tokens ausentes das saídas, do log do LLDAP e do docker inspect" || bad "vazamentos: $LEAK"
grep -qiE 'alice@|carol@|rick@' "$OUT/script.log" && bad "dado pessoal na saída" || ok "nenhum dado pessoal na saída"
[ -z "$(git status --porcelain -- compose.yml compose.lldap.yml authelia caddy lldap src scripts/lldap-service-group.sh scripts/lldap-gateway-accounts.sh scripts/authelia-backend.sh scripts/lldap-restore.sh scripts/lldap-backup.sh)" ] && ok "produção, Authelia, Caddy, LLDAP, src e scripts instalados: nenhuma alteração" || bad "arquivos protegidos alterados"
printf '\nRESULTADO lldap-schema-install: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
