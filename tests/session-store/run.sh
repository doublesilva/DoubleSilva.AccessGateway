#!/usr/bin/env bash
# T10.2 — Sessões do Authelia em Redis com o SCRIPT REAL (scripts/session-store.sh), compose.yml e compose.redis.yml reais, em ambiente
# descartável: rede interna, usuário e segredos fictícios. Não acessa o servidor.
# Uso: tests/session-store/run.sh        saída em .tmp/t10.2-sessions/
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
OUT="$(pwd)/.tmp/t10.2-sessions"
# shellcheck source=../lldap-spike/lib.sh
. tests/lldap-spike/lib.sh

HR=$(pwd -W 2> /dev/null || pwd)
T=.tmp/session-store
R="$T/srv"
ROOT="$HR/$R"
A=agsession-authelia
D=agsession-redis
FAIL=0
pass() { log "[PASS] $1"; }
fail() { log "[FAIL] $1"; FAIL=1; }
check() { local d=$1; shift; if "$@" > /dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
lab() {
  env ALLOW_NON_ROOT=1 GATEWAY_ROOT="$ROOT" GATEWAY_APP_DIR="$HR" GATEWAY_ENV_FILE="$ROOT/accessgateway.env" GREEN_AUTHELIA="$A" GREEN_REDIS="$D" GREEN_LLDAP=agsession-lldap \
    GATEWAY_COMPOSE_TEST_OVERRIDE="$HR/tests/session-store/compose.test.yml" GATEWAY_COMPOSE_PROJECT=agsession GATEWAY_WAIT_TIMEOUT=60 "$@"
}
ss() { lab bash scripts/session-store.sh "$@" >> "$OUT/scripts.log" 2>&1; }
green() { lab bash tests/backend-switch/compose.sh green "$@" >> "$OUT/scripts.log" 2>&1; }
probe() { docker run --rm --network agsession_internal -v "$HR/tests/session-store/probe.py:/p.py:ro" -v "$HR/$T/state:/state" python:3.12-slim python -I /p.py "$@"; }
is() { [ "$(docker inspect -f "$2" "$1" 2> /dev/null)" = "$3" ]; }
healthy() { is "$1" '{{.State.Health.Status}}' healthy; }
wait_for() { for _ in $(seq 1 60); do "$@" > /dev/null 2>&1 && return 0; sleep 1; done; return 1; }
started() { docker inspect -f '{{.Id}} {{.State.StartedAt}}' "$A"; }
valid() { case "$(probe check "$1")" in "200 maria "*) return 0 ;; *) return 1 ;; esac; }
login() { case "$(probe login "$1")" in 200*) return 0 ;; *) return 1 ;; esac; }
denied() { # descrição, sessão — nada pode passar enquanto o Redis falha
  local r; r=$(probe check "$2")
  case "$r" in 2*|*maria*) fail "$1: acesso LIBERADO [$r]" ;; *) pass "$1: acesso negado [HTTP ${r%% *}, ${r##* } ms]" ;; esac
}
cleanup() {
  docker unpause "$D" > /dev/null 2>&1 || true
  docker logs "$A" >> "$OUT/authelia.log" 2>&1 || true
  docker logs "$D" > "$OUT/redis.log" 2>&1 || true
  docker rm -f "$A" "$D" > /dev/null 2>&1 || true
  docker network rm agsession_internal > /dev/null 2>&1 || true
  [ -n "${KEEP_TMP:-}" ] || rm -rf "$T"
}
trap cleanup EXIT

rm -rf "$OUT" "$T"
mkdir -p "$OUT" "$T/state" "$R/backups" "$R/data/authelia" "$R/secrets/authelia/oidc/clients"
for s in JWT_SECRET SESSION_SECRET STORAGE_ENCRYPTION_KEY oidc/hmac_secret; do rnd > "$R/secrets/authelia/$s"; done
docker run --rm --network none -v "$ROOT:/r" --entrypoint sh "$AUTHELIA_IMAGE" -c '
  authelia crypto pair rsa generate --bits 2048 --directory /r/secrets/authelia/oidc --file.private-key jwks-rsa.key --file.public-key jwks-rsa.pub > /dev/null &&
  d=$(authelia crypto hash generate pbkdf2 --variant sha512 --password ficticio | sed -n "s/^Digest: //p") &&
  for c in homeautomation-panel homeautomation-outhome jarvis-home saldo360 gateway-admin-bff; do printf %s "$d" > /r/secrets/authelia/oidc/clients/$c.digest; done &&
  h=$(authelia crypto hash generate argon2 --password Lab-Maria-Senha-1 | sed -n "s/^Digest: //p") &&
  printf "users:\n  maria:\n    displayname: Maria\n    password: \"%s\"\n    email: maria@example.test\n    groups: [home-user]\n" "$h" > /r/data/authelia/users_database.yml'
printf 'GATEWAY_MODE=lab\nGATEWAY_ROOT=%s\n' "$ROOT" > "$R/accessgateway.env"
cp "$R/accessgateway.env" "$T/env.before"

log "Antes: sessões na memória do Authelia"
green up -d --wait --wait-timeout 60 authelia || { fail "Authelia não subiu: $(tail -3 "$OUT/scripts.log")"; exit 1; }
check "login" login antes
docker restart -t 5 "$A" > /dev/null; wait_for healthy "$A"
valid antes && fail "a sessão em memória sobreviveu ao reinício (controle do teste)" || pass "controle: em memória, reiniciar o Authelia encerra a sessão"

log "Plano sem --apply"
S0=$(started)
check "to-redis sem --apply termina bem" ss to-redis
[ "$(started)" = "$S0" ] && cmp -s "$R/accessgateway.env" "$T/env.before" && [ ! -e "$R/secrets/authelia/REDIS_PASSWORD" ] && pass "nada foi alterado" || fail "o plano alterou algo"

log "Ativação que falha: Redis que nunca fica saudável"
if LAB_BREAK_REDIS=false ss to-redis --apply; then fail "to-redis aceitou um Redis quebrado"; else pass "to-redis termina com erro"; fi
[ "$(started)" = "$S0" ] && cmp -s "$R/accessgateway.env" "$T/env.before" && ! docker inspect "$D" > /dev/null 2>&1 \
  && pass "o Authelia em uso nem foi tocado; Redis removido" || fail "a ativação com o Redis quebrado alterou algo"

log "Ativação que falha: o Authelia não inicia com o Redis"
if LAB_BREAK_AUTHELIA=yes ss to-redis --apply; then fail "to-redis aceitou um Authelia parado"; else pass "to-redis termina com erro"; fi
lab bash scripts/session-store.sh status > "$T/status" 2>&1
grep -q 'configurado.*memory' "$T/status" && grep -q 'Authelia: healthy, sessões em memory' "$T/status" && ! docker inspect "$D" > /dev/null 2>&1 \
  && pass "reversão automática: Authelia healthy, sessões em memória, Redis removido" || fail "reversão: $(cat "$T/status")"
check "login depois da reversão" login revertida

log "Ativação"
check "to-redis --apply" ss to-redis --apply
[ "$(docker inspect -f '{{len .HostConfig.PortBindings}} {{.HostConfig.ReadonlyRootfs}}' "$D")" = "0 true" ] && pass "Redis sem portas publicadas e somente leitura" || fail "isolamento do Redis"
[ "$(docker exec "$D" sh -c 'grep ^Uid: /proc/1/status | cut -f2')" = 999 ] && pass "o servidor roda como o usuário redis, não como root" || fail "Redis rodando como outro usuário"
docker exec "$D" redis-cli dbsize 2>&1 | grep -q NOAUTH && pass "sem senha, o Redis recusa" || fail "Redis aceita conexão sem senha"
PW=$(cat "$R/secrets/authelia/REDIS_PASSWORD")
{ docker inspect "$A" "$D"; docker top "$D"; } | grep -q "$PW" && fail "senha do Redis visível em variável, argumento ou inspect" || pass "senha do Redis fora de variáveis, argumentos e inspect"
rcli() { docker exec "$D" sh -c "REDISCLI_AUTH=\$(cat /run/redis-password) redis-cli $1"; }
check "login" login s1
check "a sessão vale" valid s1
rcli --scan | while read -r k; do rcli "--raw get '$k'"; done > "$T/sessoes.bin"
[ "$(stat -c %s "$T/sessoes.bin")" -gt 100 ] && ! grep -aqE 'maria|username' "$T/sessoes.bin" && pass "a sessão está no Redis e o conteúdo é cifrado" || fail "sessão ausente do Redis ou legível"

log "Reinício do Authelia"
docker restart -t 5 "$A" > /dev/null; wait_for healthy "$A"
check "a sessão sobrevive ao reinício do Authelia" valid s1

log "Queda do Redis"
docker stop -t 5 "$D" > /dev/null
denied "Redis parado" s1
login s2 && fail "login aceito sem o Redis" || pass "login recusado sem o Redis"
S0=$(started)
docker start "$D" > /dev/null; wait_for healthy "$D"
check "Redis de volta: login normal, sem reiniciar o Authelia" login s3
[ "$(started)" = "$S0" ] && pass "o Authelia não reiniciou" || fail "o Authelia reiniciou"
valid s1 && fail "sessão antiga sobreviveu (haveria dados em disco)" || pass "as sessões anteriores se encerram: ninguém fica preso, basta entrar de novo"
rcli "shutdown nosave" > /dev/null 2>&1 || true
check "processo do Redis encerrado: volta sozinho" wait_for healthy "$D"
check "login depois da volta automática" login s4

log "Redis travado"
docker pause "$D" > /dev/null
denied "Redis travado" s4
wait_for is "$D" '{{.State.Health.Status}}' unhealthy && pass "o healthcheck acusa o Redis travado" || log "[INFO] healthcheck com o container pausado: $(docker inspect -f '{{.State.Health.Status}}' "$D")"
docker unpause "$D" > /dev/null; wait_for healthy "$D"
check "destravado: a mesma sessão volta a valer" valid s4

log "Authelia iniciando sem o Redis (reinício do host fora de ordem)"
docker stop -t 5 "$A" "$D" > /dev/null; docker start "$A" > /dev/null; sleep 12
healthy "$A" && fail "Authelia healthy sem o Redis" || pass "o Authelia não atende sem o Redis"
docker start "$D" > /dev/null
check "com o Redis de volta, o Authelia se recupera sozinho" wait_for healthy "$A"
check "login depois da recuperação" login s5

log "Pré-flight"
LAB_BREAK_REDIS=false green up -d redis || true
wait_for is "$D" '{{.State.Health.Status}}' unhealthy
S0=$(started)
if green up -d --force-recreate authelia; then fail "up aceito com o Redis unhealthy"; else pass "up recusado com o Redis unhealthy"; fi
[ "$(started)" = "$S0" ] && pass "o Authelia não foi tocado" || fail "o Authelia foi recriado"
check "to-memory sem --apply termina bem" ss to-memory

log "Volta, com o Redis ainda com defeito"
check "to-memory --apply" ss to-memory --apply
lab bash scripts/session-store.sh status > "$T/status" 2>&1
grep -q 'Authelia: healthy, sessões em memory' "$T/status" && ! docker inspect "$D" > /dev/null 2>&1 && pass "Authelia healthy, sessões em memória, Redis removido" || fail "volta: $(cat "$T/status")"
check "login depois da volta" login fim
diff <(grep -v '^GATEWAY_SESSION_STORE=' "$R/accessgateway.env") "$T/env.before" > /dev/null && pass "o resto do arquivo de ambiente não mudou" || fail "o arquivo de ambiente mudou além da chave"

docker logs "$A" >> "$OUT/authelia.log" 2>&1
grep -rqF "$PW" "$OUT" && fail "senha do Redis nos registros" || pass "registros sem a senha do Redis"
log "RESULTADO GERAL: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
exit $FAIL
