#!/usr/bin/env bash
# T09.4.1 — Spike do cliente LLDAP em .NET 10: laboratório descartável (LLDAP 0.6.3 da produção, por digest, rede Docker interna),
# só dados e segredos fictícios gerados a cada execução. Não acessa o servidor nem o LLDAP de produção.
#
# Saída: .tmp/t09.4.1/harness.log. Fases:
#   1. build do protótipo no SDK 10 (rede padrão: só o restore do NuGet);
#   2. LLDAP com segredos em ARQUIVO (_FILE), nunca em argumento/variável de ambiente;
#   3. harness: matriz de privilégios (gateway-api × 4 perfis) + comportamento operacional;
#   4. indisponibilidade: LLDAP pausado (timeout), parado (conexão recusada/DNS), DNS inexistente e recuperação;
#   5. varredura: senhas geradas × logs do LLDAP, × argumentos/ambiente dos contêineres, × saída do harness.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0
HOST_REPO=$(pwd -W 2>/dev/null || pwd)

ID="agspk-$$"
OUT="$(pwd)/.tmp/t09.4.1"
FAIL=0
mkdir -p "$OUT"; : > "$OUT/harness.log"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$OUT/harness.log"; }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-lldap" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-secrets" "$ID-build" "$ID-state" "$ID-lldap" > /dev/null 2>&1 || true
}
trap cleanup EXIT

harness() { # modo [args...]
  docker run --rm --network "$ID" -v "$ID-build:/build:ro" -v "$ID-secrets:/secrets:ro" -v "$ID-state:/state" \
    -e LLDAP_HOST=lldap -e LLDAP_BASE_DN=dc=example,dc=test "$SDK_IMAGE" dotnet /build/LldapDotnetSpike.dll "$@" 2>&1 | tee -a "$OUT/harness.log"
  return "${PIPESTATUS[0]}"
}
wait_healthy() {
  for _ in $(seq 1 60); do
    docker exec "$ID-lldap" curl -sf http://localhost:17170/health > /dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

log "build (.NET SDK 10)"
docker volume create "$ID-build" > /dev/null
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-build:/build" "$SDK_IMAGE" sh -c '
  mkdir /w && cd /repo && tar cf - --exclude=bin --exclude=obj tests/lldap-dotnet-spike/Spike | tar xf - -C /w &&
  dotnet publish /w/tests/lldap-dotnet-spike/Spike -c Release -o /build --nologo -v quiet' > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
grep -E "warning|error" "$OUT/build.log" | head -5 || true

log "segredos do laboratório (arquivos em volume; nada em argumento)"
docker network create --internal "$ID" > /dev/null
for v in secrets state lldap; do docker volume create "$ID-$v" > /dev/null; done
ADMIN_PW=$(rnd)
{ printf %s "$ADMIN_PW"; } | docker run --rm -i -v "$ID-secrets:/secrets" --entrypoint sh "$SDK_IMAGE" -c '
  cat > /secrets/admin.pw && cp /secrets/admin.pw /secrets/ADMIN_PASSWORD
  head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /secrets/JWT_SECRET
  head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /secrets/KEY_SEED
  chmod 444 /secrets/*'
docker run --rm -v "$ID-state:/state" -v "$ID-lldap:/data" --entrypoint sh "$SDK_IMAGE" -c 'chmod 777 /state /data'

log "LLDAP 0.6.3 (imagem da produção)"
docker run -d --name "$ID-lldap" --network "$ID" --network-alias lldap -v "$ID-lldap:/data" -v "$ID-secrets:/secrets:ro" \
  -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
  -e LLDAP_LDAP_BASE_DN=dc=example,dc=test "$LLDAP_IMAGE" > /dev/null
wait_healthy || { docker logs "$ID-lldap" 2>&1 | tail -20; exit 1; }
docker exec "$ID-lldap" /app/lldap --version 2>&1 | tee -a "$OUT/harness.log" || true

log "harness: matriz de privilégios + comportamento operacional"
harness all || FAIL=1

log "indisponibilidade"
harness outage normal || FAIL=1
docker pause "$ID-lldap" > /dev/null
harness outage pausado || FAIL=1
docker unpause "$ID-lldap" > /dev/null
docker stop -t 5 "$ID-lldap" > /dev/null
harness outage parado || FAIL=1
docker start "$ID-lldap" > /dev/null
wait_healthy || FAIL=1
harness outage recuperado || FAIL=1
harness outage dns-inexistente nohost.invalid || FAIL=1

log "varredura de segredos"
SECRETS=$(docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK_IMAGE" /state/passwords.txt)
SECRETS="$SECRETS"$'\n'"$ADMIN_PW"
LEAKS=0
docker logs "$ID-lldap" > "$OUT/lldap.log" 2>&1 || true
INSPECT=$(docker inspect "$ID-lldap" 2>&1)
while IFS= read -r s; do
  [ -n "$s" ] || continue
  if grep -qF -- "$s" "$OUT/lldap.log"; then LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo presente no log do LLDAP"; fi
  if grep -qF -- "$s" <<<"$INSPECT"; then LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo presente nos argumentos/ambiente do contêiner do LLDAP"; fi
  if grep -qF -- "$s" "$OUT/harness.log"; then LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo presente na saída do harness"; fi
done <<<"$SECRETS"
NSEC=$(grep -c . <<<"$SECRETS")
if [ "$LEAKS" -eq 0 ]; then log "[PASS] $NSEC senhas/segredos gerados: nenhum no log do LLDAP, no docker inspect nem na saída do harness"; else FAIL=1; fi

if grep -q '^\[FAIL\]' "$OUT/harness.log"; then FAIL=1; fi
log "FIM: $(grep -c '^\[PASS\]' "$OUT/harness.log") PASS, $(grep -c '^\[FAIL\]' "$OUT/harness.log") FAIL"
exit "$FAIL"
