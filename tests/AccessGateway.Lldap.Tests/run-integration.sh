#!/usr/bin/env bash
# T09.4.2 — Testes direcionados da biblioteca AccessGateway.Lldap contra um LLDAP 0.6.3 descartável (imagem da produção, por digest),
# em rede Docker interna, só com segredos e dados fictícios gerados a cada execução. Não roda a suíte geral e não acessa o servidor.
#   1. build no SDK 10 (rede padrão: só o restore do NuGet) e execução do xUnit (unitários + integração) numa rede sem saída;
#   2. dependência nativa de LDAP na imagem de execução (mcr.microsoft.com/dotnet/aspnet:10.0): sem libldap → com libldap;
#   3. varredura: senhas geradas × log do LLDAP × docker inspect × saída dos testes.
# Saída: .tmp/t09.4.2/
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0
ASPNET_IMAGE=mcr.microsoft.com/dotnet/aspnet:10.0
HOST_REPO=$(pwd -W 2>/dev/null || pwd)

ID="aglc-$$"
OUT="$(pwd)/.tmp/t09.4.2"
FAIL=0
mkdir -p "$OUT"; : > "$OUT/run.log"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$OUT/run.log"; }
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-lldap" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  docker volume rm "$ID-secrets" "$ID-work" "$ID-state" "$ID-lldap" > /dev/null 2>&1 || true
  docker image rm "$ID-aspnet-ldap" > /dev/null 2>&1 || true
}
trap cleanup EXIT

log "build (.NET SDK 10)"
docker volume create "$ID-work" > /dev/null
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK_IMAGE" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj src/AccessGateway.Lldap tests/AccessGateway.Lldap.Tests tests/AccessGateway.Lldap.RuntimeSmoke | tar xf - -C /w &&
  cd /w && dotnet build tests/AccessGateway.Lldap.Tests -c Release --nologo -v quiet -warnaserror &&
  dotnet publish tests/AccessGateway.Lldap.RuntimeSmoke -c Release -o /w/out/smoke --nologo -v quiet' > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
log "build OK (src com TreatWarningsAsErrors; testes com -warnaserror)"

log "segredos do laboratório (arquivos em volume; nada em argumento)"
docker network create --internal "$ID" > /dev/null
for v in secrets state lldap; do docker volume create "$ID-$v" > /dev/null; done
rnd | docker run --rm -i -v "$ID-secrets:/secrets" --entrypoint sh "$SDK_IMAGE" -c '
  cat > /secrets/admin.pw && cp /secrets/admin.pw /secrets/ADMIN_PASSWORD
  head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /secrets/JWT_SECRET
  head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /secrets/KEY_SEED
  chmod 444 /secrets/*'
docker run --rm -v "$ID-state:/state" -v "$ID-lldap:/data" --entrypoint sh "$SDK_IMAGE" -c 'chmod 777 /state /data'

log "LLDAP 0.6.3 (imagem da produção)"
docker run -d --name "$ID-lldap" --network "$ID" --network-alias lldap -v "$ID-lldap:/data" -v "$ID-secrets:/secrets:ro" \
  -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
  -e LLDAP_LDAP_BASE_DN=dc=example,dc=test "$LLDAP_IMAGE" > /dev/null
ready=0
for _ in $(seq 1 60); do
  docker exec "$ID-lldap" curl -sf http://localhost:17170/health > /dev/null 2>&1 && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] || { docker logs "$ID-lldap" 2>&1 | tail -20; exit 1; }

log "xUnit (AccessGateway.Lldap.Tests): unitários + integração"
docker run --rm --network "$ID" -v "$ID-work:/w" -v "$ID-secrets:/secrets:ro" -v "$ID-state:/state" -e LLDAP_HOST=lldap \
  "$SDK_IMAGE" dotnet vstest /w/tests/AccessGateway.Lldap.Tests/bin/Release/net10.0/AccessGateway.Lldap.Tests.dll --logger:"console;verbosity=normal" 2>&1 | tee "$OUT/tests.log" || FAIL=1
grep -E "^\s*(Passed|Failed|Skipped)!|Total tests|Passed:|Failed:|Skipped:" "$OUT/tests.log" | tail -4 | tee -a "$OUT/run.log" || true
if grep -qE "Skipped " "$OUT/tests.log"; then log "[FAIL] há testes ignorados (integração não rodou)"; FAIL=1; fi

smoke() { # imagem
  docker run --rm --network "$ID" -v "$ID-work:/w:ro" -v "$ID-secrets:/secrets:ro" -e LLDAP_HOST=lldap "$1" dotnet /w/out/smoke/AccessGateway.Lldap.RuntimeSmoke.dll 2>&1
}

log "imagem de execução ($ASPNET_IMAGE) SEM libldap"
set +e
smoke "$ASPNET_IMAGE" | tee "$OUT/smoke-sem-libldap.log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -ne 0 ] && grep -q "libldap" "$OUT/smoke-sem-libldap.log"; then
  log "[PASS] sem libldap a biblioteca falha com erro de implantação claro (não 'serviço indisponível')"
else
  log "[FAIL] esperava falha clara por falta de libldap (rc=$rc)"; FAIL=1
fi

log "imagem de execução derivada, COM libldap2"
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libldap2 && rm -rf /var/lib/apt/lists/*\n' "$ASPNET_IMAGE" \
  | docker build -q -t "$ID-aspnet-ldap" - > /dev/null
smoke "$ID-aspnet-ldap" | tee "$OUT/smoke-com-libldap.log"
if grep -q "SMOKE OK" "$OUT/smoke-com-libldap.log"; then log "[PASS] com libldap2: bind LDAP, GraphQL e Password Modify funcionam na imagem ASP.NET"; else log "[FAIL] smoke com libldap2"; FAIL=1; fi

log "varredura de segredos"
SECRETS=$(docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK_IMAGE" /state/passwords.txt)
docker logs "$ID-lldap" > "$OUT/lldap.log" 2>&1 || true
INSPECT=$(docker inspect "$ID-lldap" 2>&1)
LEAKS=0
while IFS= read -r s; do
  [ -n "$s" ] || continue
  if grep -qF -- "$s" "$OUT/lldap.log"; then LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo no log do LLDAP"; fi
  if grep -qF -- "$s" <<<"$INSPECT"; then LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo no docker inspect do LLDAP"; fi
  if grep -qF -- "$s" "$OUT/tests.log" "$OUT/smoke-sem-libldap.log" "$OUT/smoke-com-libldap.log"; then LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo na saída dos testes"; fi
done <<<"$SECRETS"
NSEC=$(grep -c . <<<"$SECRETS")
if [ "$LEAKS" -eq 0 ] && [ "$NSEC" -gt 0 ]; then log "[PASS] $NSEC senhas geradas: nenhuma no log do LLDAP, no docker inspect nem na saída dos testes"; else FAIL=1; fi

log "FIM: $([ "$FAIL" = 0 ] && echo APROVADO || echo REPROVADO)"
exit "$FAIL"
