#!/usr/bin/env bash
# T09.4.3 — Homologação das contas técnicas gateway-api / gateway-pw, do transporte TLS e do isolamento, em laboratório DESCARTÁVEL:
# LLDAP 0.6.3 e Authelia 4.39.28 (imagens de produção, por digest), Caddy da produção como proxy TLS de teste, rede Docker interna,
# segredos e dados fictícios gerados a cada execução. Nada acessa o servidor; scripts de produção só são EXECUTADOS (nunca alterados).
#   A  baseline = os scripts reais da produção (authelia + service-accounts)   B  provisionamento (scripts/lldap-gateway-accounts.sh)
#   C  idempotência   D  recusas e deriva   E  authelia intacta   F  permissões (AccessGateway.Lldap)   G  isolamento OIDC (Authelia real)
#   H  monitor/pré-flight (lldap-service-group.sh status)   I  TLS (LDAPS nativo + proxy TLS para o GraphQL; válido/expirado/nome/CA)
#   J  revert   K  varredura de segredos e ausência de alterações no ambiente real
# Os scripts rodam num contêiner Linux root (docker:cli + bash) com o socket do Docker: donos e modos 600 são REAIS.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
ID="aggw-$$"
ROOTDIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOTDIR/.tmp/t09.4.3"
# shellcheck source=../lldap-spike/lib.sh
. "$ROOTDIR/tests/lldap-spike/lib.sh"
# shellcheck source=../../scripts/lib/images.sh
. "$ROOTDIR/scripts/lib/images.sh"
SDK=$SDK_IMAGE
BASE=dc=example,dc=test
PASS=0
FAIL=0
mkdir -p "$OUT"; : > "$OUT/run.log"
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
check() { local d=$1; shift; if "$@" > /dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-lldap" "$ID-caddy" "$ID-authelia" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  for v in root lldapsec data certs work state secrets authelia cdy; do docker volume rm "$ID-$v" > /dev/null 2>&1 || true; done
  docker image rm "$ID-runner" > /dev/null 2>&1 || true
}
trap cleanup EXIT

# ---------------------------------------------------------------------------------------------------------------- infraestrutura
log "build (.NET SDK 10): biblioteca + testes das contas"
for v in work state root lldapsec data certs secrets authelia cdy; do docker volume create "$ID-$v" > /dev/null; done
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj src/AccessGateway.Lldap tests/AccessGateway.Lldap.AccountTests | tar xf - -C /w &&
  cd /w && dotnet build tests/AccessGateway.Lldap.AccountTests -c Release --nologo -v quiet -warnaserror' > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
printf 'FROM docker:cli\nRUN apk add --no-cache bash coreutils > /dev/null\n' | docker build -q -t "$ID-runner" - > /dev/null
docker network create --internal "$ID" > /dev/null

log "material TLS de laboratório"
docker run --rm -v "$ID-certs:/certs" -v "$HOST_REPO/tests/gateway-accounts:/g:ro" "$SDK" sh /g/gen-certs.sh /certs

lab_secrets   # SESSION_SECRET, STORAGE_KEY, JWT_SECRET, HMAC, CLIENT_SECRET, LLDAP_ADMIN_PW...
ALICE_PW="Lab-$(rnd | cut -c1-20)"
{ printf %s "$LLDAP_ADMIN_PW"; } | docker run --rm -i -v "$ID-lldapsec:/s" --entrypoint sh "$SDK" -c '
  cat > /s/ADMIN_PASSWORD; printf %s "'"$LLDAP_JWT"'" > /s/JWT_SECRET; printf %s "'"$LLDAP_SEED"'" > /s/KEY_SEED; chmod 444 /s/*'
docker run --rm -v "$ID-data:/data" -v "$ID-state:/state" --entrypoint sh "$SDK" -c 'chmod 777 /data /state'
printf 'GATEWAY_MODE=lab\n' | docker run --rm -i -v "$ID-root:/srv" --entrypoint sh "$SDK" -c 'cat > /srv/accessgateway.env; mkdir -p /srv/secrets/authelia'

start_lldap() { # caso de certificado do LDAPS
  docker rm -f "$ID-lldap" > /dev/null 2>&1 || true
  docker run -d --name "$ID-lldap" --network "$ID" --network-alias lldap --network-alias lldap-alt \
    --health-cmd "/app/lldap healthcheck" --health-interval 3s --health-retries 20 --health-start-period 3s \
    -v "$ID-data:/data" -v "$ID-lldapsec:/secrets:ro" -v "$ID-certs:/certs:ro" \
    -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
    -e LLDAP_LDAP_BASE_DN="$BASE" -e LLDAP_LDAPS_OPTIONS__ENABLED=true -e LLDAP_LDAPS_OPTIONS__PORT=6360 \
    -e LLDAP_LDAPS_OPTIONS__CERT_FILE="/certs/$1/cert.pem" -e LLDAP_LDAPS_OPTIONS__KEY_FILE="/certs/$1/key.pem" "$LLDAP_IMAGE" > /dev/null
  for _ in $(seq 1 60); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-lldap")" = healthy ] && return 0
    sleep 2
  done
  docker logs "$ID-lldap" 2>&1 | tail -15; return 1
}
start_caddy() {
  docker rm -f "$ID-caddy" > /dev/null 2>&1 || true
  printf '{\n\tauto_https off\n\tadmin off\n}\n:443 {\n\ttls /certs/valid/cert.pem /certs/valid/key.pem\n\treverse_proxy lldap:17170\n}\n' \
    | docker run --rm -i -v "$ID-cdy:/cd" --entrypoint sh "$SDK" -c 'cat > /cd/Caddyfile'
  docker run -d --name "$ID-caddy" --network "$ID" --network-alias lldap-gql --network-alias lldap-gql-bad \
    -v "$ID-cdy:/cd:ro" -v "$ID-certs:/certs:ro" "$CADDY_IMAGE" caddy run --config /cd/Caddyfile > /dev/null
  sleep 2
}

log "LLDAP 0.6.3 (LDAPS nativo ligado) + Caddy (proxy TLS do GraphQL)"
start_lldap valid || { bad "LLDAP não subiu com LDAPS"; exit 1; }
start_caddy

agql() { # consulta JSON pela entrada padrão; filtro jq; token de admin nasce dentro do contêiner
  docker exec -i -e F="${1:-.}" "$ID-lldap" sh -c '
    Q=$(cat)
    T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql | jq -r "$F"'
}
gq() { printf '{"query":"%s"}' "$1" | agql "${2:-.}"; }
setpw() { # usuário; senha pela entrada padrão
  docker exec -i -e U="$1" "$ID-lldap" sh -c '
    P=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    LLDAP_USER_PASSWORD="$P" /app/lldap_set_password -b http://localhost:17170 -t "$T" -u "$U" > /dev/null'
}
groups_of() { gq "{user(userId:\\\"$1\\\"){groups{displayName}}}" '[.data.user.groups[].displayName]|sort|join(",")'; }
user_ids() { gq '{users{id}}' '[.data.users[].id]|sort|join(",")'; }

# Executa um script do repositório num Linux root (docker:cli + bash) com os MESMOS caminhos da produção (/srv = GATEWAY_ROOT).
run_script() { # script args...
  local s=$1; shift
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOST_REPO:/repo:ro" -v "$ID-root:/srv" \
    -e GATEWAY_ROOT=/srv -e GREEN_LLDAP="$ID-lldap" -e LLDAP_BASE_DN="$BASE" -e LLDAP_SERVICE_MAIL_DOMAIN=example.test \
    -e SERVICE_ACCOUNTS="${SERVICE_ACCOUNTS:-authelia}" ${OPTIONAL_SERVICE_ACCOUNTS+-e OPTIONAL_SERVICE_ACCOUNTS="$OPTIONAL_SERVICE_ACCOUNTS"} \
    "$ID-runner" bash "/repo/scripts/$s" "$@" 2>&1
}
ga() { run_script lldap-gateway-accounts.sh "$@" | tee -a "$OUT/gateway-accounts.log"; return "${PIPESTATUS[0]}"; }
rootsh() { docker run --rm -v "$ID-root:/srv" --entrypoint sh "$SDK" -c "$1"; }

# ------------------------------------------------------------------------------------------------------------ A. baseline
log "A — baseline da produção: conta authelia + grupo service-accounts (scripts reais)"
run_script lldap-service-account.sh apply > "$OUT/a-account.log" 2>&1 && ok "lldap-service-account.sh apply (authelia) executado" || { bad "baseline authelia"; tail -5 "$OUT/a-account.log"; }
run_script lldap-service-group.sh apply > "$OUT/a-group.log" 2>&1 && ok "lldap-service-group.sh apply (grupo + authelia + admin)" || { bad "baseline grupo"; tail -5 "$OUT/a-group.log"; }
AUTH_FP0="$(groups_of authelia)|$(rootsh 'sha256sum /srv/secrets/authelia/LDAP_PASSWORD | cut -d" " -f1')"
ADMIN_FP0="$(groups_of admin)"
for g in cpf phone; do gq "mutation{addUserAttribute(name:\\\"$g\\\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}" > /dev/null; done
gq 'mutation{createUser(user:{id:\"alice\",email:\"alice@example.test\",displayName:\"Alice\"}){id}}' > /dev/null
printf %s "$ALICE_PW" | setpw alice
gq 'mutation{createGroup(name:\"home-user\"){id}}' > /dev/null
gq "mutation{addUserToGroup(userId:\\\"alice\\\",groupId:$(gq '{groups{id displayName}}' '.data.groups[]|select(.displayName=="home-user")|.id')){ok}}" > /dev/null
NUSERS0=$(user_ids)

# ------------------------------------------------------------------------------------------------------------ B. provisionamento
log "B — provisionamento inicial"
ga status > "$OUT/b-status0.log" 2>&1 && bad "status antes do apply deveria falhar" || { grep -q 'conta gateway-api não existe' "$OUT/b-status0.log" && ok "status antes: acusa contas e segredos ausentes (saída 1)" || bad "status antes: $(tail -3 "$OUT/b-status0.log")"; }
[ "$(user_ids)" = "$NUSERS0" ] && ok "status não criou nada" || bad "status alterou o LLDAP"
ga apply > "$OUT/b-apply.log" 2>&1 && ok "apply termina com sucesso" || { bad "apply: $(tail -5 "$OUT/b-apply.log")"; }
[ "$(groups_of gateway-api)" = "lldap_admin,service-accounts" ] && ok "gateway-api: grupos EXATOS lldap_admin + service-accounts" || bad "grupos de gateway-api: $(groups_of gateway-api)"
[ "$(groups_of gateway-pw)" = "lldap_password_manager,service-accounts" ] && ok "gateway-pw: grupos EXATOS lldap_password_manager + service-accounts" || bad "grupos de gateway-pw: $(groups_of gateway-pw)"
API_F=/srv/secrets/gateway-api/LLDAP_ADMIN_PASSWORD; PW_F=/srv/secrets/gateway-pw/LDAP_PASSWORD
[ "$(rootsh "stat -c '%U:%G %a' $API_F $PW_F | sort -u")" = "root:root 600" ] && ok "os dois segredos são root:root 600 (Linux real)" || bad "dono/modo dos segredos: $(rootsh "stat -c '%U:%G %a' $API_F $PW_F")"
[ "$(rootsh "stat -c '%U:%G %a' /srv/secrets/gateway-api /srv/secrets/gateway-pw | sort -u")" = "root:root 700" ] && ok "diretórios dos segredos root:root 700" || bad "diretórios dos segredos"
[ "$(rootsh "wc -c < $API_F; wc -c < $PW_F" | tr '\n' ' ')" = "48 48 " ] && ok "segredos com 48 caracteres cada" || bad "tamanho dos segredos"
[ "$(rootsh "sha256sum $API_F $PW_F | cut -d' ' -f1 | sort -u | wc -l")" = 2 ] && ok "segredos INDEPENDENTES (valores diferentes)" || bad "segredos iguais"
[ "$(rootsh "tr -dc 'A-Za-z0-9' < $API_F | wc -c")" = 48 ] && ok "segredo só com alfanuméricos (sem quebra de linha final)" || bad "formato do segredo"
ga status > "$OUT/b-status1.log" 2>&1 && ok "status depois do apply: saída 0 ($(grep -c '^\[OK\]' "$OUT/b-status1.log") itens [OK], bind LDAP provado)" || bad "status depois: $(cat "$OUT/b-status1.log")"
[ "$(grep -c 'bind LDAP de gateway-.* com o segredo atual' "$OUT/b-status1.log")" = 2 ] && ok "bind LDAP das duas contas com seus próprios segredos" || bad "bind LDAP"
[ -z "$(docker exec "$ID-lldap" sh -c 'ls /secrets' | grep -i gateway)" ] && ok "segredos das contas técnicas NÃO estão no volume do LLDAP" || bad "segredo no volume do LLDAP"

# ------------------------------------------------------------------------------------------------------------ C. idempotência
log "C — reexecução idempotente"
H0=$(rootsh "sha256sum $API_F $PW_F")
ga apply > "$OUT/c-apply.log" 2>&1 && ok "apply repetido: saída 0" || bad "apply repetido: $(tail -3 "$OUT/c-apply.log")"
[ "$(rootsh "sha256sum $API_F $PW_F")" = "$H0" ] && ok "segredos inalterados" || bad "segredo mudou na reexecução"
grep -qE 'criada|adicionada|definida|gerado' "$OUT/c-apply.log" && bad "a reexecução alterou algo: $(grep -E 'criada|adicionada|definida|gerado' "$OUT/c-apply.log")" || ok "nada criado, associado, gerado nem redefinido (apenas 'já existe')"
ga status > /dev/null 2>&1 && ok "status continua 0" || bad "status após reexecução"
ga apply --reset-password gateway-pw > "$OUT/c-reset.log" 2>&1 && grep -q 'senha de gateway-pw definida' "$OUT/c-reset.log" && ! grep -q 'senha de gateway-api definida' "$OUT/c-reset.log" && ok "--reset-password gateway-pw redefine só essa conta (a partir do arquivo)" || bad "reset: $(tail -3 "$OUT/c-reset.log")"

# ------------------------------------------------------------------------------------------------------------ D. recusas e deriva
log "D — configurações inesperadas são recusadas; deriva é detectada"
U1=$(user_ids); SA_ID=$(gq '{groups{id displayName}}' '.data.groups[]|select(.displayName=="lldap_admin")|.id')
gq "mutation{addUserToGroup(userId:\\\"gateway-pw\\\",groupId:$SA_ID){ok}}" > /dev/null
ga apply > "$OUT/d1.log" 2>&1 && bad "apply aceitou gateway-pw em lldap_admin" || { grep -q "associação inesperada 'lldap_admin'" "$OUT/d1.log" && ok "apply RECUSA gateway-pw em lldap_admin (privilégio indevido), sem alterar nada" || bad "mensagem da recusa: $(tail -2 "$OUT/d1.log")"; }
[ "$(groups_of gateway-pw)" = "lldap_admin,lldap_password_manager,service-accounts" ] && ok "a recusa não removeu associação (decisão humana)" || bad "estado após a recusa"
ga status > "$OUT/d1s.log" 2>&1 && bad "status aprovou conta com privilégio indevido" || { grep -q '\[INESPERADO\] grupos de gateway-pw' "$OUT/d1s.log" && ok "status acusa [INESPERADO] (saída 1)" || bad "status d1"; }
gq "mutation{removeUserFromGroup(userId:\\\"gateway-pw\\\",groupId:$SA_ID){ok}}" > /dev/null
gq 'mutation{createGroup(name:\"extra\"){id}}' > /dev/null
EX_ID=$(gq '{groups{id displayName}}' '.data.groups[]|select(.displayName=="extra")|.id')
gq "mutation{addUserToGroup(userId:\\\"gateway-api\\\",groupId:$EX_ID){ok}}" > /dev/null
ga apply > "$OUT/d2.log" 2>&1 && bad "apply aceitou gateway-api com grupo extra" || { grep -q "associação inesperada 'extra'" "$OUT/d2.log" && ok "apply RECUSA gateway-api com associação extra" || bad "d2"; }
gq "mutation{removeUserFromGroup(userId:\\\"gateway-api\\\",groupId:$EX_ID){ok}}" > /dev/null
ga status > /dev/null 2>&1 && ok "estado restaurado: status 0" || bad "restauração"
# deriva: conta fora de service-accounts
ISO_ID=$(gq '{groups{id displayName}}' '.data.groups[]|select(.displayName=="service-accounts")|.id')
gq "mutation{removeUserFromGroup(userId:\\\"gateway-api\\\",groupId:$ISO_ID){ok}}" > /dev/null
ga status > /dev/null 2>&1 && bad "status não viu gateway-api fora de service-accounts" || ok "status acusa gateway-api fora de service-accounts (login interativo possível)"
ga apply > "$OUT/d3.log" 2>&1 && grep -q 'adicionada a service-accounts' "$OUT/d3.log" && [ "$(groups_of gateway-api)" = "lldap_admin,service-accounts" ] && ok "apply recoloca em service-accounts" || bad "reparo: $(tail -3 "$OUT/d3.log")"
# segredos iguais / modo errado
rootsh "cp $PW_F /srv/pw.bak && cp $API_F $PW_F"
ga status > "$OUT/d4.log" 2>&1 && bad "status aceitou segredos iguais" || { grep -q 'segredos são IGUAIS' "$OUT/d4.log" && ok "status acusa segredos iguais" || bad "d4"; }
rootsh "cp /srv/pw.bak $PW_F && chmod 644 $PW_F"
ga status > "$OUT/d5.log" 2>&1 && bad "status aceitou modo 644" || { grep -q 'esperado root:root 600' "$OUT/d5.log" && ok "status acusa modo diferente de 600" || bad "d5"; }
rootsh "chmod 600 $PW_F && rm -f /srv/pw.bak"
ga status > /dev/null 2>&1 && ok "segredos e modos restaurados: status 0" || bad "restauração dos segredos"
# grupo service-accounts ausente: apply recusa (falha aberta do filtro)
ISO_ID=$(gq '{groups{id displayName}}' '.data.groups[]|select(.displayName=="service-accounts")|.id')
gq "mutation{deleteGroup(groupId:$ISO_ID){ok}}" > /dev/null
ga apply > "$OUT/d6.log" 2>&1 && bad "apply aceitou a ausência de service-accounts" || { grep -q 'service-accounts não existe' "$OUT/d6.log" && ok "apply RECUSA sem o grupo service-accounts (o filtro do Authelia ficaria aberto)" || bad "d6"; }
run_script lldap-service-group.sh apply > "$OUT/d7.log" 2>&1; ga apply > "$OUT/d8.log" 2>&1
ga status > /dev/null 2>&1 && ok "recuperação: lldap-service-group.sh apply + apply restauram o estado (status 0)" || bad "recuperação do grupo"
[ "$U1" = "$(user_ids)" ] && ok "nenhum usuário a mais ou a menos após as recusas" || bad "conjunto de usuários mudou"

# ------------------------------------------------------------------------------------------------------------ E. authelia intacta
log "E — conta authelia e admin preservadas"
AUTH_FP1="$(groups_of authelia)|$(rootsh 'sha256sum /srv/secrets/authelia/LDAP_PASSWORD | cut -d" " -f1')"
[ "$AUTH_FP0" = "$AUTH_FP1" ] && ok "authelia: grupos ($(groups_of authelia)) e segredo idênticos ao baseline" || bad "authelia mudou: $AUTH_FP0 → $AUTH_FP1"
[ "$(groups_of admin)" = "$ADMIN_FP0" ] && ok "admin nativo: grupos inalterados ($ADMIN_FP0)" || bad "admin mudou"
run_script lldap-service-account.sh status > "$OUT/e-sa.log" 2>&1 && ok "lldap-service-account.sh status (authelia): saída 0, bind com o segredo atual" || bad "status da authelia: $(tail -3 "$OUT/e-sa.log")"

# ------------------------------------------------------------------------------------------------------------ F. permissões (.NET)
dotnet_tests() { # filtro [caso-tls] [instalar-ca]
  docker run --rm --network "$ID" -v "$ID-work:/w" -v "$ID-root:/srv:ro" -v "$ID-certs:/certs:ro" -v "$ID-state:/state" \
    -e LLDAP_HOST=lldap -e GW_ROOT=/srv -e LLDAP_TLS_CASE="${2:-}" -e INSTALL_CA="${3:-0}" "$SDK" sh -c '
      # .NET/HTTPS usa o repositório de CAs do sistema; a libldap (LDAPS) NÃO: ela só confia na CA indicada por LDAPTLS_CACERT (ou ldap.conf) — achado da T09.4.3
      if [ "$INSTALL_CA" = 1 ]; then cp /certs/ca.pem /usr/local/share/ca-certificates/lab-ca.crt && update-ca-certificates > /dev/null 2>&1; export LDAPTLS_CACERT=/certs/ca.pem; fi
      cd /w/tests/AccessGateway.Lldap.AccountTests && dotnet vstest bin/Release/net10.0/AccessGateway.Lldap.AccountTests.dll --TestCaseFilter:"'"$1"'" --logger:"console;verbosity=normal"' 2>&1
}
log "F — permissões reais com AccessGateway.Lldap (FileSecretSource nos arquivos provisionados)"
dotnet_tests 'FullyQualifiedName~PermissionTests' | tee "$OUT/f-permissions.log" > /dev/null || true
if ! grep -qE 'Failed: +[1-9]' "$OUT/f-permissions.log" && grep -qE 'Passed: +5$' "$OUT/f-permissions.log"; then ok ".NET PermissionTests: 5 aprovados, 0 falhas (gateway-api administra; gateway-pw só senha, negado em admin e no GraphQL)"; else bad "PermissionTests"; grep -E "^\s+Failed |Error Message" -A3 "$OUT/f-permissions.log" | head -20; fi

# ------------------------------------------------------------------------------------------------------------ G. isolamento OIDC
log "G — isolamento no Authelia 4.39.28 real (users_filter do repositório)"
docker run --rm --network none -v "$ID-secrets:/secrets" -e CS="$CLIENT_SECRET" --entrypoint sh "$AUTHELIA_IMAGE" -c '
  authelia crypto pair rsa generate --bits 2048 --directory /secrets --file.private-key jwks.key --file.public-key jwks.pub >/dev/null &&
  authelia crypto hash generate pbkdf2 --variant sha512 --password "$CS" | sed -n "s/^Digest: //p" | tr -d "\n" > /secrets/client.digest'
FILTER=$(sed -n "s/^ *users_filter: '\(.*\)'$/\1/p" "$ROOTDIR/authelia/configuration.ldap.yml" | sed 's/dc=home,dc=doublesilva,dc=com/dc=example,dc=test/g')
grep -q 'service-accounts' <<< "$FILTER" || { bad "filtro do repositório sem service-accounts"; exit 1; }
F="$FILTER" awk '{ i = index($0, "__USERS_FILTER__"); if (i) $0 = substr($0, 1, i - 1) ENVIRON["F"] substr($0, i + 16); print }' "$ROOTDIR/tests/service-account-isolation/config/auth.yml" > "$OUT/auth.yml"
docker run --rm -v "$ID-root:/srv:ro" -v "$ID-secrets:/s" --entrypoint sh "$SDK" -c 'cp /srv/secrets/authelia/LDAP_PASSWORD /s/ldap_password && chmod 444 /s/ldap_password'
docker run -d --name "$ID-authelia" --network "$ID" --network-alias authelia \
  -v "$ID-authelia:/data" -v "$ID-secrets:/secrets:ro" -v "$HOST_REPO/.tmp/t09.4.3/auth.yml:/config/configuration.yml:ro" \
  -e X_AUTHELIA_CONFIG=/config/configuration.yml -e X_AUTHELIA_CONFIG_FILTERS=template \
  -e AUTHELIA_SESSION_SECRET="$SESSION_SECRET" -e AUTHELIA_STORAGE_ENCRYPTION_KEY="$STORAGE_KEY" \
  -e AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET="$JWT_SECRET" -e AUTHELIA_IDENTITY_PROVIDERS_OIDC_HMAC_SECRET="$HMAC" \
  -e AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD_FILE=/secrets/ldap_password "$AUTHELIA_IMAGE" > /dev/null
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Status}}' "$ID-authelia")" = running ] || { docker logs "$ID-authelia" 2>&1 | tail -10; break; }
  docker run --rm --network "$ID" python:3.12-slim python -c "import urllib.request;urllib.request.urlopen('http://authelia:9091/api/health')" > /dev/null 2>&1 && break; sleep 1
done
probe() {
  docker run --rm --network "$ID" -v "$ROOTDIR/tests:/t:ro" -v "$ID-root:/srv:ro" -e LLDAP_URL=http://lldap:17170 -e AUTHELIA_URL=http://authelia:9091 \
    -e ADMIN_PW="$LLDAP_ADMIN_PW" -e CLIENT_SECRET="$CLIENT_SECRET" -e ALICE_PW="$ALICE_PW" -e GW_ROOT=/srv python:3.12-slim python -I /t/gateway-accounts/probe.py "$1" 2>&1
}
probe isolation | tee "$OUT/g-isolation.log" > /dev/null || true
probe control | tee "$OUT/g-control.log" > /dev/null || true
if grep -q '^\[FAIL\]' "$OUT/g-isolation.log" "$OUT/g-control.log"; then bad "isolamento OIDC"; grep '^\[FAIL\]' "$OUT/g-isolation.log" "$OUT/g-control.log"; else ok "isolamento OIDC: $(cat "$OUT/g-isolation.log" "$OUT/g-control.log" | grep -c '^\[PASS\]') PASS, 0 FAIL (gateway-api e gateway-pw não logam nem obtêm token; sem o grupo logariam)"; fi
docker logs "$ID-authelia" 2>&1 | grep -iE 'level=(error|fatal)' | grep -v 'Unsuccessful 1FA' | grep -iE 'bind|startup|connect' | grep -q . && bad "erro de bind do Authelia (authelia deve seguir operando)" || ok "Authelia sobe e opera com a conta authelia intacta (sem erro de bind no log)"

# ------------------------------------------------------------------------------------------------------------ H. monitor / pré-flight
log "H — lldap-service-group.sh status (contrato do monitor e do pré-flight do to-ldap) com as novas contas"
svc() { run_script lldap-service-group.sh status | tee -a "$OUT/h-status.log"; return "${PIPESTATUS[0]}"; }
svc > "$OUT/h1.log" 2>&1 && bad "status PADRÃO aprovou com gateway-pw existente" || { grep -q "\[INESPERADO\] 'gateway-pw'" "$OUT/h1.log" && ok "status com a lista PADRÃO: BLOQUEIO (saída 1) — gateway-pw em service-accounts é tratada como membro inesperado (o monitor ficaria DOWN)" || bad "h1: $(cat "$OUT/h1.log")"; }
grep -q "\[OK\] 'gateway-api'" "$OUT/h1.log" && ok "gateway-api (já prevista na lista padrão) é reconhecida" || bad "gateway-api não reconhecida"
OPTIONAL_SERVICE_ACCOUNTS="gateway-api gateway-pw admin" svc > "$OUT/h2.log" 2>&1 && ok "status com a lista PROPOSTA (gateway-api gateway-pw admin): saída 0" || bad "h2: $(cat "$OUT/h2.log")"
gq "mutation{removeUserFromGroup(userId:\\\"gateway-pw\\\",groupId:$(gq '{groups{id displayName}}' '.data.groups[]|select(.displayName=="service-accounts")|.id')){ok}}" > /dev/null
OPTIONAL_SERVICE_ACCOUNTS="gateway-api gateway-pw admin" svc > "$OUT/h3.log" 2>&1 && bad "h3" || { grep -q "\[FALTA\] a conta técnica 'gateway-pw'" "$OUT/h3.log" && ok "com a lista proposta, gateway-pw fora do grupo vira BLOQUEIO (a deriva é detectada)" || bad "h3 msg"; }
ga apply > /dev/null 2>&1
# monitor com apenas gateway-api existente: remove gateway-pw e roda o status padrão
gq 'mutation{deleteUser(userId:\"gateway-pw\"){ok}}' > /dev/null
svc > "$OUT/h4.log" 2>&1 && ok "status PADRÃO com apenas gateway-api existente: saída 0 (o monitor continua operacional nesse estado)" || bad "h4: $(cat "$OUT/h4.log")"
ga apply > "$OUT/h5.log" 2>&1 && grep -q 'conta gateway-pw: criada' "$OUT/h5.log" && ga status > /dev/null 2>&1 && ok "apply recria gateway-pw reaproveitando o segredo existente (senha redefinida a partir do arquivo)" || bad "recriação: $(tail -3 "$OUT/h5.log")"

# ------------------------------------------------------------------------------------------------------------ I. TLS
log "I — transporte seguro: LDAPS nativo (6360) + proxy TLS (Caddy) para o GraphQL"
tls_phase() { # caso instalar-ca descrição
  start_lldap "$1" || { bad "LLDAP não subiu com o certificado $1"; return; }
  start_caddy
  dotnet_tests 'FullyQualifiedName~TlsTests' "$4" "$2" > "$OUT/i-tls-$4.log" 2>&1 || true
  if ! grep -qE 'Failed: +[1-9]' "$OUT/i-tls-$4.log" && grep -qE 'Passed: +5$' "$OUT/i-tls-$4.log"; then ok "TLS fase '$4': $3 ($(grep -E 'Passed:' "$OUT/i-tls-$4.log" | tr -s ' ') testes)"; else bad "TLS fase '$4'"; grep -E "^\s+Failed |Error Message" -A4 "$OUT/i-tls-$4.log" | head -24; fi
}
tls_phase valid 1 "certificado válido: handshake, cadeia, nome, bind e Password Modify por LDAPS; GraphQL por HTTPS; alias fora do SAN recusado; StartTLS não suportado" valid
tls_phase expired 1 "certificado EXPIRADO recusado (nada gravado)" expired
tls_phase wrongname 1 "certificado de outro nome recusado (nada gravado)" wrongname
tls_phase cnfallback 1 "LIMITAÇÃO medida: SAN diferente mas CN igual ao nome usado é ACEITO pela libldap (use certificado cujo CN e SAN sejam o nome do servidor)" cnfallback
tls_phase valid 0 "CA NÃO confiável: LDAPS e HTTPS recusados" noca
start_lldap valid; start_caddy

# ------------------------------------------------------------------------------------------------------------ J. revert
log "J — revert"
SECRETS_FOR_SCAN=$(rootsh "cat $API_F; echo; cat $PW_F; echo; cat /srv/secrets/authelia/LDAP_PASSWORD; echo")
ga revert > "$OUT/j1.log" 2>&1 && grep -q 'PLANO (nada alterado)' "$OUT/j1.log" && ga status > /dev/null 2>&1 && ok "revert sem --yes só mostra o plano (nada removido)" || bad "revert plano"
ga revert --yes > "$OUT/j2.log" 2>&1 && ok "revert --yes executado" || bad "revert: $(tail -3 "$OUT/j2.log")"
[ -z "$(user_ids | tr ',' '\n' | grep -E '^gateway-(api|pw)$')" ] && [ "$(rootsh 'ls /srv/secrets')" = "authelia" ] && ok "contas e segredos removidos; secrets/authelia preservado" || bad "revert incompleto"
[ "$(groups_of authelia)|$(rootsh 'sha256sum /srv/secrets/authelia/LDAP_PASSWORD | cut -d" " -f1')" = "$AUTH_FP0" ] && ok "authelia continua idêntica ao baseline após o revert" || bad "authelia mudou no revert"

# ------------------------------------------------------------------------------------------------------------ K. varredura
log "K — varredura de segredos e ambiente real"
docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK" /state/passwords.txt > "$OUT/k-passwords.txt" 2>/dev/null || : > "$OUT/k-passwords.txt"
{ printf '%s\n' "$SECRETS_FOR_SCAN"; cat "$OUT/k-passwords.txt"; printf '%s\n%s\n%s\n' "$LLDAP_ADMIN_PW" "$ALICE_PW" "$CLIENT_SECRET"; } | grep -v '^$' | sort -u > "$OUT/k-secrets.txt"
docker logs "$ID-lldap" > "$OUT/lldap.log" 2>&1 || true; docker logs "$ID-caddy" > "$OUT/caddy.log" 2>&1 || true; docker logs "$ID-authelia" > "$OUT/authelia.log" 2>&1 || true
docker inspect "$ID-lldap" "$ID-caddy" "$ID-authelia" > "$OUT/inspect.json" 2>&1 || true
LEAKS=0
while IFS= read -r s; do
  [ -n "$s" ] || continue
  for f in "$OUT"/*.log "$OUT/inspect.json" "$OUT/auth.yml"; do
    [ "$f" = "$OUT/k-secrets.txt" ] && continue
    if grep -qF -- "$s" "$f" 2> /dev/null; then LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo encontrado em $(basename "$f")"; fi
  done
done < "$OUT/k-secrets.txt"
NSEC=$(wc -l < "$OUT/k-secrets.txt")
if [ "$LEAKS" -eq 0 ] && [ "$NSEC" -gt 5 ]; then ok "$NSEC segredos/senhas geradas: nenhum em logs de scripts, testes, LLDAP, Caddy, Authelia nem em docker inspect"; else bad "vazamentos: $LEAKS (segredos varridos: $NSEC)"; fi
if docker ps -a --format '{{.Names}}' | grep -q '^accessgateway-'; then log "(há contêineres accessgateway-* nesta máquina; nenhum foi referenciado pelo laboratório)"; fi
if [ -z "$(git -C "$ROOTDIR" status --porcelain -- scripts/lldap-service-account.sh scripts/lldap-service-group.sh scripts/authelia-backend.sh scripts/lib authelia compose.yml compose.lldap.yml caddy lldap)" ]; then ok "scripts de produção, Authelia, Caddy, Compose e LLDAP do repositório: NENHUMA alteração"; else bad "arquivos de produção alterados"; fi
grep -q 'GREEN_LLDAP="\?accessgateway-lldap' "$OUT/gateway-accounts.log" && bad "o script apontou para o LLDAP de produção" || ok "todas as execuções usaram o LLDAP do laboratório ($ID-lldap)"

log "RESULTADO GERAL: $PASS PASS, $FAIL FAIL"
[ "$FAIL" = 0 ]
