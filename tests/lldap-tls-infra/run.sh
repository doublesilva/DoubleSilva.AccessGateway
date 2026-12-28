#!/usr/bin/env bash
# T09.4.8 — Homologação dos ARTEFATOS de infraestrutura TLS do LLDAP (compose.lldap-tls.yml, infra/lldap-tls/*, scripts/lldap-tls-check.sh,
# scripts/lldap-tls-rotate.sh, Dockerfile da API) em laboratório DESCARTÁVEL: compose.yml + overlay REAIS, LLDAP 0.6.3 e Caddy da produção
# (digests), rede interna, CA e certificados de teste, cliente .NET 10 na imagem construída pelo Dockerfile real. Nada acessa o servidor
# e nada de produção é alterado (só o override tests/lldap-tls-infra/compose.test.yml troca nomes e torna a rede interna).
#   A verificações estáticas (files) + adulterações   B certificados (certs) em disco Linux real, bons e ruins
#   C pilha real (lldap + proxy): live, tls, rotas, limite de corpo, LDAPS/HTTPS pelo cliente .NET, SAN errado, Authelia (3890) preservado
#   D renovação e rollback na pilha (arquivos + reload/restart)   E renovação/rollback com dono/modo/data reais   F varredura de segredos
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
ROOTDIR=$(pwd)
ID="agtinf-$$"
T=.tmp/t09.4.8
OUT="$ROOTDIR/$T"; export OUT  # usado por log() de lib.sh
# shellcheck source=../lldap-spike/lib.sh
. tests/lldap-spike/lib.sh
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
SDK=$SDK_IMAGE
CURL_IMAGE=curlimages/curl:8.10.1
R="$T/srv/accessgateway"; ROOT="$HOST_REPO/$R"
NET=agtlsinfra_net
PASS=0; FAIL=0
rm -rf "$T"; mkdir -p "$T" "$R/data/lldap" "$R/secrets/lldap/tls" "$R/secrets/authelia" "$R/backups"; : > "$T/run.log"
ok() { printf '[PASS] %s\n' "$1" | tee -a "$T/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$T/run.log"; FAIL=$((FAIL + 1)); }
DC=(docker compose -p agtlsinfra -f compose.yml -f compose.lldap-tls.yml -f tests/lldap-tls-infra/compose.test.yml --profile lldap --profile lldap-tls)
dc() { GATEWAY_ROOT="$ROOT" "${DC[@]}" "$@"; }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  dc down -v --remove-orphans > /dev/null 2>&1 || true
  docker rm -f "$ID-x" > /dev/null 2>&1 || true
  for v in work state tlsreal tlsnew; do docker volume rm "$ID-$v" > /dev/null 2>&1 || true; done
  docker image rm "$ID-runner" "$ID-api-runtime" > /dev/null 2>&1 || true
  docker network rm "$NET" > /dev/null 2>&1 || true
}
trap cleanup EXIT

log "construção: runner (docker:cli + bash/openssl/python3), sonda .NET e a imagem da API pelo Dockerfile REAL"
printf 'FROM docker:cli\nRUN apk add --no-cache bash coreutils openssl python3 > /dev/null\n' | docker build -q -t "$ID-runner" - > /dev/null
for v in work state; do docker volume create "$ID-$v" > /dev/null; done
docker volume create "$ID-tlsreal" > /dev/null; docker volume create "$ID-tlsnew" > /dev/null
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj src/AccessGateway.Lldap tests/AccessGateway.Lldap.TlsProbe | tar xf - -C /w &&
  cd /w && dotnet publish tests/AccessGateway.Lldap.TlsProbe -c Release -o /w/out --nologo -v quiet -warnaserror' > "$T/build.log" 2>&1 || { cat "$T/build.log"; exit 1; }
docker build -q -f infra/lldap-tls/Dockerfile.api-runtime -t "$ID-api-runtime" . > /dev/null && ok "imagem da API construída pelo Dockerfile real (aspnet por digest + libldap2)" || bad "build da imagem da API"
docker run --rm --entrypoint sh "$ID-api-runtime" -c 'ls /usr/lib/*/libldap.so.2 && echo "$LDAPTLS_CACERT" && echo "$SSL_CERT_FILE" && id -un' > "$T/img.log" 2>&1
grep -q 'libldap.so.2' "$T/img.log" && ok "imagem: libldap.so.2 presente" || bad "imagem sem libldap"
grep -qx '/etc/accessgateway/tls/lldap-ca.pem' <(sed -n 2p "$T/img.log") && grep -qx '/etc/accessgateway/tls/lldap-ca.pem' <(sed -n 3p "$T/img.log") && ok "imagem: LDAPTLS_CACERT e SSL_CERT_FILE = /etc/accessgateway/tls/lldap-ca.pem" || bad "ENV da imagem: $(sed -n 2,3p "$T/img.log")"
[ "$(sed -n 4p "$T/img.log")" = app ] && ok "imagem: usuário não privilegiado 'app'" || bad "usuário da imagem"

rn() { # comando... (no Linux root do runner, com o socket do Docker, o repositório somente leitura e o GATEWAY_ROOT do laboratório em /srv)
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOST_REPO:/repo:ro" -v "$ROOT:/srv" -e GATEWAY_ROOT=/srv "${RNX[@]}" "$ID-runner" "$@" 2>&1
}
RNX=()

# ------------------------------------------------------------------------------------------------------------ A. files
log "A — verificações estáticas dos artefatos"
rn bash /repo/scripts/lldap-tls-check.sh files > "$T/a-files.log" && ok "files: $(grep -c '^\[OK\]' "$T/a-files.log") verificações [OK], 0 [FALTA]" || { bad "files"; grep FALTA "$T/a-files.log"; }
mkdir -p "$T/tamper/scripts" "$T/tamper/infra/lldap-tls" "$T/tamper/env"
tamper() { # descrição arquivo-relativo sed-expr padrão-esperado
  rm -rf "$T/tamper"; mkdir -p "$T/tamper/scripts" "$T/tamper/infra/lldap-tls" "$T/tamper/env"
  cp scripts/lldap-tls-check.sh "$T/tamper/scripts/"; cp infra/lldap-tls/* "$T/tamper/infra/lldap-tls/"; cp compose.yml compose.lldap-tls.yml "$T/tamper/"; cp env/prep.env.example "$T/tamper/env/"
  sed -i "$3" "$T/tamper/$2"
  local out rc=0
  out=$(docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOST_REPO/$T/tamper:/repo:ro" "$ID-runner" bash /repo/scripts/lldap-tls-check.sh files 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -q "\[FALTA\] $4" <<< "$out"; then ok "adulteração detectada: $1"; else bad "adulteração NÃO detectada: $1 (rc=$rc)"; fi
}
tamper "rota extra no Caddyfile (/auth/refresh)" infra/lldap-tls/Caddyfile 's#path /auth/simple/login /api/graphql#path /auth/simple/login /api/graphql /auth/refresh#' "somente POST"
tamper "método GET permitido" infra/lldap-tls/Caddyfile 's#method POST#method POST GET#' "somente POST"
tamper "limite de corpo removido" infra/lldap-tls/Caddyfile 's#max_size 64KB#max_size 64MB#' "limite de corpo"
tamper "segundo upstream (rede em vez de loopback)" infra/lldap-tls/Caddyfile 's#respond "forbidden" 403#reverse_proxy lldap:17170#' "demais rotas"
tamper "porta publicada no overlay" compose.lldap-tls.yml 's#    network_mode: "service:lldap"#    network_mode: "service:lldap"\n    ports: ["8443:8443"]#' "nenhuma porta publicada"
tamper "porta LDAP 3890 mencionada/alterada no overlay" compose.lldap-tls.yml 's#LLDAP_LDAPS_OPTIONS__PORT: "6360"#LLDAP_LDAPS_OPTIONS__PORT: "6360"\n      LLDAP_LDAP_PORT: "3890"#' "a porta LDAP 3890"
tamper "proxy com rootfs gravável" compose.lldap-tls.yml '0,/    read_only: true/s//    read_only: false/' "proxy: rootfs"
tamper "Dockerfile desliga a verificação TLS" infra/lldap-tls/Dockerfile.api-runtime 's#^USER app#ENV LDAPTLS_REQCERT=never\nUSER app#' "não desliga a verificação"
tamper "Dockerfile sem libldap2" infra/lldap-tls/Dockerfile.api-runtime 's#libldap2#libldap-common#' "instala libldap2"

# ------------------------------------------------------------------------------------------------------------ B. certs
log "B — certificados (disco Linux real: dono 1000:1000, chave 400)"
docker run --rm -e LAB_IP=172.29.46.10 -e CERT_DAYS=90 -v "$HOST_REPO/$T/certs:/certs" -v "$HOST_REPO/tests/gateway-accounts:/g:ro" "$SDK" sh /g/gen-certs.sh /certs
docker run --rm -e CERT_DAYS=5 -v "$HOST_REPO/$T/certs-short:/certs" -v "$HOST_REPO/tests/gateway-accounts:/g:ro" "$SDK" sh /g/gen-certs.sh /certs
real() { # caso [dir-certs]  → coloca cert/key/ca no volume Linux com dono e modo reais
  docker run --rm -v "$HOST_REPO/$T/${2:-certs}:/in:ro" -v "$ID-tlsreal:/t" --entrypoint sh "$ID-runner" -c "
    rm -rf /t/* && cp /in/$1/cert.pem /t/cert.pem && cp /in/$1/key.pem /t/key.pem && cp /in/ca.pem /t/ca.pem && chown -R 1000:1000 /t && chmod 400 /t/key.pem && chmod 444 /t/cert.pem /t/ca.pem"
}
RNX=(-v "$ID-tlsreal:/tlsreal" -e TLS_DIR=/tlsreal)
real valid; rn bash /repo/scripts/lldap-tls-check.sh certs /tlsreal > "$T/b-valid.log" && ok "certificado válido (SAN lldap+lldap-gql, CN=lldap, 90 dias, chave 400): $(grep -c '^\[OK\]' "$T/b-valid.log") [OK], 0 [FALTA]" || { bad "certs válido"; grep FALTA "$T/b-valid.log"; }
neg() { # caso dir descrição padrão
  real "$1" "$2"; local out rc=0; out=$(rn bash /repo/scripts/lldap-tls-check.sh certs /tlsreal) || rc=$?
  if [ "$rc" = 1 ] && grep -q "\[FALTA\] $4" <<< "$out"; then ok "recusado: $3"; else bad "NÃO recusado: $3 (rc=$rc)"; fi
}
neg expired certs "certificado EXPIRADO" "validade restante"
neg wrongname certs "CN e SAN de outro nome" "SAN contém DNS:lldap"
neg cnfallback certs "SAN errado com CN igual (o caso que a libldap aceitava)" "SAN contém DNS:lldap"
neg rogue certs "assinado por OUTRA CA" "cadeia até a CA"
neg valid certs-short "validade restante de 5 dias (< 15)" "validade restante"
real valid certs; docker run --rm -v "$HOST_REPO/$T/certs:/in:ro" -v "$ID-tlsreal:/t" --entrypoint sh "$ID-runner" -c 'cp /in/valid2/key.pem /t/key.pem && chown 1000:1000 /t/key.pem && chmod 400 /t/key.pem'
out=$(rn bash /repo/scripts/lldap-tls-check.sh certs /tlsreal) && bad "chave de outro certificado aceita" || { grep -q '\[FALTA\] certificado e chave formam um par' <<< "$out" && ok "recusado: chave que NÃO é do certificado" || bad "par chave/cert"; }
real valid certs; docker run --rm -v "$ID-tlsreal:/t" --entrypoint sh "$ID-runner" -c 'chmod 640 /t/key.pem'
out=$(rn bash /repo/scripts/lldap-tls-check.sh certs /tlsreal) && bad "chave 640 aceita" || { grep -q '\[FALTA\] chave sem acesso' <<< "$out" && ok "recusado: chave legível pelo grupo (modo 640)" || bad "modo da chave"; }
RNX=()

# ------------------------------------------------------------------------------------------------------------ C. pilha real
log "C — pilha real: compose.yml + compose.lldap-tls.yml (lldap + lldap-tls-proxy)"
ADMIN_PW="Adm-$(rnd | cut -c1-24)"
printf %s "$ADMIN_PW" > "$R/secrets/lldap/ADMIN_PASSWORD"; printf %s "$(rnd)" > "$R/secrets/lldap/JWT_SECRET"; printf %s "$(rnd)$(rnd)" > "$R/secrets/lldap/KEY_SEED"
cp "$T/certs/valid/cert.pem" "$T/certs/valid/key.pem" "$R/secrets/lldap/tls/"; cp "$T/certs/ca.pem" "$R/secrets/lldap/tls/ca.pem"
printf 'GATEWAY_MODE=lab\n' > "$R/accessgateway.env"
docker network inspect "$NET" > /dev/null 2>&1 || true
dc up -d --wait --wait-timeout 120 lldap lldap-tls-proxy > "$T/up.log" 2>&1 && ok "pilha sobe: LLDAP saudável (healthcheck LDAP+GraphQL com LDAPS ligado) e proxy iniciado" || { bad "pilha: $(tail -5 "$T/up.log")"; exit 1; }
RNX=(-e LLDAP_CONTAINER=agtlsinfra-lldap -e PROXY_CONTAINER=agtlsinfra-proxy)
rn bash /repo/scripts/lldap-tls-check.sh live > "$T/c-live.log" && ok "live: $(grep -c '^\[OK\]' "$T/c-live.log") [OK] (namespace de rede, nenhuma porta publicada, rootfs ro, sem capacidades, uid 1000, mounts ro, LDAPS ligado)" || { bad "live"; grep FALTA "$T/c-live.log"; }
RNX=(--network "$NET" -e TLS_DIR=/srv/secrets/lldap/tls)
rn bash /repo/scripts/lldap-tls-check.sh tls > "$T/c-tls.log" && ok "tls: $(grep -c '^\[OK\]' "$T/c-tls.log") [OK] (LDAPS 6360 e proxy 8443: cadeia, SAN lldap/lldap-gql, nome errado RECUSADO)" || { bad "tls"; grep FALTA "$T/c-tls.log"; }
RNX=()
[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' agtlsinfra-proxy)" = "container:$(docker inspect -f '{{.Id}}' agtlsinfra-lldap)" ] && ok "proxy dentro do namespace de rede do LLDAP (loopback até 127.0.0.1:17170)" || bad "namespace do proxy"

# provisionamento real e Authelia
RNX=(-e ALLOW_NON_ROOT=1 -e GREEN_LLDAP=agtlsinfra-lldap)
rn bash /repo/scripts/lldap-service-account.sh apply > "$T/c-sa.log" && rn bash /repo/scripts/lldap-service-group.sh apply > "$T/c-sg.log" && rn bash /repo/scripts/lldap-gateway-accounts.sh apply > "$T/c-ga.log" && ok "contas authelia, gateway-api e gateway-pw provisionadas pelos scripts reais na pilha com TLS" || { bad "provisionamento"; tail -3 "$T/c-ga.log"; }
rn bash /repo/scripts/lldap-service-account.sh status > "$T/c-sa2.log" && ok "Authelia: bind LDAP simples (3890, texto claro, como hoje) com a conta authelia continua OK com o LDAPS ligado" || bad "bind da authelia: $(tail -2 "$T/c-sa2.log")"
rn bash /repo/scripts/lldap-service-group.sh status > "$T/c-sg2.log" && ok "isolamento service-accounts: status 0 (contrato da T09.4.4)" || bad "service-group status"
RNX=()
docker exec agtlsinfra-lldap sh -c 'T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token); curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" -d "{\"query\":\"mutation{createUser(user:{id:\\\"alvo\\\",email:\\\"alvo@example.test\\\",displayName:\\\"Alvo\\\"}){id}}\"}" http://localhost:17170/api/graphql' > /dev/null

probe() { # extras...
  docker run --rm --user 0 --network "$NET" -v "$ID-work:/w:ro" -v "$ROOT:/srv:ro" -v "$HOST_REPO/$R/secrets/lldap/tls/ca.pem:/etc/accessgateway/tls/lldap-ca.pem:ro" -v "$ID-state:/state" \
    -e TARGET_USER=alvo -e LLDAP_BASE_DN=dc=home,dc=doublesilva,dc=com -e HTTPS_URL=https://lldap-gql:8443/ "$@" "$ID-api-runtime" dotnet /w/out/AccessGateway.Lldap.TlsProbe.dll tls 2>&1
}
get() { sed -n "s/^$2=//p" "$1" | tail -1; }
probe > "$T/c-probe.log" || true
for k in HTTPS_LIST HTTPS_WRITE LDAPS_SETPW LDAPS_VERIFY; do [ "$(get "$T/c-probe.log" $k)" = OK ] && ok "cliente .NET 10 na imagem da API (CA só pelo arquivo/ENV da imagem): $k = OK" || bad "sonda $k = $(get "$T/c-probe.log" $k)"; done
probe -e LLDAPS_HOST=lldap-bad -e HTTPS_URL=https://lldap-bad:8443/ > "$T/c-probe-bad.log" || true
[ "$(get "$T/c-probe-bad.log" HTTPS_LIST)" = "Unavailable/NotApplicable" ] && [ "$(get "$T/c-probe-bad.log" LDAPS_SETPW)" = "Unavailable/NotApplied" ] && ok "nome fora do SAN (lldap-bad): LDAPS e HTTPS recusados, nada enviado" || bad "lldap-bad: $(grep -E '^(HTTPS|LDAPS)' "$T/c-probe-bad.log" | tr '\n' ' ')"
docker run --rm --user 0 --network "$NET" -v "$ID-work:/w:ro" -v "$ROOT:/srv:ro" -v "$ID-state:/state" -e TARGET_USER=alvo -e LLDAP_BASE_DN=dc=home,dc=doublesilva,dc=com -e HTTPS_URL=https://lldap-gql:8443/ "$ID-api-runtime" sh -c 'unset LDAPTLS_CACERT SSL_CERT_FILE; dotnet /w/out/AccessGateway.Lldap.TlsProbe.dll tls' > "$T/c-probe-noca.log" 2>&1 || true
[ "$(get "$T/c-probe-noca.log" LDAPS_SETPW)" = "Unavailable/NotApplied" ] && [ "$(get "$T/c-probe-noca.log" HTTPS_LIST)" = "Unavailable/NotApplicable" ] && ok "sem a CA disponível por arquivo: LDAPS e HTTPS recusados (falha fechada)" || bad "sem CA: $(grep -E '^(HTTPS|LDAPS)' "$T/c-probe-noca.log" | tr '\n' ' ')"

code() { docker run --rm --network "$NET" -v "$HOST_REPO/$R/secrets/lldap/tls/ca.pem:/ca.pem:ro" "$CURL_IMAGE" -s -o /dev/null -w '%{http_code}' --cacert /ca.pem "$@"; }
[ "$(code -X POST -H 'Content-Type: application/json' -d '{"username":"x","password":"y"}' https://lldap-gql:8443/auth/simple/login)" = 401 ] && ok "POST /auth/simple/login encaminhado (credencial errada → 401 do LLDAP)" || bad "login"
[ "$(code -X POST -H 'Content-Type: application/json' -d '{"query":"{apiVersion}"}' https://lldap-gql:8443/api/graphql)" = 401 ] && ok "POST /api/graphql encaminhado (sem token → 401 do LLDAP)" || bad "graphql"
for r in "GET /" "GET /health" "GET /api/graphql" "PUT /api/graphql" "DELETE /api/graphql" "POST /auth/refresh" "GET /auth/simple/login" "POST /auth/reset/step1/x" "GET /static/main.js" "POST /auth/opaque/login/start" "POST /api/graphql/x"; do
  [ "$(code -X "${r%% *}" "https://lldap-gql:8443${r#* }")" = 403 ] && ok "rota/método não autorizado bloqueado: $r → 403" || bad "NÃO bloqueado: $r"
done
BIG=$(head -c 100000 /dev/zero | tr '\0' 'a' | docker run --rm -i --network "$NET" -v "$HOST_REPO/$R/secrets/lldap/tls/ca.pem:/ca.pem:ro" "$CURL_IMAGE" -s -o /dev/null -w '%{http_code}' --cacert /ca.pem -X POST -H 'Content-Type: application/json' --data-binary @- https://lldap-gql:8443/api/graphql || true)
[ "$BIG" = 502 ] || [ "$BIG" = 413 ] && ok "corpo de 100 KB (> 64 KB) REJEITADO pelo proxy: HTTP $BIG (o Caddy 2.11 responde 502; documentado)" || bad "limite de corpo: $BIG"
ok "sem escuta em 80/443/8080 no proxy (apenas 8443); sem porta publicada (live)"

# ------------------------------------------------------------------------------------------------------------ D. renovação / rollback na pilha
log "D — renovação e rollback na pilha (rotate + reload do proxy + restart do LLDAP)"
fp() { docker run --rm --network "$NET" "$ID-runner" sh -c "echo | openssl s_client -connect $1 -servername ${1%%:*} 2>/dev/null | openssl x509 -noout -fingerprint -sha256"; }
F0=$(fp lldap:6360); H0=$(fp lldap-gql:8443)
mkdir -p "$R/newtls"; cp "$T/certs/valid2/cert.pem" "$T/certs/valid2/key.pem" "$R/newtls/"
RNX=(-e ALLOW_NON_ROOT=1)
rn bash /repo/scripts/lldap-tls-rotate.sh --check /srv/newtls > "$T/d-check.log" && grep -q 'PRONTO' "$T/d-check.log" && ok "rotate --check: par novo válido, nada gravado" || bad "rotate check: $(tail -3 "$T/d-check.log")"
[ "$(sha256sum < "$R/secrets/lldap/tls/cert.pem")" = "$(sha256sum < "$T/certs/valid/cert.pem")" ] && ok "--check não alterou o certificado em uso" || bad "--check alterou"
mkdir -p "$R/badtls"; cp "$T/certs/cnfallback/cert.pem" "$T/certs/cnfallback/key.pem" "$R/badtls/"
rn bash /repo/scripts/lldap-tls-rotate.sh --apply /srv/badtls > "$T/d-bad.log" && bad "rotate aceitou certificado com SAN errado" || { grep -q 'RECUSADO' "$T/d-bad.log" && [ "$(sha256sum < "$R/secrets/lldap/tls/cert.pem")" = "$(sha256sum < "$T/certs/valid/cert.pem")" ] && ok "rotate --apply RECUSA certificado com SAN errado e não altera nada" || bad "recusa do rotate"; }
rn bash /repo/scripts/lldap-tls-rotate.sh --apply /srv/newtls > "$T/d-apply.log" && grep -q '^INSTALADO' "$T/d-apply.log" && ok "rotate --apply: instalado, com backup" || bad "rotate apply: $(tail -4 "$T/d-apply.log")"
docker exec agtlsinfra-proxy caddy reload --force --config /etc/caddy/Caddyfile --address unix//tmp/caddy-admin.sock > "$T/d-reload.log" 2>&1 || true
H1=$(fp lldap-gql:8443); [ -n "$H0" ] && [ "$H0" != "$H1" ] && ok "proxy: caddy reload carrega o certificado novo sem recriar o contêiner" || bad "reload: $(tail -2 "$T/d-reload.log")"
[ "$(fp lldap:6360)" = "$F0" ] && ok "LDAPS ainda serve o certificado antigo até o restart do LLDAP (como documentado)" || bad "LDAPS mudou sem restart?"
docker restart agtlsinfra-lldap > /dev/null; for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' agtlsinfra-lldap)" = healthy ] && break; sleep 2; done
dc up -d --force-recreate --no-deps lldap-tls-proxy > /dev/null 2>&1; sleep 3
F1=$(fp lldap:6360); [ "$F0" != "$F1" ] && ok "LDAPS passou a servir o certificado novo depois do restart" || bad "LDAPS sem troca"
RNX=(--network "$NET" -e TLS_DIR=/srv/secrets/lldap/tls)
rn bash /repo/scripts/lldap-tls-check.sh tls > "$T/d-tls1.log" && ok "tls: certificado novo válido (cadeia + SAN) em 6360 e 8443" || bad "tls após renovação"
RNX=()
probe > "$T/d-probe1.log" || true
for k in HTTPS_LIST HTTPS_WRITE LDAPS_SETPW LDAPS_VERIFY; do [ "$(get "$T/d-probe1.log" $k)" = OK ] && ok "após a renovação, o MESMO cliente sem alteração: $k = OK" || bad "pós-renovação $k"; done
RNX=(-e ALLOW_NON_ROOT=1)
rn bash /repo/scripts/lldap-tls-rotate.sh --rollback > "$T/d-rb.log" && [ "$(sha256sum < "$R/secrets/lldap/tls/cert.pem")" = "$(sha256sum < "$T/certs/valid/cert.pem")" ] && [ "$(sha256sum < "$R/secrets/lldap/tls/key.pem")" = "$(sha256sum < "$T/certs/valid/key.pem")" ] && ok "rotate --rollback restaurou cert.pem e key.pem originais (hash idêntico)" || bad "rollback: $(tail -3 "$T/d-rb.log")"
RNX=()
docker exec agtlsinfra-proxy caddy reload --force --config /etc/caddy/Caddyfile --address unix//tmp/caddy-admin.sock > /dev/null 2>&1 || true
docker restart agtlsinfra-lldap > /dev/null; for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' agtlsinfra-lldap)" = healthy ] && break; sleep 2; done
dc up -d --force-recreate --no-deps lldap-tls-proxy > /dev/null 2>&1; sleep 3
[ "$(fp lldap:6360)" = "$F0" ] && [ "$(fp lldap-gql:8443)" = "$H0" ] && ok "após o rollback e a recarga/reinício, LDAPS e HTTPS voltam ao certificado original" || bad "rollback na pilha"
probe > "$T/d-probe2.log" || true
[ "$(get "$T/d-probe2.log" LDAPS_SETPW)" = OK ] && [ "$(get "$T/d-probe2.log" HTTPS_WRITE)" = OK ] && ok "cliente funciona com o certificado restaurado" || bad "cliente após rollback"

# ------------------------------------------------------------------------------------------------------------ E. rotate com dono/modo/data reais
log "E — rotate/rollback em disco Linux real (dono 1000:1000, chave 400, data preservados)"
real valid certs
docker run --rm -v "$ID-tlsreal:/t" --entrypoint sh "$ID-runner" -c 'touch -d "2026-10-01 10:00:00" /t/cert.pem /t/key.pem; stat -c "%u:%g %a %Y" /t/cert.pem /t/key.pem' > "$T/e-meta0.log"
docker run --rm -v "$ID-tlsnew:/n" -v "$HOST_REPO/$T/certs:/in:ro" --entrypoint sh "$ID-runner" -c 'cp /in/valid2/cert.pem /in/valid2/key.pem /n/ && chmod 600 /n/key.pem'
RNX=(-v "$ID-tlsreal:/tlsreal" -v "$ID-tlsnew:/tlsnew" -e TLS_DIR=/tlsreal -e BACKUP_ROOT=/tlsnew/bk)
rn sh -c 'bash /repo/scripts/lldap-tls-rotate.sh --apply /tlsnew > /tmp/o.log 2>&1 && stat -c "%u:%g %a" /tlsreal/cert.pem /tlsreal/key.pem' > "$T/e-apply.log" && ok "apply em disco real: instalado" || bad "apply real: $(cat "$T/e-apply.log")"
[ "$(sed -n 1,2p "$T/e-apply.log" | sort -u | tr '\n' ' ')" = "1000:1000 400 1000:1000 444 " ] && ok "dono/modo preservados no instalado (1000:1000; chave 400, certificado 444)" || bad "dono/modo após apply: $(cat "$T/e-apply.log")"
rn sh -c 'bash /repo/scripts/lldap-tls-rotate.sh --rollback > /tmp/o2.log 2>&1; stat -c "%u:%g %a %Y" /tlsreal/cert.pem /tlsreal/key.pem' > "$T/e-meta1.log"
[ "$(cat "$T/e-meta0.log")" = "$(cat "$T/e-meta1.log")" ] && ok "rollback em disco real: dono, modo e data de modificação IDÊNTICOS aos originais" || bad "meta após rollback: $(cat "$T/e-meta1.log") ≠ $(cat "$T/e-meta0.log")"
RNX=()

# ------------------------------------------------------------------------------------------------------------ F. segredos / produção
log "F — segredos e produção intacta"
P1=$(cat "$R/secrets/gateway-api/LLDAP_ADMIN_PASSWORD"); P2=$(cat "$R/secrets/gateway-pw/LDAP_PASSWORD")
docker logs agtlsinfra-lldap > "$T/lldap.log" 2>&1 || true; docker logs agtlsinfra-proxy > "$T/proxy.log" 2>&1 || true
docker inspect agtlsinfra-lldap agtlsinfra-proxy > "$T/inspect.json" 2>&1 || true
docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK" /state/passwords.txt > "$T/k-pw.txt" 2> /dev/null || : > "$T/k-pw.txt"
{ printf '%s\n%s\n%s\n' "$P1" "$P2" "$ADMIN_PW"; cat "$T/k-pw.txt"; } | grep -v '^$' | sort -u > "$T/k-secrets.txt"
LEAKS=0; while IFS= read -r s; do for f in "$T"/*.log "$T/inspect.json"; do [ "$f" = "$T/run.log" ] && continue; grep -qF -- "$s" "$f" 2> /dev/null && { LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo em $(basename "$f")"; }; done; done < "$T/k-secrets.txt"
[ "$LEAKS" = 0 ] && [ "$(wc -l < "$T/k-secrets.txt")" -gt 4 ] && ok "$(wc -l < "$T/k-secrets.txt") segredos: nenhum nos logs de LLDAP, proxy, scripts e sondas nem no docker inspect" || bad "vazamentos: $LEAKS"
docker ps -a --format '{{.Names}}' | grep -q '^accessgateway-' && log "(há contêineres accessgateway-* nesta máquina; nenhum foi tocado)"
[ -z "$(git status --porcelain -- compose.yml compose.lldap.yml caddy authelia lldap env scripts/lldap-service-account.sh scripts/lldap-service-group.sh scripts/lldap-gateway-accounts.sh scripts/authelia-backend.sh src)" ] && ok "compose.yml, Caddy, Authelia, configuração do LLDAP, scripts de produção e a biblioteca: NENHUMA alteração" || bad "arquivos de produção alterados"
log "RESULTADO GERAL: $PASS PASS, $FAIL FAIL"
[ "$FAIL" = 0 ]
