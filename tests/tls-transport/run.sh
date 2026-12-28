#!/usr/bin/env bash
# T09.4.6 — Homologação do transporte TLS entre o cliente AccessGateway.Lldap e o LLDAP 0.6.3, em laboratório DESCARTÁVEL:
# LDAPS nativo (6360) para senha/bind, GraphQL por HTTPS num Caddy RESTRITO que roda no mesmo namespace de rede do LLDAP
# (o salto proxy→LLDAP é loopback: nunca passa pela rede), CA de laboratório, cliente .NET 10 na imagem ASP.NET (sem SDK).
#   1 TLS válido na imagem com libldap2     2 captura de pacotes: nenhuma credencial trafega em claro
#   3 nome fora do SAN                       4 certificado expirado          5 nome errado (CN e SAN)    6 CA errada (rogue)
#   7 cliente sem a CA                       8 cliente confia só na CA errada 9 limitação CN×SAN
#   10 renovação de certificado              11 imagem ASP.NET SEM libldap2   12 HttpClient com × sem cookies
#   13 proxy restrito (rotas, método, corpo)  14 verificação de validade       15 varredura de segredos / produção intacta
# Nada acessa o servidor; scripts de produção só são EXECUTADOS (provisionamento das contas) num Linux root.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
ID="agtls-$$"
ROOTDIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOTDIR/.tmp/t09.4.6"
# shellcheck source=../lldap-spike/lib.sh
. "$ROOTDIR/tests/lldap-spike/lib.sh"
# shellcheck source=../../scripts/lib/images.sh
. "$ROOTDIR/scripts/lib/images.sh"
SDK=$SDK_IMAGE
ASPNET=mcr.microsoft.com/dotnet/aspnet:10.0
CURL_IMAGE=curlimages/curl:8.10.1
BASE=dc=example,dc=test
PASS=0
FAIL=0
mkdir -p "$OUT"; rm -f "$OUT"/*.log; : > "$OUT/run.log"
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() {
  [ -z "${KEEP_LAB:-}" ] || return 0
  docker rm -f "$ID-cap" "$ID-caddy" "$ID-lldap" > /dev/null 2>&1 || true
  docker network rm "$ID" > /dev/null 2>&1 || true
  for v in root lldapsec data certs live work state cap cdy; do docker volume rm "$ID-$v" > /dev/null 2>&1 || true; done
  docker image rm "$ID-runner" "$ID-aspnet-ldap" "$ID-tcpdump" > /dev/null 2>&1 || true
}
trap cleanup EXIT

log "build: sonda TLS publicada para a imagem ASP.NET"
for v in root lldapsec data certs live work state cap cdy; do docker volume create "$ID-$v" > /dev/null; done
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$ID-work:/w" "$SDK" sh -c '
  cd /repo && tar cf - --exclude=bin --exclude=obj src/AccessGateway.Lldap tests/AccessGateway.Lldap.TlsProbe | tar xf - -C /w &&
  cd /w && dotnet publish tests/AccessGateway.Lldap.TlsProbe -c Release -o /w/out --nologo -v quiet -warnaserror' > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
printf 'FROM docker:cli\nRUN apk add --no-cache bash coreutils > /dev/null\n' | docker build -q -t "$ID-runner" - > /dev/null
printf 'FROM alpine:latest\nRUN apk add --no-cache tcpdump > /dev/null\n' | docker build -q -t "$ID-tcpdump" - > /dev/null
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libldap2 && rm -rf /var/lib/apt/lists/*\n' "$ASPNET" | docker build -q -t "$ID-aspnet-ldap" - > /dev/null
docker network create --internal --subnet 172.29.46.0/24 "$ID" > /dev/null
LAB_IP=172.29.46.10

log "material TLS de laboratório (CA, CA errada 'rogue', certificados)"
docker run --rm -e LAB_IP="$LAB_IP" -v "$ID-certs:/certs" -v "$HOST_REPO/tests/gateway-accounts:/g:ro" "$SDK" sh /g/gen-certs.sh /certs

lab_secrets
{ printf %s "$LLDAP_ADMIN_PW"; } | docker run --rm -i -v "$ID-lldapsec:/s" --entrypoint sh "$SDK" -c '
  cat > /s/ADMIN_PASSWORD; printf %s "'"$LLDAP_JWT"'" > /s/JWT_SECRET; printf %s "'"$LLDAP_SEED"'" > /s/KEY_SEED; chmod 444 /s/*'
docker run --rm -v "$ID-data:/data" -v "$ID-state:/state" -v "$ID-cap:/cap" --entrypoint sh "$SDK" -c 'chmod 777 /data /state /cap'
printf 'GATEWAY_MODE=lab\n' | docker run --rm -i -v "$ID-root:/srv" --entrypoint sh "$SDK" -c 'cat > /srv/accessgateway.env; mkdir -p /srv/secrets/authelia'

live() { # caso-ldaps caso-caddy → copia para os diretórios "vivos" (o que a produção teria em secrets/lldap/tls e na configuração do proxy)
  docker run --rm -v "$ID-certs:/certs:ro" -v "$ID-live:/live" --entrypoint sh "$SDK" -c "
    mkdir -p /live/ldaps /live/caddy && cp /certs/$1/cert.pem /certs/$1/key.pem /live/ldaps/ && cp /certs/$2/cert.pem /certs/$2/key.pem /live/caddy/ && chmod -R a+rX /live"
}
start_lldap() {
  docker rm -f "$ID-caddy" "$ID-lldap" > /dev/null 2>&1 || true
  docker run -d --name "$ID-lldap" --network "$ID" --ip "$LAB_IP" --network-alias lldap --network-alias lldap-gql --network-alias lldap-bad \
    --health-cmd "/app/lldap healthcheck" --health-interval 3s --health-retries 20 --health-start-period 3s \
    -v "$ID-data:/data" -v "$ID-lldapsec:/secrets:ro" -v "$ID-live:/live:ro" \
    -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD \
    -e LLDAP_LDAP_BASE_DN="$BASE" -e LLDAP_LDAPS_OPTIONS__ENABLED=true -e LLDAP_LDAPS_OPTIONS__PORT=6360 \
    -e LLDAP_LDAPS_OPTIONS__CERT_FILE=/live/ldaps/cert.pem -e LLDAP_LDAPS_OPTIONS__KEY_FILE=/live/ldaps/key.pem "$LLDAP_IMAGE" > /dev/null
  for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-lldap")" = healthy ] && return 0; sleep 2; done
  docker logs "$ID-lldap" 2>&1 | tail -10; return 1
}
start_caddy() { # Caddy RESTRITO, no namespace de rede do LLDAP: o upstream é 127.0.0.1 (nada de texto claro na rede)
  docker rm -f "$ID-caddy" > /dev/null 2>&1 || true
  printf '{\n\tauto_https off\n\tadmin unix//tmp/caddy-admin.sock\n}\n:443 {\n\ttls /live/caddy/cert.pem /live/caddy/key.pem\n\trequest_body {\n\t\tmax_size 64KB\n\t}\n\t@allowed {\n\t\tmethod POST\n\t\tpath /auth/simple/login /api/graphql\n\t}\n\thandle @allowed {\n\t\treverse_proxy 127.0.0.1:17170\n\t}\n\thandle {\n\t\trespond "forbidden" 403\n\t}\n}\n' \
    | docker run --rm -i -v "$ID-cdy:/cd" --entrypoint sh "$SDK" -c 'cat > /cd/Caddyfile'
  docker run -d --name "$ID-caddy" --network "container:$ID-lldap" -v "$ID-cdy:/cd:ro" -v "$ID-live:/live:ro" "$CADDY_IMAGE" caddy run --config /cd/Caddyfile > /dev/null
  sleep 2
}
stack() { live "$1" "${2:-$1}"; start_lldap && start_caddy; }

agql() { # consulta JSON pela entrada padrão; filtro jq
  docker exec -i -e F="${1:-.}" "$ID-lldap" sh -c '
    Q=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql | jq -r "$F"'
}
gq() { printf '{"query":"%s"}' "$1" | agql "${2:-.}"; }
script() { local s=$1; shift
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOST_REPO:/repo:ro" -v "$ID-root:/srv" -e GATEWAY_ROOT=/srv -e GREEN_LLDAP="$ID-lldap" \
    -e LLDAP_BASE_DN="$BASE" -e LLDAP_SERVICE_MAIL_DOMAIN=example.test "$ID-runner" bash "/repo/scripts/$s" "$@" 2>&1; }

log "LLDAP (LDAPS) + Caddy restrito; contas técnicas pelo provisionamento REAL"
stack valid || { bad "stack"; exit 1; }
script lldap-service-account.sh apply > "$OUT/p1.log" && script lldap-service-group.sh apply > "$OUT/p2.log" && script lldap-gateway-accounts.sh apply > "$OUT/p3.log" && ok "contas authelia, gateway-api e gateway-pw provisionadas pelos scripts reais" || { bad "provisionamento"; exit 1; }
gq 'mutation{createUser(user:{id:\"alvo\",email:\"alvo@example.test\",displayName:\"Alvo\"}){id}}' > /dev/null
API_PW=$(docker run --rm -v "$ID-root:/srv:ro" --entrypoint cat "$SDK" /srv/secrets/gateway-api/LLDAP_ADMIN_PASSWORD)
PW_PW=$(docker run --rm -v "$ID-root:/srv:ro" --entrypoint cat "$SDK" /srv/secrets/gateway-pw/LDAP_PASSWORD)

CA_ENV=(-e LDAPTLS_CACERT=/certs/ca.pem -e SSL_CERT_FILE=/certs/ca.pem)
client() { # imagem modo [-e VAR=...]...   (a confiança vem de CA_ENV, salvo override em CENV)
  local img=$1 mode=$2; shift 2
  docker run --rm --network "$ID" -v "$ID-work:/w:ro" -v "$ID-root:/srv:ro" -v "$ID-certs:/certs:ro" -v "$ID-state:/state" \
    -e TARGET_USER=alvo "${CENV[@]}" "$@" "$img" dotnet /w/out/AccessGateway.Lldap.TlsProbe.dll "$mode" 2>&1
}
CENV=("${CA_ENV[@]}")
get() { sed -n "s/^$2=//p" "$1" | tail -1; }
expect() { # arquivo chave valor-esperado descrição
  [ "$(get "$1" "$2")" = "$3" ] && ok "$4" || bad "$4 (obtido '$(get "$1" "$2")', esperado '$3')"
}
all_refused() { # arquivo descrição: tudo recusado, nada enviado
  [ "$(get "$1" HTTPS_LIST)" = "Unavailable/NotApplicable" ] && [ "$(get "$1" HTTPS_WRITE)" = "Unavailable/NotApplied" ] \
    && [ "$(get "$1" LDAPS_SETPW)" = "Unavailable/NotApplied" ] && ok "$2" || bad "$2: $(grep -E '^(HTTPS|LDAPS)_' "$1" | tr '\n' ' ')"
}

# ---------------------------------------------------------------------------------------------------------------- 1 e 2
log "1/2 — TLS válido na imagem ASP.NET com libldap2 + captura de pacotes"
docker run -d --name "$ID-cap" --network "container:$ID-lldap" --cap-add NET_RAW --cap-add NET_ADMIN -v "$ID-cap:/cap" "$ID-tcpdump" \
  sh -c 'tcpdump -i eth0 -n -U -w /cap/eth0.pcap 2> /dev/null & tcpdump -i lo -n -U -w /cap/lo.pcap 2> /dev/null & wait' > /dev/null
sleep 2
client "$ID-aspnet-ldap" tls > "$OUT/t1.log" || true
sleep 1; docker stop -t 3 "$ID-cap" > /dev/null; docker rm "$ID-cap" > /dev/null
for k in HTTPS_LIST HTTPS_WRITE LDAPS_SETPW LDAPS_VERIFY; do expect "$OUT/t1.log" $k OK "TLS válido: $k = OK"; done
scan() { # arquivo-pcap segredo → quantidade de ocorrências
  printf %s "$2" | docker run --rm -i -v "$ID-cap:/cap:ro" --entrypoint sh alpine:latest -c 'read -r S; grep -c -a -F -- "$S" /cap/'"$1"' || true'
}
T_PW=$(docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK" /state/passwords.txt | tail -1)
SIZE=$(docker run --rm -v "$ID-cap:/cap:ro" --entrypoint sh alpine:latest -c 'stat -c %s /cap/eth0.pcap /cap/lo.pcap' | tr '\n' ' ')
log "capturas (bytes eth0 lo): $SIZE"
hits=0; for s in "$API_PW" "$PW_PW" "$T_PW"; do hits=$((hits + $(scan eth0.pcap "$s"))); done
[ "$hits" = 0 ] && [ "${SIZE%% *}" -gt 5000 ] && ok "captura em eth0 (LDAPS + HTTPS, ${SIZE%% *} bytes): NENHUMA senha em claro (gateway-api, gateway-pw, nova senha do usuário)" || bad "senha visível em eth0 (ocorrências: $hits, bytes: $SIZE)"
lohits=$(scan lo.pcap "$API_PW")
[ "$lohits" -ge 1 ] && ok "o salto proxy→LLDAP existe só em LOOPBACK (lo): a senha do gateway-api aparece lá, nunca na interface de rede" || bad "controle do loopback: $lohits"
# controle positivo: texto claro na rede É visto pela captura
docker run -d --name "$ID-cap" --network "container:$ID-lldap" --cap-add NET_RAW --cap-add NET_ADMIN -v "$ID-cap:/cap" "$ID-tcpdump" sh -c 'tcpdump -i eth0 -n -U -w /cap/plain.pcap 2> /dev/null' > /dev/null
sleep 2
docker run --rm --network "$ID" -v "$ID-root:/srv:ro" python:3.12-slim python -I -c '
import json, urllib.request
pw = open("/srv/secrets/gateway-api/LLDAP_ADMIN_PASSWORD").read().strip()
r = urllib.request.Request("http://lldap:17170/auth/simple/login", json.dumps({"username": "gateway-api", "password": pw}).encode(), {"Content-Type": "application/json"})
print(urllib.request.urlopen(r).status)' > /dev/null
sleep 1; docker stop -t 3 "$ID-cap" > /dev/null; docker rm "$ID-cap" > /dev/null
[ "$(scan plain.pcap "$API_PW")" -ge 1 ] && ok "controle positivo: o MESMO login em HTTP puro (17170) aparece em claro na captura — a captura enxerga texto claro" || bad "controle positivo da captura"
[ -z "$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$ID-lldap" | grep -o 'HostPort' || true)" ] && ok "nenhuma porta do LLDAP/Caddy publicada no host" || bad "porta publicada"

# ---------------------------------------------------------------------------------------------------------------- 3..9
log "3 — nome fora do SAN"
client "$ID-aspnet-ldap" tls -e LLDAPS_HOST=lldap-bad -e HTTPS_URL=https://lldap-bad/ > "$OUT/t3.log" || true
all_refused "$OUT/t3.log" "nome fora do SAN (lldap-bad): LDAPS e HTTPS recusados, nada enviado"
log "4 — certificado EXPIRADO no LDAPS"
stack expired valid
client "$ID-aspnet-ldap" tls > "$OUT/t4.log" || true
expect "$OUT/t4.log" HTTPS_WRITE OK "HTTPS segue válido (proxy com certificado bom)"
expect "$OUT/t4.log" LDAPS_SETPW "Unavailable/NotApplied" "LDAPS com certificado expirado: Password Modify RECUSADO, nada enviado"
log "5 — certificado com CN e SAN de outro nome"
stack wrongname valid
client "$ID-aspnet-ldap" tls > "$OUT/t5.log" || true
expect "$OUT/t5.log" LDAPS_SETPW "Unavailable/NotApplied" "LDAPS com certificado de outro nome: RECUSADO"
log "6 — certificado com os nomes certos assinado por OUTRA CA (rogue)"
stack rogue rogue
client "$ID-aspnet-ldap" tls > "$OUT/t6.log" || true
all_refused "$OUT/t6.log" "CA não confiável (rogue) no LDAPS e no HTTPS: tudo recusado"
log "7 — cliente SEM a CA"
stack valid
CENV=(); client "$ID-aspnet-ldap" tls > "$OUT/t7.log" || true; CENV=("${CA_ENV[@]}")
all_refused "$OUT/t7.log" "cliente sem a CA (sem LDAPTLS_CACERT/SSL_CERT_FILE): LDAPS e HTTPS recusados"
log "8 — cliente que confia SÓ na CA errada"
CENV=(-e LDAPTLS_CACERT=/certs/rogue-ca.pem -e SSL_CERT_FILE=/certs/rogue-ca.pem); client "$ID-aspnet-ldap" tls > "$OUT/t8.log" || true; CENV=("${CA_ENV[@]}")
all_refused "$OUT/t8.log" "confiança apenas na CA errada: certificado da CA do laboratório recusado"
log "9 — SAN não confere, CN confere (a limitação da T09.4.6): agora RECUSADO"
stack cnfallback valid
client "$ID-aspnet-ldap" tls > "$OUT/t9.log" || true
expect "$OUT/t9.log" LDAPS_SETPW "Unavailable/NotApplied" "SAN errado + CN igual ao nome usado: RECUSADO (a política SAN-only da biblioteca)"
expect "$OUT/t9.log" HTTPS_WRITE OK "HTTPS (proxy com certificado bom) segue OK"
client "$ID-aspnet-ldap" tls -e LDAPTLS_REQSAN=never > "$OUT/t9b.log" || true
expect "$OUT/t9b.log" LDAPS_SETPW "Unavailable/NotApplied" "mesmo com LDAPTLS_REQSAN=never no ambiente, a biblioteca mantém o SAN obrigatório (não dá para afrouxar por variável)"
log "9b — SAN correto, CN diferente: ACEITO"
stack sanonly valid
client "$ID-aspnet-ldap" tls > "$OUT/t9c.log" || true
for k in LDAPS_SETPW LDAPS_VERIFY; do expect "$OUT/t9c.log" $k OK "SAN correto + CN diferente: $k = OK"; done
log "9c — conexão por ENDEREÇO IP (SAN iPAddress)"
stack ip valid
client "$ID-aspnet-ldap" tls -e LLDAPS_HOST="$LAB_IP" > "$OUT/t9d.log" || true
for k in LDAPS_SETPW LDAPS_VERIFY; do expect "$OUT/t9d.log" $k OK "certificado com SAN IP e conexão por IP: $k = OK"; done
stack valid valid
client "$ID-aspnet-ldap" tls -e LLDAPS_HOST="$LAB_IP" > "$OUT/t9e.log" || true
expect "$OUT/t9e.log" LDAPS_SETPW "Unavailable/NotApplied" "conexão por IP com certificado que só tem SAN DNS: RECUSADO"

# ---------------------------------------------------------------------------------------------------------------- 10
log "10 — renovação do certificado (chave nova, mesma CA), sem mexer no cliente"
stack valid
fp() { docker run --rm --network "$ID" "$SDK" sh -c "echo | openssl s_client -connect $1 -servername ${1%%:*} 2>/dev/null | openssl x509 -noout -fingerprint -sha256"; }
F1=$(fp lldap:6360); H1=$(fp lldap-gql:443)
client "$ID-aspnet-ldap" tls > "$OUT/t10a.log" || true
live valid2 valid2
docker exec "$ID-caddy" caddy reload --force --config /cd/Caddyfile --address unix//tmp/caddy-admin.sock > "$OUT/t10-reload.log" 2>&1 || true
H2=$(fp lldap-gql:443)
[ "$H1" != "$H2" ] && ok "proxy: 'caddy reload' troca o certificado HTTPS sem derrubar o contêiner" || bad "caddy reload não trocou o certificado: $(tail -2 "$OUT/t10-reload.log")"
docker restart "$ID-lldap" > /dev/null; for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$ID-lldap")" = healthy ] && break; sleep 2; done
start_caddy
F2=$(fp lldap:6360)
[ -n "$F1" ] && [ "$F1" != "$F2" ] && ok "LDAPS: o LLDAP só carrega o certificado novo ao REINICIAR (impressão digital trocada depois do restart)" || bad "LDAPS não trocou o certificado"
client "$ID-aspnet-ldap" tls > "$OUT/t10b.log" || true
for k in HTTPS_LIST HTTPS_WRITE LDAPS_SETPW LDAPS_VERIFY; do expect "$OUT/t10b.log" $k OK "após a renovação, sem reiniciar o cliente: $k = OK"; done

# ---------------------------------------------------------------------------------------------------------------- 11..13
log "11 — imagem ASP.NET SEM libldap2"
client "$ASPNET" tls > "$OUT/t11.log" || true
expect "$OUT/t11.log" HTTPS_WRITE OK "sem libldap2 o HTTPS (GraphQL) funciona normalmente"
expect "$OUT/t11.log" LDAPS_SETPW InvalidOperationException "sem libldap2 o LDAPS falha com erro de implantação (InvalidOperationException), não 'indisponível'"
log "12 — HttpClient com × sem cookies (Bearer inválido)"
client "$ID-aspnet-ldap" cookies > "$OUT/t12.log" || true
S_LIB=$(get "$OUT/t12.log" COOKIES_LIB_STATUSES); S_DEF=$(get "$OUT/t12.log" COOKIES_DEFAULT_STATUSES)
[ "$(get "$OUT/t12.log" COOKIES_LIB_RESULT)" = OK ] && grep -q 401 <<< "$S_LIB" && ok "LldapHttp (sem cookies): o Bearer inválido recebe 401 e a biblioteca reautentica ($S_LIB)" || bad "cookies LIB: $S_LIB"
! grep -q 401 <<< "$S_DEF" && ok "HttpClient padrão (COM cookies): o Bearer inválido é aceito pelo cookie, sem 401 ($S_DEF) — por isso LldapHttp é obrigatório" || bad "cookies DEFAULT: $S_DEF"
log "13 — proxy restrito"
code() { docker run --rm --network "$ID" -v "$ID-certs:/certs:ro" "$CURL_IMAGE" -s -o /dev/null -w '%{http_code}' --cacert /certs/ca.pem "$@"; }
[ "$(code -X POST -H 'Content-Type: application/json' -d '{"username":"x","password":"y"}' https://lldap-gql/auth/simple/login)" = 401 ] && ok "POST /auth/simple/login é encaminhado ao LLDAP (credencial errada → 401 do próprio LLDAP)" || bad "login encaminhado"
[ "$(code -X POST -H 'Content-Type: application/json' -d '{"query":"{apiVersion}"}' https://lldap-gql/api/graphql)" = 401 ] && ok "POST /api/graphql é encaminhado (sem token → 401 do LLDAP)" || bad "graphql encaminhado"
for r in "GET /" "GET /health" "GET /api/graphql" "POST /auth/refresh" "GET /auth/simple/login" "POST /auth/reset/step1/x" "GET /static/main.js" "POST /api/graphql/../x"; do
  [ "$(code -X "${r%% *}" "https://lldap-gql${r#* }")" = 403 ] && ok "proxy bloqueia $r (403)" || bad "proxy NÃO bloqueou $r"
done
BIG=$(head -c 100000 /dev/zero | tr ' ' 'a' | docker run --rm -i --network "$ID" -v "$ID-certs:/certs:ro" "$CURL_IMAGE" -s -o /dev/null -w '%{http_code}' --cacert /certs/ca.pem -X POST -H 'Content-Type: application/json' --data-binary @- https://lldap-gql/api/graphql || true)
{ [ "$BIG" = 413 ] || [ "$BIG" = 502 ]; } && ok "corpo acima de 64 KB REJEITADO pelo proxy (HTTP $BIG; o Caddy 2.11 responde 502 ao estourar max_size no reverse_proxy)" || bad "limite de corpo: código $BIG"
[ "$(docker run --rm --network "$ID" "$CURL_IMAGE" -s -o /dev/null -w '%{http_code}' -m 4 http://lldap-gql/ || true)" = 000 ] && ok "sem escuta HTTP (porta 80) no proxy" || bad "porta 80 respondeu"

# ---------------------------------------------------------------------------------------------------------------- 14
log "14 — verificação de validade dos certificados (procedimento de monitoramento)"
chk() { docker run --rm -v "$ID-certs:/certs:ro" "$SDK" openssl x509 -checkend "$2" -noout -in "/certs/$1/cert.pem" > /dev/null 2>&1; }
chk valid 3600 && ok "openssl x509 -checkend: certificado válido não expira na próxima hora" || bad "checkend valid"
chk valid 172800 && bad "checkend deveria acusar expiração em 2 dias" || ok "openssl x509 -checkend acusa a expiração futura (certificado de 1 dia, janela de 2 dias)"
chk expired 1 && bad "checkend aceitou certificado expirado" || ok "openssl x509 -checkend acusa certificado expirado"

# ---------------------------------------------------------------------------------------------------------------- 15
log "15 — segredos e produção intacta"
docker logs "$ID-lldap" > "$OUT/lldap.log" 2>&1 || true; docker logs "$ID-caddy" > "$OUT/caddy.log" 2>&1 || true
docker inspect "$ID-lldap" "$ID-caddy" > "$OUT/inspect.json" 2>&1 || true
docker run --rm -v "$ID-state:/state:ro" --entrypoint cat "$SDK" /state/passwords.txt > "$OUT/k-pw.txt" 2> /dev/null || : > "$OUT/k-pw.txt"
{ printf '%s\n%s\n%s\n' "$API_PW" "$PW_PW" "$LLDAP_ADMIN_PW"; cat "$OUT/k-pw.txt"; } | grep -v '^$' | sort -u > "$OUT/k-secrets.txt"
LEAKS=0
while IFS= read -r s; do
  for f in "$OUT"/t*.log "$OUT"/p*.log "$OUT/lldap.log" "$OUT/caddy.log" "$OUT/inspect.json"; do grep -qF -- "$s" "$f" 2> /dev/null && { LEAKS=$((LEAKS + 1)); echo "[FAIL] segredo em $(basename "$f")"; }; done
done < "$OUT/k-secrets.txt"
[ "$LEAKS" = 0 ] && [ "$(wc -l < "$OUT/k-secrets.txt")" -gt 4 ] && ok "$(wc -l < "$OUT/k-secrets.txt") segredos: nenhum nos logs da sonda, do LLDAP, do Caddy, dos scripts nem no docker inspect" || bad "vazamentos: $LEAKS"
[ -z "$(git -C "$ROOTDIR" status --porcelain -- scripts/lldap-service-account.sh scripts/lldap-service-group.sh scripts/lldap-gateway-accounts.sh scripts/authelia-backend.sh scripts/lib authelia compose.yml compose.lldap.yml caddy lldap src)" ] && ok "scripts de produção, Authelia, Caddy, Compose, LLDAP e a biblioteca: NENHUMA alteração no repositório" || bad "arquivos de produção/biblioteca alterados"
log "RESULTADO GERAL: $PASS PASS, $FAIL FAIL"
[ "$FAIL" = 0 ]
