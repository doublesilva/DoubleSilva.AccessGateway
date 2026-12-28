#!/usr/bin/env bash
# Verificações do transporte TLS do LLDAP (T09.4.8). Somente leitura; nada é criado, alterado, reiniciado nem enviado ao LLDAP.
#
#   lldap-tls-check.sh files              artefatos do repositório: Caddyfile restrito, overlay do Compose, Dockerfile da API, modelo do certificado
#   lldap-tls-check.sh certs [DIR]        par certificado/chave + CA (padrão: $GATEWAY_ROOT/secrets/lldap/tls): par, SAN, cadeia, validade, modos
#   lldap-tls-check.sh live               contêineres em execução: namespace de rede compartilhado, nenhuma porta publicada, rootfs ro, sem capacidades
#   lldap-tls-check.sh tls                handshake REAL no LDAPS e no proxy: cadeia + nome (SAN) + recusa de nome errado (openssl s_client)
#
# Saída: linhas [OK] / [FALTA]; sai 1 se houver qualquer [FALTA]. Variáveis: GATEWAY_ROOT, TLS_DIR, CA_FILE, LLDAP_CONTAINER, PROXY_CONTAINER,
# TLS_CONNECT_HOST (endereço para conectar, quando o nome interno não resolve no host; o nome verificado continua sendo o do certificado).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
# shellcheck source=../infra/lldap-tls/tls.conf
. "$REPO/infra/lldap-tls/tls.conf"
GATEWAY_ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
TLS_DIR="${TLS_DIR:-$GATEWAY_ROOT/secrets/lldap/tls}"
CA_FILE="${CA_FILE:-$TLS_DIR/ca.pem}"
LLDAP_CONTAINER="${LLDAP_CONTAINER:-accessgateway-lldap}"
PROXY_CONTAINER="${PROXY_CONTAINER:-accessgateway-lldap-tls-proxy}"
bad=0
ok() { printf '[OK] %s\n' "$1"; }
no() { printf '[FALTA] %s\n' "$1"; bad=1; }
chk() { local d=$1; shift; if "$@" > /dev/null 2>&1; then ok "$d"; else no "$d"; fi; }
have() { command -v "$1" > /dev/null 2>&1; }

mode_files() {
  local cf="$REPO/infra/lldap-tls/Caddyfile" ov="$REPO/compose.lldap-tls.yml" df="$REPO/infra/lldap-tls/Dockerfile.api-runtime" ext="$REPO/infra/lldap-tls/server-cert.ext"
  echo "== Caddyfile ($cf)"
  chk "somente POST em /auth/simple/login e /api/graphql" bash -c "grep -qx '		method POST' '$cf' && grep -qx '		path /auth/simple/login /api/graphql' '$cf'"
  chk "demais rotas e métodos: respond 403" grep -q 'respond "forbidden" 403' "$cf"
  chk "limite de corpo 64KB" grep -q 'max_size 64KB' "$cf"
  chk "upstream único em loopback 127.0.0.1:17170" bash -c "[ \"\$(grep -c reverse_proxy '$cf')\" = 1 ] && grep -q 'reverse_proxy 127.0.0.1:17170' '$cf'"
  chk "TLS por arquivos de /tls; auto_https desligado" bash -c "grep -q 'tls /tls/cert.pem /tls/key.pem' '$cf' && grep -q 'auto_https off' '$cf'"
  chk "porta de escuta 8443 (sem privilégio); nenhuma porta 80/443" bash -c "grep -q '^:8443 {' '$cf' && ! grep -qE '^:(80|443)\b|http://' '$cf'"
  chk "sem access log" bash -c "! grep -qE '^\s*log\b' '$cf'"
  echo "== overlay ($ov)"
  chk "nenhuma porta publicada (sem 'ports:')" bash -c "! grep -qE '^\s*ports:' '$ov'"
  chk "proxy no namespace de rede do LLDAP (loopback)" grep -q 'network_mode: "service:lldap"' "$ov"
  chk "proxy: rootfs somente leitura, cap_drop ALL (+ só NET_BIND_SERVICE), no-new-privileges, uid 1000" bash -c "grep -qE '^    read_only: true' '$ov' && grep -q 'cap_drop: \[ALL\]' '$ov' && grep -q 'cap_add: \[NET_BIND_SERVICE\]' '$ov' && grep -q 'no-new-privileges:true' '$ov' && grep -q 'user: \"1000:1000\"' '$ov'"
  chk "LDAPS na 6360 com certificado em /secrets/tls (mount já somente leitura)" bash -c "grep -q 'LLDAP_LDAPS_OPTIONS__PORT: \"6360\"' '$ov' && grep -q 'LLDAP_LDAPS_OPTIONS__CERT_FILE: /secrets/tls/cert.pem' '$ov'"
  chk "a porta LDAP 3890 do Authelia e a 17170 não são tocadas (fora de comentários)" bash -c "! grep -v '^[[:space:]]*#' '$ov' | grep -qE '3890|17170|LLDAP_LDAP_PORT|LLDAP_HTTP_PORT'"
  chk "imagem do proxy fixada por digest (a mesma do Caddy da Green)" bash -c "grep -q 'image: caddy@sha256:14a9c00d4e83' '$ov'"
  if have docker && docker compose version > /dev/null 2>&1; then
    local j; j=$(mktemp); trap 'rm -f "$j"' RETURN
    if (cd "$REPO" && docker compose --env-file env/prep.env.example -f compose.yml -f compose.lldap-tls.yml --profile lldap --profile lldap-tls config --format json > "$j" 2> /dev/null); then
      chk "docker compose config: renderiza com os perfis lldap + lldap-tls" true
      chk "docker compose config: nenhum serviço com porta publicada; mounts do proxy somente leitura; LDAPS ligado" python3 - "$j" << 'PY'
import json, sys
c = json.load(open(sys.argv[1]))["services"]
assert not c["lldap"].get("ports") and not c["lldap-tls-proxy"].get("ports"), "porta publicada no LLDAP/proxy"
p = c["lldap-tls-proxy"]
assert p["network_mode"] == "service:lldap", "namespace"
assert p.get("read_only") is True and p["cap_drop"] == ["ALL"] and p["cap_add"] == ["NET_BIND_SERVICE"] and p["user"] == "1000:1000"
assert all(v.get("read_only") for v in p["volumes"]), "mount gravável no proxy"
l = c["lldap"]
assert l["environment"]["LLDAP_LDAPS_OPTIONS__ENABLED"] == "true" and "LLDAP_LDAP_PORT" not in l["environment"]
assert all(v.get("read_only") for v in l["volumes"] if v["target"] in ("/secrets", "/config/lldap_config.toml")), "segredos/config graváveis"
PY
    else no "docker compose config falhou com o overlay"; fi
    chk "overlay sem o perfil lldap-tls: o proxy NÃO sobe (nada muda no deploy normal)" bash -c "cd '$REPO' && docker compose --env-file env/prep.env.example -f compose.yml -f compose.lldap-tls.yml --profile lldap config --services | grep -qx lldap && ! docker compose --env-file env/prep.env.example -f compose.yml -f compose.lldap-tls.yml --profile lldap config --services | grep -q proxy"
  else no "docker compose indisponível: overlay não renderizado"; fi
  echo "== imagem de execução da API ($df)"
  chk "base ASP.NET 10 fixada por digest" grep -qE '^FROM mcr.microsoft.com/dotnet/aspnet@sha256:[0-9a-f]{64}' "$df"
  chk "instala libldap2 sem recomendados" bash -c "grep -q 'libldap2' '$df' && grep -q -- '--no-install-recommends' '$df'"
  chk "LDAPTLS_CACERT e SSL_CERT_FILE apontam para o arquivo da CA" bash -c "grep -q 'LDAPTLS_CACERT=/etc/accessgateway/tls/lldap-ca.pem' '$df' && grep -q 'SSL_CERT_FILE=/etc/accessgateway/tls/lldap-ca.pem' '$df'"
  chk "não desliga a verificação (sem LDAPTLS_REQCERT/REQSAN) e não roda como root" bash -c "! grep -v '^[[:space:]]*#' '$df' | grep -qE 'REQCERT|REQSAN|USER root' && grep -q '^USER app' '$df'"
  echo "== modelo do certificado ($ext)"
  chk "serverAuth, CA:FALSE e SAN com todos os nomes de TLS_NAMES ($TLS_NAMES)" bash -c "grep -q 'serverAuth' '$ext' && grep -q 'CA:FALSE' '$ext' && for n in $TLS_NAMES; do grep -q \"DNS:\$n\" '$ext' || exit 1; done"
}

cert_checks() { # diretório do par; verifica estrutura e semântica
  local d=$1 c="$1/cert.pem" k="$1/key.pem" n
  [ -s "$c" ] && [ -s "$k" ] && [ -s "$CA_FILE" ] || { no "arquivos ausentes (cert.pem, key.pem em $d; CA em $CA_FILE)"; return; }
  chk "chave privada sem senha e legível" openssl pkey -in "$k" -noout
  chk "certificado e chave formam um par" bash -c "[ \"\$(openssl x509 -in '$c' -noout -pubkey | sha256sum)\" = \"\$(openssl pkey -in '$k' -pubout | sha256sum)\" ]"
  chk "CA sem chave privada (somente certificado público)" bash -c "! grep -q 'PRIVATE KEY' '$CA_FILE' && openssl x509 -in '$CA_FILE' -noout"
  chk "certificado de folha (não é CA) com extendedKeyUsage serverAuth" bash -c "! openssl x509 -in '$c' -noout -text | grep -q 'CA:TRUE' && openssl x509 -in '$c' -noout -text | grep -q 'TLS Web Server Authentication'"
  for n in $TLS_NAMES; do
    chk "SAN contém DNS:$n" bash -c "openssl x509 -in '$c' -noout -ext subjectAltName | grep -qw 'DNS:$n'"
    chk "cadeia até a CA e nome '$n' conferem (openssl verify -verify_hostname, SAN)" openssl verify -CAfile "$CA_FILE" -purpose sslserver -verify_hostname "$n" "$c"
  done
  chk "CN é um dos nomes (CN = SAN)" bash -c "cn=\$(openssl x509 -in '$c' -noout -subject -nameopt RFC2253 | sed -n 's/.*CN=\([^,]*\).*/\1/p'); case ' $TLS_NAMES ' in *\" \$cn \"*) true ;; *) false ;; esac"
  chk "validade restante >= $TLS_MIN_DAYS dias" openssl x509 -in "$c" -noout -checkend $((TLS_MIN_DAYS * 86400))
  chk "validade emitida <= $TLS_MAX_DAYS dias" bash -c "s=\$(date -u -d \"\$(openssl x509 -in '$c' -noout -startdate | cut -d= -f2)\" +%s); e=\$(date -u -d \"\$(openssl x509 -in '$c' -noout -enddate | cut -d= -f2)\" +%s); [ \$(( (e - s) / 86400 )) -le $TLS_MAX_DAYS ]"
  # Em ensaios (ALLOW_NON_ROOT=1) o disco é um bind de Windows, sem modos reais: o modo só é exigido em Linux de verdade.
  if [ "${ALLOW_NON_ROOT:-}" = 1 ]; then ok "(ensaio: modo da chave não verificado — disco sem modos reais)"; else chk "chave sem acesso de grupo/outros (modo 400/600)" bash -c "[ \$(( 0$(stat -c %a "$k") & 077 )) -eq 0 ]"; fi
}
mode_certs() { echo "== certificados em ${1:-$TLS_DIR} (CA: $CA_FILE)"; have openssl || { no "openssl indisponível"; return; }; cert_checks "${1:-$TLS_DIR}"; }

mode_live() {
  have docker || { no "docker indisponível"; return; }
  local lid pid
  for c in "$LLDAP_CONTAINER" "$PROXY_CONTAINER"; do chk "contêiner $c em execução" bash -c "[ \"\$(docker inspect -f '{{.State.Running}}' '$c')\" = true ]"; done
  lid=$(docker inspect -f '{{.Id}}' "$LLDAP_CONTAINER" 2> /dev/null || true); pid=$(docker inspect -f '{{.Id}}' "$PROXY_CONTAINER" 2> /dev/null || true)
  [ -n "$lid" ] && [ -n "$pid" ] || { no "contêineres ausentes"; return; }
  chk "proxy no namespace de rede do LLDAP (NetworkMode container:<lldap>)" bash -c "[ \"\$(docker inspect -f '{{.HostConfig.NetworkMode}}' '$PROXY_CONTAINER')\" = \"container:$lid\" ]"
  for c in "$LLDAP_CONTAINER" "$PROXY_CONTAINER"; do
    chk "$c: nenhuma porta publicada no host" bash -c "[ \"\$(docker inspect -f '{{json .HostConfig.PortBindings}}' '$c')\" = '{}' ] || [ \"\$(docker inspect -f '{{json .HostConfig.PortBindings}}' '$c')\" = 'null' ]"
  done
  chk "proxy: rootfs somente leitura, cap_drop ALL + só NET_BIND_SERVICE, uid 1000, no-new-privileges" bash -c "[ \"\$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.CapAdd}} {{.Config.User}} {{.HostConfig.SecurityOpt}}' '$PROXY_CONTAINER' | sed 's/CAP_//')\" = 'true [ALL] [NET_BIND_SERVICE] 1000:1000 [no-new-privileges:true]' ]"
  chk "proxy: todos os mounts de bind somente leitura" bash -c "! docker inspect -f '{{range .Mounts}}{{if and (eq .Type \"bind\") .RW}}RW {{.Destination}}{{end}}{{end}}' '$PROXY_CONTAINER' | grep -q RW"
  chk "LLDAP: saudável e LDAPS ligado na ${LDAPS_PORT}" bash -c "[ \"\$(docker inspect -f '{{.State.Health.Status}}' '$LLDAP_CONTAINER')\" = healthy ] && docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' '$LLDAP_CONTAINER' | grep -qx 'LLDAP_LDAPS_OPTIONS__ENABLED=true'"
}

mode_tls() {
  have openssl || { no "openssl indisponível"; return; }
  [ -s "$CA_FILE" ] || { no "CA ausente: $CA_FILE"; return; }
  local n target port
  for port in "$LDAPS_PORT" "$PROXY_PORT"; do
    for n in $TLS_NAMES; do
      target="${TLS_CONNECT_HOST:-$n}:$port"
      chk "porta $port: handshake, cadeia e nome '$n' (SAN) válidos" bash -c "out=\$(openssl s_client -connect '$target' -servername '$n' -verify_hostname '$n' -CAfile '$CA_FILE' -verify_return_error < /dev/null 2>&1); grep -q 'Verification: OK' <<< \"\$out\" && grep -q 'Verified peername' <<< \"\$out\""
    done
    chk "porta $port: nome errado (nao-existe.invalid) é RECUSADO" bash -c "! openssl s_client -connect '${TLS_CONNECT_HOST:-${TLS_NAMES%% *}}:$port' -servername '${TLS_NAMES%% *}' -verify_hostname nao-existe.invalid -CAfile '$CA_FILE' -verify_return_error < /dev/null > /dev/null 2>&1"
  done
}

case "${1:-}" in
  files) mode_files ;;
  certs) mode_certs "${2:-}" ;;
  live) mode_live ;;
  tls) mode_tls ;;
  *) echo "uso: lldap-tls-check.sh files | certs [DIR] | live | tls" >&2; exit 2 ;;
esac
exit "$bad"
