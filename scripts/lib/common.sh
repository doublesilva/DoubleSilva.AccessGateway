# shellcheck shell=bash
# Funções e constantes comuns aos scripts de servidor do AccessGateway.
# Nenhuma função imprime conteúdo de segredos: apenas nomes, permissões, fingerprints e contagens.
# shellcheck disable=SC2034  # constantes usadas por quem faz source deste arquivo

set -Eeuo pipefail

GATEWAY_ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
GATEWAY_ENV_FILE="${GATEWAY_ENV_FILE:-$GATEWAY_ROOT/accessgateway.env}"
GATEWAY_APP_DIR="${GATEWAY_APP_DIR:-$GATEWAY_ROOT/app}"

# Blue (somente leitura para todos os scripts, exceto rollback.sh --cutover, que apenas faz stop/start).
BLUE_CADDY_DIR=/opt/caddy
BLUE_CADDY_COMPOSE=/opt/caddy/compose.yml
BLUE_CADDY_PKI=/opt/caddy/data/caddy/pki/authorities/local
BLUE_AUTHELIA_DIR=/home/diego/containers/authelia
BLUE_AUTHELIA_CONFIG=$BLUE_AUTHELIA_DIR/config/configuration.yml

# Baseline coletada na T01/T02 (2026-10-10).
EXPECTED_ROOT_FP="${ACCESSGATEWAY_TEST_EXPECTED_ROOT_FP:-AD:F8:85:14:FF:96:F1:71:93:E3:84:90:8F:A4:43:42:FE:7F:62:48:53:79:32:14:44:A8:8C:B2:D9:C2:38:56}"
BLUE_CADDYFILE_SHA256=97138770033ff281944f0dfa32ba6437e97a3ff2184edf37f7bacdd9042a492a # gitleaks:allow (hash público para detectar deriva)
# R2.1: Caddyfile da Blue com o alias kuma.home fechado (infra/blue-rollback/Caddyfile), instalado pelo rollback --cutover
BLUE_ROLLBACK_CADDYFILE_SHA256=05782327499dceb9d103461b69ca4cc067ad80d495fb181a2f2be12611238700 # gitleaks:allow (hash público)
BLUE_AUTHELIA_CONFIG_SHA256="${ACCESSGATEWAY_TEST_BLUE_AUTHELIA_SHA256:-e0d721766e31663a58285916027e1ccecdc385d563e1b9a7b0fe6947c92ec16b}" # gitleaks:allow (hash público para detectar deriva)

OIDC_CLIENTS=(homeautomation-panel homeautomation-outhome jarvis-home saldo360)

# Green e cutover (T04)
GREEN_CADDY=accessgateway-caddy
GREEN_AUTHELIA="${GREEN_AUTHELIA:-accessgateway-authelia}"   # sobrescrito só nos laboratórios (T09.3.8)
GREEN_LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"            # T09.3.6: perfil "lldap" do compose
GREEN_REDIS="${GREEN_REDIS:-accessgateway-redis}"            # T10.2: compose.redis.yml
GATEWAY_LOG_DIR="${GATEWAY_LOG_DIR:-$GATEWAY_ROOT/logs}"
GATEWAY_PREP_ENV_BACKUP="$GATEWAY_ROOT/accessgateway.prep.env"
CA_PUBLIC=/etc/homeautomation/certs/caddy-local-root.crt
LAN_IP=192.168.0.162
TAILSCALE_IP=100.115.190.21
TEST_USER_NAMES=(green-teste green-admin-teste)
# Smoke do servidor (home-smoke-test). Sem falhas toleradas desde a T06.3: as 3 falhas do baseline T01 foram corrigidas
# na T06.2 e as 2 do container "caddy" na T06.1. Aprovado só com saída 0, nenhum [FAIL] e ao menos um [PASS].
SMOKE_CMD=${SMOKE_CMD:-/usr/local/sbin/home-smoke-test}

# Porta HTTPS publicada pelo Caddy da Green (vazio se não estiver em execução)
green_https_port() { docker inspect "$GREEN_CADDY" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sed -n 's/^GATEWAY_HTTPS_PORT=//p'; }

# Estado do gateway de produção: blue | green | nenhum | ambos (anômalo)
production_owner() {
  local blue=0 green=0
  container_running caddy && blue=1
  container_running "$GREEN_CADDY" && [ "$(green_https_port)" = 443 ] && green=1
  case "$blue$green" in 10) echo blue ;; 01) echo green ;; 00) echo nenhum ;; *) echo ambos ;; esac
}

# Código HTTP de https://<host><caminho> num IP/porta (validação de TLS pela raiz pública)
https_code() { # host caminho [porta] [ip]
  curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$CA_PUBLIC" \
    --connect-to "$1:443:${4:-127.0.0.1}:${3:-443}" "https://$1$2" 2>/dev/null || echo 000
}

test_users_present() { local u; for u in "${TEST_USER_NAMES[@]}"; do grep -qE "^  $u:[[:space:]]*$" "$1" && return 0; done; return 1; }

smoke_run() { # executa o smoke; define SMOKE_OUT (sem cores), SMOKE_RC, SMOKE_PASS e SMOKE_FAIL
  SMOKE_RC=0
  SMOKE_OUT=$($SMOKE_CMD 2>&1) || SMOKE_RC=$?
  SMOKE_OUT=$(sed 's/\x1b\[[0-9;]*m//g' <<<"$SMOKE_OUT")
  SMOKE_PASS=$(grep -c '^\[PASS\]' <<<"$SMOKE_OUT" || true)
  SMOKE_FAIL=$(grep -c '^\[FAIL\]' <<<"$SMOKE_OUT" || true)
}
smoke_ok() { [ "$SMOKE_RC" -eq 0 ] && [ "$SMOKE_FAIL" -eq 0 ] && [ "$SMOKE_PASS" -gt 0 ]; }

log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { printf '[%s] AVISO: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] ERRO: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

require_root() { [ "$(id -u)" -eq 0 ] || die "execute como root (sudo)."; }

load_env() {
  [ -f "$GATEWAY_ENV_FILE" ] || die "arquivo de ambiente ausente: $GATEWAY_ENV_FILE"
  set -a
  # shellcheck disable=SC1090  # arquivo de ambiente do servidor, fora do repositório
  . "$GATEWAY_ENV_FILE"
  set +a
}

# Recusa qualquer configuração que ocupe portas de produção. O cutover (T04) não é executado por estes scripts.
assert_prep_mode() {
  [ "${GATEWAY_MODE:-}" = prep ] || die "GATEWAY_MODE=${GATEWAY_MODE:-<vazio>}; somente 'prep' é permitido (cutover é a T04)."
  case "${GATEWAY_HTTP_PORT:-}:${GATEWAY_HTTPS_PORT:-}:${AUTHELIA_HOST_PORT:-}:${GATEWAY_ADMIN_PORT:-}" in
    *:80:*|80:*|*:443:*|*:9091:*|*:2019) die "porta de produção no arquivo de ambiente." ;;
  esac
  [ "${GATEWAY_DEFAULT_BIND:-}" = "default_bind 127.0.0.1" ] || die "GATEWAY_DEFAULT_BIND deve ser 'default_bind 127.0.0.1' na preparação."
}

port_in_use() { ss -ltnH "sport = :$1" | grep -q .; }

cert_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }

# Confirma que o par chave/certificado corresponde, comparando a chave pública derivada (sem imprimir a chave).
key_matches_cert() {
  local cert_pub key_pub
  cert_pub=$(openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
  key_pub=$(openssl pkey -in "$2" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)
  [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ]
}

container_running() { [ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
container_exists()  { docker inspect --format '{{.State.Running}}' "$1" > /dev/null 2>&1; }
restart_policy()    { docker inspect --format '{{.HostConfig.RestartPolicy.Name}}' "$1" 2>/dev/null; }
health_status()     { docker inspect --format '{{.State.Health.Status}}' "$1" 2>/dev/null; }

# Fase da Blue depois do cutover (R2.1). Imprime:
#   standby   Authelia da Blue em execução e saudável, com restart; Caddy da Blue parado com restart=no (R0/R1)
#   r2        Authelia e Caddy da Blue parados, ambos com restart=no (R2 executada)
#   r4        containers da Blue removidos (R4)
#   inconsistente:<motivo>  qualquer outra combinação (ex.: Authelia religado fora do procedimento, parada sem a R2)
blue_phase() {
  local ae ce apol cpol
  container_exists authelia && ae=1 || ae=0
  container_exists caddy && ce=1 || ce=0
  [ "$ae$ce" = 00 ] && { echo r4; return; }
  [ "$ae$ce" = 11 ] || { echo "inconsistente:remoção parcial (authelia=$ae, caddy=$ce)"; return; }
  container_running caddy && { echo "inconsistente:Caddy da Blue em execução"; return; }
  cpol=$(restart_policy caddy)
  [ "$cpol" = no ] || { echo "inconsistente:Caddy da Blue com restart=$cpol (esperado no)"; return; }
  apol=$(restart_policy authelia)
  if container_running authelia; then
    [ "$apol" != no ] || { echo "inconsistente:Authelia da Blue em execução com restart=no (religado fora do procedimento)"; return; }
    [ "$(health_status authelia)" = healthy ] || { echo "inconsistente:Authelia da Blue em execução sem healthy ($(health_status authelia))"; return; }
    echo standby
  else
    [ "$apol" = no ] || { echo "inconsistente:Authelia da Blue parado com restart=$apol (parada fora da R2)"; return; }
    echo r2
  fi
}

# Sessão tmux/screen real na ancestralidade do processo. Não usa TMUX/STY: o sudo os remove e qualquer um pode
# defini-los. Sobe a árvore por /proc/<pid>/stat (PPID) e identifica cada processo pelo executável (/proc/<pid>/exe;
# /proc/<pid>/comm quando o exe não é legível, ex.: sudo sem CAP_SYS_PTRACE). Imprime "tmux (pid N)" e retorna 0.
multiplexer_ancestor() { # [pid]
  local pid=${1:-$$} name stat ppid hops=0
  while [ "$pid" -gt 1 ] && [ "$hops" -lt 64 ]; do
    name=$(readlink "/proc/$pid/exe" 2>/dev/null) || name=$(cat "/proc/$pid/comm" 2>/dev/null) || return 1
    name=${name##*/}
    case "$name" in tmux*|screen*|SCREEN*) echo "${name%% *} (pid $pid)"; return 0 ;; esac
    stat=$(cat "/proc/$pid/stat" 2>/dev/null) || return 1
    read -r _ ppid _ <<< "${stat##*) }"   # campos após "(comm) ": estado, PPID, ...
    pid=$ppid; hops=$((hops + 1))
  done
  return 1
}

# Estado da Blue: containers em execução e arquivos sem alteração em relação à baseline.
blue_status() {
  local rc=0
  container_running caddy    && log "Blue: container caddy em execução"    || { warn "Blue: container caddy NÃO está em execução"; rc=1; }
  container_running authelia && log "Blue: container authelia em execução" || { warn "Blue: container authelia NÃO está em execução"; rc=1; }
  case "$(sha256sum "$BLUE_CADDY_DIR/Caddyfile" | cut -d' ' -f1)" in
    "$BLUE_CADDYFILE_SHA256") log "Blue: Caddyfile igual à baseline" ;;
    "$BLUE_ROLLBACK_CADDYFILE_SHA256") log "Blue: Caddyfile de rollback (baseline com o kuma.home fechado, R2.1)" ;;
    *) warn "Blue: Caddyfile difere da baseline (deriva de configuração)"; rc=1 ;;
  esac
  [ "$(sha256sum "$BLUE_AUTHELIA_CONFIG" | cut -d' ' -f1)" = "$BLUE_AUTHELIA_CONFIG_SHA256" ] \
    && log "Blue: configuration.yml igual à baseline" || { warn "Blue: configuration.yml difere da baseline (deriva de configuração)"; rc=1; }
  return "$rc"
}

# Backend de usuários do Authelia da Green (T09.3.8): file (padrão) | ldap. Vem de GATEWAY_AUTH_BACKEND no arquivo de
# ambiente — lido daqui mesmo quando o script não chamou load_env, para nenhum `up` voltar o Authelia ao backend file
# por engano depois do cutover.
auth_backend() {
  local b="${GATEWAY_AUTH_BACKEND:-}"
  [ -n "$b" ] || b=$(sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$GATEWAY_ENV_FILE" 2>/dev/null | tail -1 | tr -d "\"' \r")
  case "${b:-file}" in
    file|ldap) echo "${b:-file}" ;;
    *) die "GATEWAY_AUTH_BACKEND inválido: $b (file|ldap)" ;;
  esac
}

# Onde o Authelia guarda as sessões (T10.2): memory (padrão) | redis. Lido do arquivo de ambiente pelo mesmo motivo de auth_backend.
session_store() {
  local s; s=$(env_value GATEWAY_SESSION_STORE)
  case "${s:-memory}" in
    memory|redis) echo "${s:-memory}" ;;
    *) die "GATEWAY_SESSION_STORE inválido: $s (memory|redis)" ;;
  esac
}

# Troca atômica de uma chave no arquivo de ambiente, preservando dono e modo
set_env_value() { # chave valor
  local tmp
  tmp=$(mktemp "$(dirname "$GATEWAY_ENV_FILE")/.accessgateway.env.XXXXXX")
  { grep -v "^$1=" "$GATEWAY_ENV_FILE" || true; printf '%s=%s\n' "$1" "$2"; } > "$tmp"
  chmod --reference="$GATEWAY_ENV_FILE" "$tmp"
  [ "${ALLOW_NON_ROOT:-}" = 1 ] || chown --reference="$GATEWAY_ENV_FILE" "$tmp"
  mv "$tmp" "$GATEWAY_ENV_FILE"
  export "$1=$2"   # o load_env já exportou o valor antigo
}

# Login no LLDAP de um usuário; a senha vem pela ENTRADA PADRÃO (nunca em argv, ambiente do host ou log).
lldap_login() { # usuário → 0 se aceito
  docker exec -i -e U="$1" "$GREEN_LLDAP" sh -c 'P=$(cat); jq -n --arg u "$U" --arg p "$P" "{username:\$u,password:\$p}" \
    | curl -sf -o /dev/null -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login'
}

# Pré-flight obrigatório antes de qualquer `up` com o backend LDAP (T09.3.7: um up com o LLDAP unhealthy recria o
# Authelia e o deixa PARADO). Exige: container healthy, healthcheck executado agora e a conta de serviço autenticando.
lldap_preflight() {
  local h
  h=$(docker inspect -f '{{if .State.Running}}{{if .State.Health}}{{.State.Health.Status}}{{else}}sem-healthcheck{{end}}{{else}}parado{{end}}' "$GREEN_LLDAP" 2>/dev/null || echo ausente)
  [ "$h" = healthy ] || { warn "pré-flight: $GREEN_LLDAP está '$h' (exigido: healthy)"; return 1; }
  docker exec "$GREEN_LLDAP" /app/lldap healthcheck --config-file /config/lldap_config.toml > /dev/null 2>&1 \
    || { warn "pré-flight: healthcheck do LLDAP falhou agora"; return 1; }
  [ -s "$GATEWAY_ROOT/secrets/authelia/LDAP_PASSWORD" ] || { warn "pré-flight: secrets/authelia/LDAP_PASSWORD ausente"; return 1; }
  lldap_login authelia < "$GATEWAY_ROOT/secrets/authelia/LDAP_PASSWORD" \
    || { warn "pré-flight: a conta de serviço 'authelia' não autentica no LLDAP"; return 1; }
  log "pré-flight do LLDAP: healthy, healthcheck ok, conta de serviço autentica"
}

# SMTP do Authelia (T10.1): com GATEWAY_SMTP_ADDRESS e sem o arquivo da senha, o template da configuração falha e o Authelia não sobe.
env_value() { # chave do arquivo de ambiente (o valor exportado por load_env tem precedência, como no docker compose)
  [ -z "${!1:-}" ] || { printf '%s' "${!1}"; return; }
  sed -n "s/^$1=//p" "$GATEWAY_ENV_FILE" 2>/dev/null | tail -1 | tr -d "\"' \r"
}
smtp_preflight() {
  [ -n "$(env_value GATEWAY_SMTP_ADDRESS)" ] || return 0
  [ -n "$(env_value GATEWAY_SMTP_USERNAME)" ] && [ -n "$(env_value GATEWAY_SMTP_SENDER)" ] || { warn "pré-flight: SMTP sem GATEWAY_SMTP_USERNAME ou GATEWAY_SMTP_SENDER"; return 1; }
  [ -s "$GATEWAY_ROOT/secrets/authelia/SMTP_PASSWORD" ] || { warn "pré-flight: secrets/authelia/SMTP_PASSWORD ausente"; return 1; }
}

# Sessões em Redis (T10.2): sem o arquivo da senha, ou com o Redis unhealthy, um `up` deixaria o Authelia parado. Redis parado ou
# ausente não impede: o próprio `up` o inicia antes do Authelia.
redis_preflight() {
  [ -s "$GATEWAY_ROOT/secrets/authelia/REDIS_PASSWORD" ] || { warn "pré-flight: secrets/authelia/REDIS_PASSWORD ausente"; return 1; }
  if container_running "$GREEN_REDIS" && [ "$(health_status "$GREEN_REDIS")" = unhealthy ]; then warn "pré-flight: $GREEN_REDIS está unhealthy"; return 1; fi
}

# Compose da Green. Com o backend ldap: + compose.lldap.yml e o perfil lldap, e pré-flight antes de todo `up`.
# GATEWAY_COMPOSE_TEST_OVERRIDE: override de isolamento, SÓ nos laboratórios.
# Um `up` que não recria o Authelia dispensa o pré-flight: `--no-deps` citando o caddy e NÃO citando authelia/lldap
# (ex.: green-caddy-recreate.sh). Qualquer outro `up`, inclusive sem nome de serviço, passa pelo pré-flight.
up_touches_authelia() {
  # (nomes sem "caddy"/"root" soltos: o shellcheck lê `NAME=caddy-root.crt` de outros scripts como aritmética)
  local arg no_deps=0 names_gateway_proxy=0 names_auth_or_directory=0
  for arg in "$@"; do
    case "$arg" in
      --no-deps) no_deps=1 ;;
      caddy) names_gateway_proxy=1 ;;
      authelia|lldap|redis) names_auth_or_directory=1 ;;
    esac
  done
  [ "$no_deps" = 1 ] && [ "$names_gateway_proxy" = 1 ] && [ "$names_auth_or_directory" = 0 ] && return 1
  return 0
}

compose_green() {
  local files=(-f "$GATEWAY_APP_DIR/compose.yml") flags=() proj=()
  if [ "${1:-}" = up ] && up_touches_authelia "$@"; then
    smtp_preflight || die "pré-flight do SMTP falhou: nada foi recriado (o Authelia ficaria parado; T10.1)"
  fi
  if [ "$(auth_backend)" = ldap ]; then
    files+=(-f "$GATEWAY_APP_DIR/compose.lldap.yml")
    flags=(--profile lldap)
    if [ "${1:-}" = up ] && up_touches_authelia "$@"; then
      lldap_preflight || die "pré-flight do LLDAP falhou: nada foi recriado (o Authelia ficaria parado; T09.3.7)"
    fi
  fi
  if [ "$(session_store)" = redis ]; then
    files+=(-f "$GATEWAY_APP_DIR/compose.redis.yml")
    if [ "${1:-}" = up ] && up_touches_authelia "$@"; then
      redis_preflight || die "pré-flight do Redis falhou: nada foi recriado (o Authelia ficaria parado; T10.2)"
    fi
  fi
  # Só nos laboratórios: override de isolamento e projeto próprio (nunca definidos em produção).
  [ -z "${GATEWAY_COMPOSE_TEST_OVERRIDE:-}" ] || files+=(-f "$GATEWAY_COMPOSE_TEST_OVERRIDE")
  [ -z "${GATEWAY_COMPOSE_PROJECT:-}" ] || proj=(-p "$GATEWAY_COMPOSE_PROJECT")
  docker compose "${proj[@]}" --env-file "$GATEWAY_ENV_FILE" --project-directory "$GATEWAY_APP_DIR" "${files[@]}" "${flags[@]}" "$@"
}

# Compose só do LLDAP (perfil lldap), independente do backend do Authelia: iniciar ou parar o LLDAP nunca recria o
# Authelia (sem depends_on do LLDAP para o Authelia no compose.yml).
compose_lldap() {
  local files=(-f "$GATEWAY_APP_DIR/compose.yml") proj=()
  [ -z "${GATEWAY_COMPOSE_TEST_OVERRIDE:-}" ] || files+=(-f "$GATEWAY_COMPOSE_TEST_OVERRIDE")
  [ -z "${GATEWAY_COMPOSE_PROJECT:-}" ] || proj=(-p "$GATEWAY_COMPOSE_PROJECT")
  docker compose "${proj[@]}" --env-file "$GATEWAY_ENV_FILE" --project-directory "$GATEWAY_APP_DIR" "${files[@]}" --profile lldap "$@"
}
