#!/usr/bin/env bash
# Onde o Authelia da Green guarda as sessões: memória <-> Redis (T10.2).
# NÃO executar em produção sem autorização explícita; sem --apply nada é alterado (só verifica e mostra o plano).
#
#   session-store.sh status
#   session-store.sh to-redis  [--apply]
#   session-store.sh to-memory [--apply]     volta
#
# O que muda é só GATEWAY_SESSION_STORE no arquivo de ambiente (a versão anterior fica em backups/session-store-<data>/).
# Só o Authelia é recriado; as sessões abertas se encerram nos dois sentidos. Qualquer falha no to-redis reverte sozinha.
# Variáveis (testes): GATEWAY_ROOT, GATEWAY_APP_DIR, GATEWAY_ENV_FILE, GREEN_AUTHELIA, GREEN_LLDAP, GREEN_REDIS,
#                     GATEWAY_COMPOSE_TEST_OVERRIDE, GATEWAY_COMPOSE_PROJECT, ALLOW_NON_ROOT=1.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"

USAGE="uso: session-store.sh status | to-redis [--apply] | to-memory [--apply]"
ACTION=${1:-} APPLY=0
case "$ACTION" in status|to-redis|to-memory) shift ;; *) die "$USAGE" ;; esac
for a in "$@"; do case "$a" in --apply) APPLY=1 ;; *) die "$USAGE" ;; esac; done
[ "${ALLOW_NON_ROOT:-}" = 1 ] || require_root
load_env
umask 077

WAIT_TIMEOUT="${GATEWAY_WAIT_TIMEOUT:-120}"
PASSWORD_FILE="$GATEWAY_ROOT/secrets/authelia/REDIS_PASSWORD"
EVIDENCE="$GATEWAY_ROOT/backups/session-store-$(date +%Y%m%dT%H%M%S)"

authelia_store() { # onde o container em execução guarda as sessões
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$GREEN_AUTHELIA" 2> /dev/null | grep -q '^AUTHELIA_SESSION_REDIS_HOST=' && echo redis || echo memory
}

switch_to() { # memory|redis — em subshell porque compose_green pode chamar die
  set_env_value GATEWAY_SESSION_STORE "$1"
  ( compose_green up -d --wait --wait-timeout "$WAIT_TIMEOUT" authelia ) || return 1
  [ "$(health_status "$GREEN_AUTHELIA")" = healthy ] && [ "$(authelia_store)" = "$1" ] || { warn "Authelia: $(health_status "$GREEN_AUTHELIA"), sessões em $(authelia_store)"; return 1; }
  if container_running "$GREEN_CADDY" && [ -z "${GATEWAY_COMPOSE_TEST_OVERRIDE:-}" ]; then
    [ "$(https_code auth.home.doublesilva.com /api/health "$(green_https_port)")" = 200 ] || { warn "auth /api/health não respondeu 200 pelo Caddy"; return 1; }
    log "[OK] auth /api/health 200 pelo Caddy (TLS verificado)"
  fi
  log "[OK] Authelia healthy, sessões em $1"
}

remove_redis() {
  if container_exists "$GREEN_REDIS"; then docker rm -f "$GREEN_REDIS" > /dev/null; log "[OK] container do Redis removido (a senha fica em REDIS_PASSWORD)"; fi
}

back_to_memory() { switch_to memory && remove_redis; }

preconditions() { # destino
  [ "$(session_store)" != "$1" ] || die "as sessões já estão configuradas em $1 (nada a fazer)"
  [ "$(health_status "$GREEN_AUTHELIA")" = healthy ] || [ "$1" = memory ] || die "o Authelia atual não está healthy: corrija antes de trocar"
}

save_state() {
  mkdir -p "$EVIDENCE"
  cp -p "$GATEWAY_ENV_FILE" "$EVIDENCE/accessgateway.env.before"
  log "ambiente anterior guardado em $EVIDENCE"
}

do_to_redis() {
  preconditions redis
  [ -f "$GATEWAY_APP_DIR/compose.redis.yml" ] || die "release sem compose.redis.yml"
  if [ "$APPLY" -ne 1 ]; then
    log "PLANO (nada foi alterado). Com --apply: criaria REDIS_PASSWORD se faltar; baixaria a imagem; GATEWAY_SESSION_STORE=redis; subiria o Redis e recriaria só o Authelia (sessões abertas se encerram); reverteria sozinho em caso de falha."
    return 0
  fi
  if [ ! -s "$PASSWORD_FILE" ]; then
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$PASSWORD_FILE"
    chmod 600 "$PASSWORD_FILE"
    log "REDIS_PASSWORD gerado (valor não exibido)"
  fi
  # A imagem é baixada antes da troca: um download lento não pode deixar o login fora do ar.
  GATEWAY_SESSION_STORE=redis compose_green pull --policy missing redis > /dev/null 2>&1 || die "não foi possível baixar a imagem do Redis: nada foi alterado"
  # O Redis sobe e fica saudável ANTES da troca: se ele não funcionar, o Authelia em uso nem é tocado.
  if ! ( export GATEWAY_SESSION_STORE=redis; compose_green up -d --wait --wait-timeout "$WAIT_TIMEOUT" redis ); then
    remove_redis
    die "o Redis não ficou saudável: o Authelia não foi tocado e as sessões continuam em memória"
  fi
  log "[OK] Redis saudável"
  save_state
  if switch_to redis; then
    log "CONCLUÍDO: sessões no Redis. Falta validar à mão: entrar no portal e em um aplicativo."
  else
    warn "FALHA depois da troca: voltando às sessões em memória"
    back_to_memory || die "REVERSÃO FALHOU — intervenção manual: restaure $EVIDENCE/accessgateway.env.before e recrie o Authelia"
    die "a troca falhou e foi revertida (Authelia healthy, sessões em memória). Registro: $EVIDENCE"
  fi
}

do_to_memory() {
  preconditions memory
  if [ "$APPLY" -ne 1 ]; then
    log "PLANO (nada foi alterado). Com --apply: GATEWAY_SESSION_STORE=memory; recriaria só o Authelia (sessões abertas se encerram); removeria o container do Redis."
    return 0
  fi
  save_state
  back_to_memory || die "VOLTA FALHOU — intervenção manual; ambiente anterior em $EVIDENCE"
  log "CONCLUÍDO: sessões na memória do Authelia"
}

case "$ACTION" in
  status)
    log "configurado (accessgateway.env): $(session_store)"
    log "Authelia: $(health_status "$GREEN_AUTHELIA" || echo ausente), sessões em $(authelia_store)"
    log "Redis: $(health_status "$GREEN_REDIS" || echo ausente)"
    ;;
  to-redis) do_to_redis ;;
  to-memory) do_to_memory ;;
esac
