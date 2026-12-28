#!/usr/bin/env bash
# T09.10.7 — Ativação CONTROLADA do roteamento https://gateway.home.doublesilva.com no Caddy de produção, usando o mecanismo já homologado da casa
# (scripts/caddy-reload.sh: validação dentro do contêiner, comparação com a configuração em execução — só o host novo pode mudar —, reload gracioso SEM reiniciar o Caddy,
# configuração anterior salva para reversão). Só depois que API e BFF estiverem saudáveis e o login OIDC iniciar (post-deploy-check.sh).
#   activate-route.sh --check      valida o candidato contra a configuração real num contêiner isolado e confere os pré-requisitos; NÃO altera nada
#   activate-route.sh --apply      instala o site, confere, recarrega, valida (rota + demais serviços) e REVERTE sozinho se algo falhar
#   activate-route.sh --rollback   remove o site e recarrega (volta ao estado anterior)
# Pré-requisito: post-deploy-check.sh --baseline executado ANTES do Deploy (para provar que os demais serviços não mudaram).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
MODE=${1:---check}
case "$MODE" in --check | --apply | --rollback) ;; *) echo "uso: activate-route.sh --check | --apply | --rollback" >&2; exit 2 ;; esac
need_root
APP=/srv/accessgateway/app; SRC=/etc/accessgateway/app/caddy/accessgateway-app.caddy; DST=$APP/caddy/sites/accessgateway-app.caddy
RELOAD=$APP/scripts/caddy-reload.sh; CHECKER="$HERE/../check-caddy-candidate.sh"
[ -s "$SRC" ] && ok "site preparado presente: $SRC" || { bad "site preparado ausente (rode prepare-app-config.sh)"; finish route; }
HOSTN=$(grep -m1 -E '^[A-Za-z0-9.-]+ \{' "$SRC" | cut -d' ' -f1)
say "host: $HOSTN"
reload() { bash "$RELOAD" "$@" --expect-host "$HOSTN"; }

if [ "$MODE" = --rollback ]; then
  [ -f "$DST" ] || { ok "o site não está instalado (nada a remover)"; finish route; }
  rm -f "$DST" && ok "site removido de $DST"
  reload --apply && ok "Caddy recarregado sem o site" || bad "reload falhou (reinstale a release anterior do Caddy)"
  finish route-rollback
fi

[ ! -e "$DST" ] || [ "$(sha "$DST")" = "$(sha "$SRC")" ] && ok "destino livre ou idêntico" || { bad "já existe um site DIFERENTE em $DST"; finish route; }
[ -x "$CHECKER" ] || [ -f "$CHECKER" ] || { bad "check-caddy-candidate.sh ausente"; finish route; }
bash "$CHECKER" "$APP/caddy" "$SRC" > /tmp/.agw-caddy.$$ 2>&1 && ok "candidato validado contra a configuração real (rotas existentes inalteradas; só o host novo)" || { bad "candidato inválido"; sed 's/^/   /' /tmp/.agw-caddy.$$ | tail -n 5; }
rm -f /tmp/.agw-caddy.$$
[ -s "${AGW_PD_BASELINE:-/root/accessgateway-baseline.txt}" ] && ok "baseline dos demais serviços presente" || bad "baseline ausente: rode post-deploy-check.sh --baseline (antes do Deploy)"
bash "$HERE/post-deploy-check.sh" --verify app oidc > /tmp/.agw-pd.$$ 2>&1 && ok "pré-requisito: API/BFF saudáveis e login OIDC iniciando" || { bad "pré-requisito falhou (post-deploy-check app oidc)"; grep FALHA /tmp/.agw-pd.$$ | head -n 4; }
rm -f /tmp/.agw-pd.$$
[ "$FAIL" = 0 ] || finish route
[ "$MODE" = --apply ] || { say "CHECK concluído: nada foi alterado. --apply instala o site e recarrega o Caddy (sem reiniciá-lo)."; finish route; }

install -m 644 -o root -g root "$SRC" "$DST" && ok "site instalado: $DST"
back() { rm -f "$DST"; }
if ! reload --check > /tmp/.agw-rc.$$ 2>&1; then bad "caddy-reload --check recusou"; tail -n 6 /tmp/.agw-rc.$$ | sed 's/^/   /'; back; rm -f /tmp/.agw-rc.$$; finish route; fi
ok "caddy-reload --check: Caddyfile instalado válido; diferença para o que roda = somente o host $HOSTN"
if ! reload --apply > /tmp/.agw-rc.$$ 2>&1; then bad "caddy-reload --apply falhou"; tail -n 6 /tmp/.agw-rc.$$ | sed 's/^/   /'; SAVED=$(sed -n 's/.*salva em //p' /tmp/.agw-rc.$$ | head -n 1); back; [ -z "$SAVED" ] || bash "$RELOAD" --revert "$SAVED" || true; rm -f /tmp/.agw-rc.$$; finish route; fi
SAVED=$(sed -n 's/.*salva em //p' /tmp/.agw-rc.$$ | head -n 1); rm -f /tmp/.agw-rc.$$
ok "Caddy recarregado sem reiniciar; configuração anterior salva em ${SAVED:-?}"
if bash "$HERE/post-deploy-check.sh" --verify route others > /tmp/.agw-pd.$$ 2>&1; then ok "rota pública e demais serviços validados (post-deploy-check route others)"; else
  bad "validação pós-ativação falhou: REVERTENDO"; grep FALHA /tmp/.agw-pd.$$ | head -n 6
  back; [ -z "$SAVED" ] || bash "$RELOAD" --revert "$SAVED" && say "configuração anterior do Caddy restaurada"
fi
rm -f /tmp/.agw-pd.$$
say "Desfazer depois: sudo bash $0 --rollback"
finish route
