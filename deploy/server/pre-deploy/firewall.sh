#!/usr/bin/env bash
# T09.10.6 — Libera, e SOMENTE isso, o acesso dos futuros contêineres API/BFF (rede accessgateway_app) ao gateway HTTPS para falar com o Authelia:
#   ufw allow from <sub-rede REAL de accessgateway_app> to <IP do gateway> port 443 proto tcp
# Nada é publicado na LAN/internet; nenhuma outra regra é criada. Valida com um contêiner temporário na mesma rede (DNS + TCP + cadeia TLS + nome + OIDC), sem iniciar API/BFF.
#   firewall.sh --check      diagnostica (sub-rede, ufw, DOCKER-USER, DNS) e prova o bloqueio atual; NÃO altera nada
#   firewall.sh --apply      cria a regra (idempotente), prova a conectividade e REVERTE sozinho se a prova falhar
#   firewall.sh --rollback   remove a regra
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
MODE=${1:---check}
case "$MODE" in --check | --apply | --rollback) ;; *) echo "uso: firewall.sh --check | --apply | --rollback" >&2; exit 2 ;; esac
need_root
NET=accessgateway_app; AUTH_HOST=auth.home.doublesilva.com; ISSUER=https://$AUTH_HOST; CA=/etc/accessgateway/app/tls/gateway-ca.pem
COMMENT='accessgateway-app -> gateway 443 (T09.10.6)'

SUBNET=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$NET" 2> /dev/null || true)
[[ "$SUBNET" =~ ^172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.0/16$ ]] && ok "rede $NET: sub-rede efetiva $SUBNET (bridge privada)" || { bad "sub-rede de $NET inesperada ('$SUBNET')"; finish firewall; }
GW_IP=$(getent ahostsv4 "$AUTH_HOST" | awk '{print $1; exit}')
[[ "$GW_IP" =~ ^(192\.168|10)\. ]] && ip -4 -o addr show | grep -q " $GW_IP/" && ok "$AUTH_HOST resolve para $GW_IP, que é endereço LOCAL deste servidor (o Caddy, em rede do host, atende aqui)" || { bad "$AUTH_HOST -> '$GW_IP' não é um IP local privado"; finish firewall; }
ufw status | head -n 1 | grep -q 'Status: active' && ok "ufw ativo" || { bad "ufw inativo: nada a ajustar por aqui"; finish firewall; }
say "regras ufw atuais que mencionam 443 ou sub-redes Docker (para conferência):"
ufw status numbered | grep -E '443|172\.' | sed 's/^/         /' || true
say "DOCKER-USER (política de isolamento entre bridges e LAN):"
iptables -S DOCKER-USER 2> /dev/null | sed 's/^/         /' || true
RULE_RE="${SUBNET//./\\.}.*${GW_IP//./\\.}.*443"
has_rule() { ufw status | grep -qE "$RULE_RE"; }
# nenhum destino do tráfego DNS/resolução depende do contêiner: o teste usa o resolvedor do próprio contêiner
probe() {
  docker run --rm --network "$NET" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 64m \
    -v "$HERE/tls-probe.py:/probe.py:ro" -v "$CA:/ca.pem:ro" "$PYTHON_IMAGE" python /probe.py "$AUTH_HOST" 443 /ca.pem "$ISSUER" 2>&1
}
LISTEN_BEFORE=$(ss -ltnH | awk '{print $4}' | sort -u | md5sum | cut -c1-12)

if [ "$MODE" = --rollback ]; then
  if has_rule; then ufw --force delete allow from "$SUBNET" to "$GW_IP" port 443 proto tcp > /dev/null && ok "regra removida" || bad "falha ao remover a regra"; else ok "a regra não existe (nada a remover)"; fi
  finish firewall
fi

if has_rule; then ok "regra já existe: $SUBNET -> $GW_IP:443/tcp"; else
  out=$(probe || true)
  if grep -q '^FALHA' <<< "$out"; then ok "bloqueio atual comprovado (estado anterior): ${out##*FALHA: }"; else say "a sonda já passa sem a regra (liberação existente por outro meio):"; say "$out"; fi
fi
[ "$MODE" = --apply ] || { say "CHECK concluído: nada foi alterado. --apply cria UMA regra: allow from $SUBNET to $GW_IP port 443 proto tcp."; finish firewall; }

RULES_BEFORE=$(ufw status numbered | grep -c '^\[')
if ! has_rule; then ufw allow from "$SUBNET" to "$GW_IP" port 443 proto tcp comment "$COMMENT" > /dev/null && ok "regra criada: allow from $SUBNET to $GW_IP port 443 proto tcp"; fi
out=$(probe || true)
if grep -q '^FALHA' <<< "$out"; then
  bad "a conectividade NÃO foi restabelecida: ${out##*FALHA: }"
  ufw --force delete allow from "$SUBNET" to "$GW_IP" port 443 proto tcp > /dev/null && say "regra REVERTIDA automaticamente (nada permaneceu alterado)"
  finish firewall
fi
sed 's/^/         /' <<< "$out"
ok "contêiner temporário em $NET: DNS, TCP 443, cadeia TLS e nome verificados com gateway-ca.pem; metadados OIDC conferem"
RULES_AFTER=$(ufw status numbered | grep -c '^\[')
[ $((RULES_AFTER - RULES_BEFORE)) -le 1 ] && ok "no máximo UMA regra acrescentada ($RULES_BEFORE -> $RULES_AFTER)" || bad "mais de uma regra acrescentada"
[ "$(ss -ltnH | awk '{print $4}' | sort -u | md5sum | cut -c1-12)" = "$LISTEN_BEFORE" ] && ok "nenhuma porta nova em escuta no servidor" || bad "portas em escuta mudaram"
[ "$(docker ps -a --format '{{.Names}}' | grep -cE 'accessgateway-(api|bff)|worker')" = 0 ] && ok "API/BFF/worker não iniciados" || bad "serviço de aplicação presente"
say "Reverter: sudo bash $0 --rollback"
finish firewall
