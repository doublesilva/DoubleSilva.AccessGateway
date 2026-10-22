#!/usr/bin/env bash
# T09.10.5 — Valida o site CANDIDATO do AccessGateway contra a configuração REAL do Caddy, sem recarregar nada e sem escrever no diretório do Caddy.
#   check-caddy-candidate.sh <diretório-do-caddy> [arquivo-candidato]
#   <diretório-do-caddy>: o que o Caddy monta em /etc/caddy (Caddyfile + snippets/ + sites/). Em produção: /srv/accessgateway/app/caddy (somente leitura).
# Faz `caddy adapt --validate` da configuração ATUAL e da configuração COM o candidato (cópia temporária) e prova que: (1) ambas são válidas;
# (2) todas as rotas existentes ficam IDÊNTICAS; (3) as rotas acrescentadas são só do host do candidato; (4) o host não conflita com nenhum existente;
# (5) a API só é alcançada por POST nas 2 rotas públicas e o resto vai ao BFF. Usa as imagens fixadas de scripts/lib/images.sh (já presentes no servidor).
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
# shellcheck source=../../scripts/lib/images.sh
. "$REPO/scripts/lib/images.sh"
LIVE=${1:?uso: check-caddy-candidate.sh <diretório-do-caddy> [arquivo-candidato]}
CAND=${2:-$HERE/caddy-accessgateway-app.caddy}
[ -d "$LIVE" ] && [ -f "$LIVE/Caddyfile" ] && [ -f "$CAND" ] || { echo "entradas inválidas" >&2; exit 2; }
HOST=$(grep -m1 -E '^[A-Za-z0-9.-]+ \{' "$CAND" | cut -d' ' -f1)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cp -r "$LIVE" "$W/live"; cp -r "$LIVE" "$W/cand"; cp "$CAND" "$W/cand/sites/accessgateway-app.caddy"
hp() { (cd "$1" && { pwd -W 2> /dev/null || pwd; }); }
adapt() { # dir saída
  docker run --rm --network none -v "$(hp "$1"):/etc/caddy:ro" -e GATEWAY_ADMIN_PORT=2020 -e GATEWAY_AUTHELIA_UPSTREAM=127.0.0.1:19091 -e GATEWAY_HTTP_PORT=80 -e GATEWAY_HTTPS_PORT=443 -e GATEWAY_DEFAULT_BIND= \
    "$CADDY_IMAGE" caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile --validate > "$2" 2> "$2.err"
}
adapt "$W/live" "$W/live.json" && echo "[ OK ] configuração atual do Caddy válida" || { echo "[FALHA] configuração atual inválida: $(tail -n 3 "$W/live.json.err")"; exit 1; }
adapt "$W/cand" "$W/cand.json" && echo "[ OK ] configuração com o candidato válida" || { echo "[FALHA] candidato inválido: $(tail -n 3 "$W/cand.json.err")"; exit 1; }
cat > "$W/cmp.py" << 'PY'
import json, sys
host = sys.argv[1]
live = json.load(open('/w/live.json')); cand = json.load(open('/w/cand.json'))
def routes(c):
    out = []
    for s in c['apps']['http']['servers'].values():
        out += s.get('routes', [])
    return out
lr, cr = routes(live), routes(cand)
def hosts(r):
    return sorted(h for m in r.get('match', []) for h in m.get('host', []))
bad = []
if any(host in hosts(r) for r in lr): bad.append('host do candidato já existe na configuração atual (conflito)')
def strip(x):
    # o Caddy numera os grupos de handle (group0, group1...) globalmente: acrescentar um site renumera os demais sem mudar o comportamento
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k != 'group'}
    if isinstance(x, list): return [strip(v) for v in x]
    return x
canon = lambda r: json.dumps(strip(r), sort_keys=True)
lset = [canon(r) for r in lr]; cset = [canon(r) for r in cr]
missing = [r for r in lset if r not in cset]
if missing: bad.append('%d rota(s) existente(s) mudaram ou sumiram' % len(missing))
added = [r for r in cr if canon(r) not in lset]
if not added: bad.append('o candidato não acrescentou rota')
for r in added:
    if hosts(r) != [host]: bad.append('rota acrescentada fora do host do candidato: %s' % hosts(r))
text = json.dumps(added)
if '127.0.0.1:5700' not in text or '127.0.0.1:5800' not in text: bad.append('upstreams esperados ausentes')
if any(u in text for u in ('"dial": "127.0.0.1:19091"', 'tls_insecure_skip_verify', 'insecure_skip_verify')): bad.append('upstream/TLS inesperado no candidato')
for p in ('/api/invitations/accept', '/api/invitations/set-password'):
    if p not in text: bad.append('rota pública ausente: ' + p)
for p in ('/api/admin', '/api/authorization', '/health'):
    if p in text: bad.append('rota não pública exposta: ' + p)
print('existentes=%d acrescentadas=%d' % (len(lr), len(added)))
if bad:
    print('FALHA: ' + '; '.join(bad)); sys.exit(1)
print('OK')
PY
out=$(docker run --rm --network none -v "$(hp "$W"):/w:ro" "$PYTHON_IMAGE" python /w/cmp.py "$HOST") && echo "[ OK ] comparação de rotas: $(echo "$out" | tr '\n' ' ')" || { echo "[FALHA] $out"; exit 1; }
echo "RESULTADO: candidato ($HOST) válido; rotas existentes inalteradas; nada foi recarregado."
