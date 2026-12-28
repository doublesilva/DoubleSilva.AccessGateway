#!/usr/bin/env bash
# T09.3.9a.8.1 — Roteamento do push do Uptime Kuma no Caddy, isolado: Caddy REAL (imagem de produção) com os blocos
# kuma.home e kuma.home.doublesilva.com copiados SEM alteração de caddy/sites/*.caddy + snippet (authelia).
# Upstreams falsos no mesmo namespace de rede: "Kuma" (127.0.0.1:3001; 200 {"ok":true} só para o token válido, 404
# {"ok":false} para os demais, registra TODA requisição recebida) e "Authelia" (127.0.0.1:9091; sem sessão → 302 ao portal).
# Prova: o push válido chega ao Kuma sem redirecionamento só pelo alias kuma.home; o host com SSO devolve 302 (o Kuma não
# recebe nada); nenhuma outra rota do alias alcança o Kuma; o envio do verificador (mesmos parâmetros do curl) exige 200 ok:true.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HR=$(pwd -W 2> /dev/null || pwd)
T=.tmp/caddy-kuma-push
ID=agkumapush
CADDY_IMAGE=$(sed -n 's/^ *image: \(caddy@sha256:[0-9a-f]*\).*/\1/p' compose.yml | head -1)
GOOD=TokenValidoDeTeste01
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
cleanup() { docker rm -f "$ID-caddy" "$ID-up" > /dev/null 2>&1 || true; [ -n "${KEEP_TMP:-}" ] || rm -rf "$T"; }
trap cleanup EXIT
cleanup; mkdir -p "$T"

block() { # arquivo host → o bloco de site "host {" ... "}" exatamente como está no repositório
  awk -v h="$1 {" '$0 == h {p = 1} p {print} p && $0 == "}" {exit}' "$2"
}
{
  printf '{\n\tskip_install_trust\n\tadmin off\n}\n\n'
  cat caddy/snippets/authelia.caddy; echo
  block kuma.home caddy/sites/local-home.caddy; echo
  block kuma.home.doublesilva.com caddy/sites/doublesilva.caddy
} > "$T/Caddyfile"
grep -q '^kuma.home {' "$T/Caddyfile" && grep -q '^kuma.home.doublesilva.com {' "$T/Caddyfile" && ok "blocos kuma.home e kuma.home.doublesilva.com extraídos do repositório sem alteração" || { bad "extração dos blocos"; exit 1; }

cat > "$T/up.py" << 'EOF'
import http.server, json, threading
GOOD = "/api/push/TokenValidoDeTeste01"
class Kuma(http.server.BaseHTTPRequestHandler):
    def handle_any(self):
        open("/w/kuma.log", "a").write(f"{self.command} {self.path}\n")
        path = self.path.split("?", 1)[0]
        if path == GOOD:
            code, body = 200, {"ok": True}
        elif path.startswith("/api/push/"):
            code, body = 404, {"ok": False, "msg": "Monitor not found or not active."}
        else:
            code, body = 200, {"interface": "do Kuma (nao deveria ser alcancada pelo alias)"}
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(data)
    do_GET = do_POST = do_PUT = handle_any
    def log_message(self, *a): pass
class Auth(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # forward_auth sem sessão: 302 para o portal
        self.send_response(302); self.send_header("Location", "https://auth.home.doublesilva.com/?rd=x"); self.end_headers()
    do_POST = do_GET
    def log_message(self, *a): pass
threading.Thread(target=http.server.HTTPServer(("127.0.0.1", 9091), Auth).serve_forever, daemon=True).start()
http.server.HTTPServer(("127.0.0.1", 3001), Kuma).serve_forever()
EOF
: > "$T/kuma.log"
docker run -d --name "$ID-up" -v "$HR/$T:/w" python:3.12-slim python -u /w/up.py > /dev/null
docker run -d --name "$ID-caddy" --network "container:$ID-up" -e GATEWAY_AUTHELIA_UPSTREAM=127.0.0.1:9091 \
  -v "$HR/$T/Caddyfile:/etc/caddy/Caddyfile:ro" "$CADDY_IMAGE" caddy run --config /etc/caddy/Caddyfile --adapter caddyfile > /dev/null
for _ in $(seq 1 30); do docker logs "$ID-caddy" 2>&1 | grep -q 'serving initial configuration' && break; sleep 1; done
docker exec "$ID-caddy" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile > /dev/null 2>&1 && ok "caddy validate da configuração extraída (imagem de produção)" || bad "caddy validate"
sleep 2

# curl num contêiner no mesmo namespace; TLS verificado com a CA interna do Caddy de teste
docker exec "$ID-caddy" cat /data/caddy/pki/authorities/local/root.crt > "$T/ca.crt"
CURL=(docker run --rm --network "container:$ID-up" -v "$HR/$T:/w" curlimages/curl:8.10.1)
req() { # host caminho [opções curl...] → "código|location|corpo"
  local h=$1 p=$2; shift 2
  "${CURL[@]}" -sS --cacert /w/ca.crt --resolve "$h:443:127.0.0.1" --path-as-is --max-redirs 0 -o /w/body -w '%{http_code}|%{redirect_url}' "$@" "https://$h$p" 2> /dev/null || true
  printf '|%s' "$(cat "$T/body" 2> /dev/null)"
}
hits() { grep -c "$1" "$T/kuma.log" || true; }

echo "== alias kuma.home (sem SSO): só o push"
r=$(req kuma.home "/api/push/$GOOD?status=up&msg=ok&ping=12")
[[ "$r" == 200\|*'"ok": true'* ]] && [ "$(hits "GET /api/push/$GOOD?status=up")" = 1 ] && ok "push válido: 200 {\"ok\":true} do Kuma, sem redirecionamento, recebido com a query" || bad "push válido: $r"
r=$(req kuma.home "/api/push/$GOOD?status=up" -X POST)
[[ "$r" == 200\|* ]] && ok "push válido por POST também chega" || bad "POST: $r"
r=$(req kuma.home "/api/push/TokenInvalido99?status=up")
[[ "$r" == 404\|*'"ok": false'* ]] && ok "push com token inválido: recusado pelo Kuma (404 ok:false)" || bad "token inválido: $r"
N0=$(wc -l < "$T/kuma.log")
for p in / /dashboard /metrics "/socket.io/?EIO=4&transport=polling" /api/badge/1/status /status/x /api/push "/api/push/$GOOD/extra" \
         "/socket.io/../api/push/$GOOD" "/api/push/x%2F..%2F..%2Fsocket.io" "/api/push/$GOOD%3F" "/api/push/a.b"; do
  r=$(req kuma.home "$p")
  [[ "$r" == 301\|https://kuma.home.doublesilva.com* ]] && ok "alias $p → 301 para o host com SSO (não chega ao Kuma)" || bad "alias $p: $r"
done
r=$(req kuma.home "/api/push/$GOOD" -X PUT)
[[ "$r" == 301\|* ]] && ok "alias: método PUT no push → 301 (só GET/POST)" || bad "PUT: $r"
[ "$(wc -l < "$T/kuma.log")" = "$N0" ] && ok "o Kuma não recebeu NENHUMA dessas requisições (interface, Socket.IO, métricas, travessia, codificação)" || bad "o Kuma recebeu: $(tail -n +$((N0 + 1)) "$T/kuma.log" | head -3)"

echo "== host kuma.home.doublesilva.com (SSO): tudo exige o Authelia"
N0=$(wc -l < "$T/kuma.log")
for p in "/api/push/$GOOD?status=up&msg=ok&ping=1" / /dashboard /metrics; do
  r=$(req kuma.home.doublesilva.com "$p")
  [[ "$r" == 302\|https://auth.home.doublesilva.com* ]] && ok "SSO $p → 302 para o Authelia" || bad "SSO $p: $r"
done
[ "$(wc -l < "$T/kuma.log")" = "$N0" ] && ok "sem sessão, nada no host com SSO chega ao Kuma (inclusive o push)" || bad "o Kuma recebeu pelo host com SSO"

echo "== envio do verificador (mesmos parâmetros do curl do lldap-health-push)"
send() { # host token → código e corpo, exatamente como o verificador
  printf 'url = "https://%s/api/push/%s"\n' "$1" "$2" > "$T/push.conf"
  "${CURL[@]}" -sS --max-time 10 --proto =https --max-redirs 0 -o - -w '\n%{http_code}' --config /w/push.conf --cacert /w/ca.crt \
    --resolve "$1:443:127.0.0.1" --get --data-urlencode status=up --data-urlencode msg=ok --data-urlencode ping=5 2> /dev/null || echo "curl-falhou"
}
delivered() { local r code; r=$(send "$1" "$2"); code=${r##*$'\n'}; [ "$code" = 200 ] && grep -qE '"ok"[[:space:]]*:[[:space:]]*true' <<< "${r%"$code"}"; }
delivered kuma.home "$GOOD" && ok "verificador: kuma.home + token válido → entregue (200, ok:true)" || bad "envio pelo alias"
! delivered kuma.home.doublesilva.com "$GOOD" && [[ "$(send kuma.home.doublesilva.com "$GOOD")" == *$'\n'302 ]] && ok "verificador: host com SSO → 302, NÃO conta como entregue" || bad "SSO aceito como entregue"
! delivered kuma.home TokenInvalido99 && ok "verificador: token inválido → 404 ok:false, NÃO conta como entregue" || bad "token inválido aceito"

printf '\nRESULTADO caddy-kuma-push: %d PASS, %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
