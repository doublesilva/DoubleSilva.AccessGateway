#!/usr/bin/env bash
# T09.10.6 — Laboratório do roteamento do Caddy para gateway.home.doublesilva.com (site CANDIDATO, deploy/server/caddy-accessgateway-app.caddy): o Caddy REAL (imagem fixada)
# com o candidato, dois upstreams de mentira (API e BFF) e um cliente em rede interna. Prova: quem responde cada rota, certificado `tls internal`, cabeçalhos, HTTP->HTTPS e
# que nada vaza para hosts vizinhos. Tudo descartável; não toca no Caddy de produção.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOST_REPO=$(pwd -W 2> /dev/null || pwd)
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
ID="agwcaddy$$"; OUT=.tmp/t09.10.6-caddy; rm -rf "$OUT"; mkdir -p "$OUT"
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1" | tee -a "$OUT/run.log"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1" | tee -a "$OUT/run.log"; FAIL=$((FAIL + 1)); }
# shellcheck disable=SC2317
cleanup() { docker rm -f "$ID-api" "$ID-bff" "$ID-caddy" > /dev/null 2>&1 || true; docker network rm "$ID" > /dev/null 2>&1 || true; }
trap cleanup EXIT
SITE=gateway.lab.test
cat > "$OUT/stub.py" << 'PY'
import http.server, sys
NAME = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def _do(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        body = ("%s %s %s xfp=%s xff=%s" % (NAME, self.command, self.path, self.headers.get("X-Forwarded-Proto"), self.headers.get("X-Forwarded-For"))).encode()
        if self.path.endswith("/openid-configuration"):  # descoberta OIDC de mentira, para a sonda de TLS do passo de firewall
            body = b'{"issuer":"https://gateway.lab.test","jwks_uri":"https://gateway.lab.test/jwks.json","token_endpoint":"https://gateway.lab.test/token"}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.send_header("Server", "stub"); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_DELETE = _do
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
PY
# Caddyfile de laboratório = candidato com o host e os upstreams trocados pelos contêineres de mentira (resto idêntico)
{ printf '{\n\tlocal_certs\n\tadmin off\n}\n'; sed -e "s#^gateway.home.doublesilva.com#$SITE#" -e "s#127.0.0.1:5700#$ID-api:8080#" -e "s#127.0.0.1:5800#$ID-bff:8080#" deploy/server/caddy-accessgateway-app.caddy; } > "$OUT/Caddyfile"
docker network create "$ID" > /dev/null
for n in api bff; do docker run -d --name "$ID-$n" --network "$ID" -v "$HOST_REPO/$OUT/stub.py:/stub.py:ro" "$PYTHON_IMAGE" python /stub.py "$(echo $n | tr a-z A-Z)" > /dev/null; done
docker run -d --name "$ID-caddy" --network "$ID" --network-alias "$SITE" -v "$HOST_REPO/$OUT/Caddyfile:/etc/caddy/Caddyfile:ro" "$CADDY_IMAGE" > /dev/null
for _ in $(seq 1 30); do docker exec "$ID-caddy" test -f /data/caddy/pki/authorities/local/root.crt 2> /dev/null && break; sleep 1; done
docker exec "$ID-caddy" test -f /data/caddy/pki/authorities/local/root.crt && ok "Caddy iniciou com o site candidato e criou a CA local (tls internal)" || { bad "Caddy não iniciou"; docker logs "$ID-caddy" 2>&1 | tail -n 5; exit 1; }
docker cp "$ID-caddy:/data/caddy/pki/authorities/local/root.crt" "$OUT/root.crt" > /dev/null
sleep 3
docker run --rm --network "$ID" -v "$HOST_REPO/tests/caddy-route/client.py:/client.py:ro" -v "$HOST_REPO/$OUT/root.crt:/root.crt:ro" "$PYTHON_IMAGE" python /client.py "$ID-caddy" "$SITE" /root.crt > "$OUT/client.log" 2>&1 \
  && ok "matriz de roteamento, TLS e cabeçalhos: tudo conforme o desenho" || bad "cliente: $(grep FAIL "$OUT/client.log" | head -n 4)"
grep -c '^\[PASS\]' "$OUT/client.log" | xargs -I{} printf '       %s verificações do cliente aprovadas\n' {} | tee -a "$OUT/run.log"
grep '^\[FAIL\]' "$OUT/client.log" | tee -a "$OUT/run.log" || true
echo "== sonda de TLS/conectividade do passo de firewall (deploy/server/pre-deploy/tls-probe.py) contra o Caddy do laboratório"
probe() { docker run --rm --network "$ID" --read-only --cap-drop ALL -v "$HOST_REPO/deploy/server/pre-deploy/tls-probe.py:/probe.py:ro" -v "$HOST_REPO/$OUT/root.crt:/ca.pem:ro" "$PYTHON_IMAGE" python /probe.py "$@" 2>&1; }
probe "$SITE" 443 /ca.pem "https://$SITE" > "$OUT/probe-ok.log" && grep -q "^oidc: emissor confere" "$OUT/probe-ok.log" && ok "sonda aprova: DNS, TCP 443, cadeia e nome TLS pela CA local, emissor OIDC confere" || bad "sonda: $(cat "$OUT/probe-ok.log")"
printf 'wrong' > "$OUT/other.pem"; docker run --rm --network "$ID" --read-only --cap-drop ALL -v "$HOST_REPO/deploy/server/pre-deploy/tls-probe.py:/probe.py:ro" -v "$HOST_REPO/$OUT/other.pem:/ca.pem:ro" "$PYTHON_IMAGE" python /probe.py "$SITE" 443 /ca.pem "https://$SITE" > "$OUT/probe-badca.log" 2>&1 && bad "sonda aceitou CA errada" || ok "sonda REPROVA CA que não assina o certificado (sem bypass)"
probe "$SITE" 443 /ca.pem "https://outro-emissor.test" > "$OUT/probe-iss.log" || true; grep -q "^FALHA" "$OUT/probe-iss.log" && ok "sonda reprova emissor OIDC divergente" || bad "emissor divergente aceito"
probe "$ID-caddy" 443 /ca.pem "https://$SITE" > "$OUT/probe-name.log" || true; grep -q "^FALHA" "$OUT/probe-name.log" && ok "sonda reprova nome que não consta no certificado (verificação de hostname)" || bad "hostname não verificado"
probe "inexistente.lab.test" 443 /ca.pem "https://$SITE" > "$OUT/probe-dns.log" || true; grep -q "^FALHA" "$OUT/probe-dns.log" && ok "sonda reprova nome sem DNS" || bad "DNS inexistente aceito"

printf '\nRESULTADO caddy-route: %s PASS, %s FAIL\n' "$PASS" "$FAIL" | tee -a "$OUT/run.log"
[ "$FAIL" = 0 ]
