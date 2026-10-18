#!/usr/bin/env bash
# Uso (estação com Docker; NÃO roda no servidor):
#   docker build -t ag-systemd tests/lldap-monitor/systemd-lab
#   docker run -d --privileged --name agsys --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
#     -v agsys-docker:/var/lib/docker -v agsys-containerd:/var/lib/containerd ag-systemd     # volumes: overlay sobre overlay não funciona
#   git archive HEAD | docker exec -i agsys sh -c 'mkdir -p /srv/accessgateway/app && tar xf - -C /srv/accessgateway/app'
#   (carregar a imagem do LLDAP no dockerd interno: docker save ... | docker exec -i agsys docker load; depois docker pull por digest)
#   docker cp tests/lldap-monitor/systemd-rehearsal.sh agsys:/tmp/ && docker exec agsys bash /tmp/systemd-rehearsal.sh      (~4 min)
# T09.3.9a.8 — Ensaio do monitor LLDAP com systemd REAL num contêiner descartável (Ubuntu 24.04 + systemd + dockerd próprio):
# caminhos de produção (/srv/accessgateway, /etc/accessgateway, /usr/local/sbin), LLDAP real (imagem de produção) em
# accessgateway-lldap, "Kuma" falso em HTTPS (CA própria em /etc/homeautomation/certs/caddy-local-root.crt). Nada de produção.
set -Eeuo pipefail
R=/srv/accessgateway; APP=$R/app; PUSH=/etc/accessgateway/lldap-kuma-push.conf
TOKEN=tokenficticioDeEnsaio0123456789abcdef
KLOG=/tmp/kuma.log
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
hb_count() { grep -c 'api/push' "$KLOG" 2> /dev/null || true; }
last_hb() { grep 'api/push' "$KLOG" | tail -1; }

echo "== preparo (LLDAP real, provisionamento real, conta técnica real)"
mkdir -p $R /etc/accessgateway /etc/homeautomation/certs
printf 'GATEWAY_MODE=lab\n' > $R/accessgateway.env
cd $APP
bash scripts/lldap-provision.sh > /tmp/prov.log 2>&1 && ok "lldap-provision.sh" || { bad "provision: $(tail -3 /tmp/prov.log)"; exit 1; }
docker compose --env-file $R/accessgateway.env --project-directory $APP -f $APP/compose.yml --profile lldap up -d --wait --wait-timeout 90 lldap > /tmp/up.log 2>&1 && ok "LLDAP (accessgateway-lldap) healthy" || { bad "LLDAP: $(tail -3 /tmp/up.log)"; exit 1; }
mkdir -p $R/secrets/authelia
bash scripts/lldap-service-account.sh apply > /tmp/sa.log 2>&1 && bash scripts/lldap-service-account.sh status > /dev/null 2>&1 && ok "conta técnica criada e status OK (bind LDAP)" || { bad "service-account: $(tail -3 /tmp/sa.log)"; exit 1; }
STARTED0=$(docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' accessgateway-lldap)
PW_SHA0=$(sha256sum $R/secrets/authelia/LDAP_PASSWORD | cut -d' ' -f1)

echo "== Kuma falso em HTTPS (CA própria; kuma.home e kuma.home.doublesilva.com → 127.0.0.1)"
cd /tmp && openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj "/CN=Lab CA" -days 2 > /dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=kuma.home" > /dev/null 2>&1
printf 'subjectAltName=DNS:kuma.home,DNS:kuma.home.doublesilva.com\n' > ext.cnf
openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out srv.crt -days 2 -extfile ext.cnf > /dev/null 2>&1
cp ca.crt /etc/homeautomation/certs/caddy-local-root.crt
grep -q " kuma.home$" /etc/hosts || echo "127.0.0.1 kuma.home kuma.home.doublesilva.com" >> /etc/hosts; printf %s "$TOKEN" > /tmp/kuma.token
cat > /tmp/kuma.py <<'EOF'
import http.server, ssl, sys
TOKEN = open("/tmp/kuma.token").read().strip()
class H(http.server.BaseHTTPRequestHandler):
    # Como em produção (T09.3.9a.8.1): kuma.home.doublesilva.com passa pelo forward_auth → 302 ao Authelia;
    # o alias kuma.home entrega o push ao Kuma: 200 {"ok":true} só para o token do monitor, 404 {"ok":false} para os demais.
    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        path = self.path.split("?", 1)[0]
        if host == "kuma.home.doublesilva.com":
            self.send_response(302); self.send_header("Location", "https://auth.home.doublesilva.com/?rd=x"); self.end_headers(); return
        if path == "/api/push/" + TOKEN:
            open("/tmp/kuma.log", "a").write("api/push " + self.path + "\n")
            code, body = 200, b'{"ok":true}'
        elif path.startswith("/api/push/"):
            code, body = 404, b'{"ok":false,"msg":"Monitor not found or not active."}'
        else:
            code, body = 404, b'{}'
        self.send_response(code); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("0.0.0.0", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/tmp/srv.crt", "/tmp/srv.key"); s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
EOF
pkill -f /tmp/kuma.py || true; : > $KLOG; nohup python3 /tmp/kuma.py > /tmp/kuma.out 2>&1 &
sleep 2; curl -s --cacert /etc/homeautomation/certs/caddy-local-root.crt -o /dev/null -w '%{http_code}' https://kuma.home/x | grep -q 404 && ok "Kuma falso responde em HTTPS com a CA de laboratório" || bad "Kuma falso"
: > $KLOG

echo "== A. install.sh --check (antes do arquivo de push)"
cd $APP
bash infra/lldap-monitor/install.sh --check > /tmp/chk0.log 2>&1; grep -q 'arquivo de push: ausente' /tmp/chk0.log && grep -q 'LLDAP: up' /tmp/chk0.log && ok "--check sem push: dry-run up, push ausente informado, nada instalado" || bad "check0: $(cat /tmp/chk0.log)"
[ ! -e /usr/local/sbin/accessgateway-lldap-health ] && ok "nada instalado pelo --check" || bad "--check instalou"
bash infra/lldap-monitor/install.sh --apply > /tmp/ap0.log 2>&1 && bad "--apply deveria recusar sem o arquivo de push" || { grep -q 'arquivo de push ausente' /tmp/ap0.log && ok "--apply recusa sem o arquivo de push" || bad "apply sem push: $(tail -2 /tmp/ap0.log)"; }

echo "== B. arquivo de push (root 600) e install.sh --check"
( umask 077; printf 'url = "https://kuma.home/api/push/%s"\n' "$TOKEN" > $PUSH )   # alias só de push (sem SSO)
[ "$(stat -c '%U:%G %a' $PUSH)" = "root:root 600" ] && ok "push.conf root:root 600" || bad "modo do push.conf"
bash infra/lldap-monitor/install.sh --check > /tmp/chk1.log 2>&1; grep -q 'LLDAP: up (ok' /tmp/chk1.log && grep -q 'root:root 600' /tmp/chk1.log && ok "--check: dry-run up e push root:root 600" || bad "check1: $(cat /tmp/chk1.log)"
grep -q "$TOKEN" /tmp/chk1.log && bad "token na saída do --check" || ok "o token não aparece na saída do --check"
[ "$(hb_count)" = 0 ] && ok "--check não enviou nada ao Kuma" || bad "--check enviou heartbeat"

echo "== C. install.sh --apply (script + units + timer; heartbeat real)"
bash infra/lldap-monitor/install.sh --apply > /tmp/ap1.log 2>&1 && ok "--apply concluído" || bad "apply: $(tail -4 /tmp/ap1.log)"
for _ in $(seq 1 20); do [ "$(hb_count)" -ge 1 ] && break; sleep 1; done
last_hb | grep -q 'status=up' && last_hb | grep -q "msg=ok" && ok "heartbeat real recebido: status=up msg=ok ($(last_hb | sed 's/tokenficticio[A-Za-z0-9]*/<token>/'))" || bad "heartbeat: $(last_hb)"
[ "$(systemctl is-active accessgateway-lldap-health.timer)" = active ] && [ "$(systemctl is-enabled accessgateway-lldap-health.timer)" = enabled ] && ok "timer ativo e habilitado" || bad "timer"
[ "$(stat -c '%U:%G %a' /usr/local/sbin/accessgateway-lldap-health)" = "root:root 755" ] && [ "$(stat -c '%a' /etc/systemd/system/accessgateway-lldap-health.service)" = 644 ] && [ "$(stat -c '%a' /etc/systemd/system/accessgateway-lldap-health.timer)" = 644 ] && ok "script 755 e units 644 (root)" || bad "modos instalados"
cmp -s /usr/local/sbin/accessgateway-lldap-health $APP/infra/lldap-monitor/lldap-health-push && ok "script instalado = o do repositório" || bad "script instalado difere"
systemctl show accessgateway-lldap-health.service -p Result -p ExecMainStatus | tr '\n' ' ' | grep -q 'Result=success' && ok "último disparo do serviço: success" || bad "resultado do serviço"

echo "== D. cadência do timer (1 min)"
N0=$(hb_count); sleep 75; N1=$(hb_count)
[ "$N1" -gt "$N0" ] && ok "novo heartbeat sem intervenção ($N0 → $N1 em 75 s)" || bad "timer não disparou ($N0 → $N1)"
LT=0; for _ in $(seq 1 15); do systemctl list-timers accessgateway-lldap-health.timer --no-pager | grep -q accessgateway-lldap-health && { LT=1; break; }; sleep 1; done  # com o serviço em execução o timer ainda não tem próximo disparo
[ "$LT" = 1 ] && ok "timer listado com próximo disparo" || bad "list-timers"

echo "== E. segredos"
J=$(journalctl -u accessgateway-lldap-health --no-pager -o cat 2>&1; systemctl status accessgateway-lldap-health.service --no-pager 2>&1 || true)
grep -q "$TOKEN" <<< "$J" && bad "token no journal/status" || ok "token ausente do journal e do systemctl status"
PWV=$(cat $R/secrets/authelia/LDAP_PASSWORD); grep -qF "$PWV" <<< "$J" && bad "LDAP_PASSWORD no journal" || ok "LDAP_PASSWORD ausente do journal"
SEEN=0; systemctl start accessgateway-lldap-health.service --no-block; for _ in $(seq 1 400); do for f in /proc/[0-9]*/cmdline; do tr '\0' ' ' < "$f" 2> /dev/null | grep -qF -e "$TOKEN" -e "$PWV" && SEEN=1; done; done 2>/dev/null
[ "$SEEN" = 0 ] && ok "token e senha nunca apareceram em argv (varredura de /proc durante a execução)" || bad "segredo visto em argv"

echo "== F. falhas viram status=down (disparo manual do serviço)"
fire() { local n; n=$(hb_count); systemctl reset-failed accessgateway-lldap-health.service; systemctl start accessgateway-lldap-health.service 2> /dev/null || true; for _ in $(seq 1 20); do [ "$(hb_count)" -gt "$n" ] && break; sleep 1; done; last_hb; }
docker pause accessgateway-lldap > /dev/null; fire | grep -q 'status=down' && ok "LLDAP pausado → down ($(last_hb | grep -o 'msg=[a-z-]*'))" || bad "pausado: $(last_hb)"
docker unpause accessgateway-lldap > /dev/null; for _ in $(seq 1 60); do [ "$(docker inspect -f "{{.State.Health.Status}}" accessgateway-lldap)" = healthy ] && break; sleep 1; done; fire | grep -q 'status=up' && ok "LLDAP de volta → up" || bad "voltou: $(last_hb)"
cp -p $R/secrets/authelia/LDAP_PASSWORD /tmp/pw.bak; printf %s 'divergente-0123456789abcdef0123456789abcdef0123456' > $R/secrets/authelia/LDAP_PASSWORD
fire | grep -q 'conta-de-servico-recusada' && ok "segredo divergente → down (conta-de-servico-recusada)" || bad "divergente: $(last_hb)"
cp -p /tmp/pw.bak $R/secrets/authelia/LDAP_PASSWORD; fire | grep -q 'status=up' && ok "segredo restaurado → up" || bad "restaurado: $(last_hb)"
pkill -f /tmp/kuma.py || true; sleep 1; systemctl start accessgateway-lldap-health.service 2> /dev/null && bad "serviço deveria falhar com o Kuma fora" || ok "Kuma inacessível → serviço falha (exit 2 visível no systemd)"
nohup python3 /tmp/kuma.py > /tmp/kuma.out 2>&1 & sleep 2
# T09.3.9a.8.1: push no host com SSO (302) e token inválido (404 ok:false) são FALHA, nunca "enviado"
cp -p $PUSH /tmp/push.ok; sed -i 's#https://kuma.home/#https://kuma.home.doublesilva.com/#' $PUSH; N=$(hb_count)
systemctl reset-failed accessgateway-lldap-health.service; systemctl start accessgateway-lldap-health.service 2> /dev/null && bad "302 aceito como entrega" || { journalctl -u accessgateway-lldap-health -n 8 --no-pager -o cat | grep -q 'HTTP 302' && [ "$(hb_count)" = "$N" ] && ok "push no host com SSO → HTTP 302 = falha do serviço (nada entregue, nunca 'enviado')" || bad "302: $(journalctl -u accessgateway-lldap-health -n 2 --no-pager -o cat)"; }
cp -p /tmp/push.ok $PUSH; sed -i "s#/api/push/$TOKEN#/api/push/TokenInvalido00#" $PUSH
systemctl reset-failed accessgateway-lldap-health.service; systemctl start accessgateway-lldap-health.service 2> /dev/null && bad "token inválido aceito" || { journalctl -u accessgateway-lldap-health -n 8 --no-pager -o cat | grep -q 'HTTP 404' && ok "token inválido → 404 do Kuma = falha do serviço" || bad "404: $(journalctl -u accessgateway-lldap-health -n 2 --no-pager -o cat)"; }
cp -p /tmp/push.ok $PUSH; systemctl reset-failed accessgateway-lldap-health.service; systemctl start accessgateway-lldap-health.service && journalctl -u accessgateway-lldap-health -n 8 --no-pager -o cat | grep -q 'enviado ao Kuma: status=up (HTTP 200, ok:true)' && ok "de volta ao alias kuma.home: entrega confirmada (HTTP 200, ok:true)" || bad "volta ao alias"
mv $PUSH /tmp/push.bak; N=$(hb_count); systemctl start accessgateway-lldap-health.service 2> /dev/null || true; sleep 2; [ "$(hb_count)" = "$N" ] && ok "sem o arquivo de push o serviço nem executa (ConditionPathExists): o Kuma fica sem heartbeat → alerta" || bad "heartbeat sem push.conf"
mv /tmp/push.bak $PUSH

echo "== F2. isolamento das contas técnicas (T09.3.9b.4): LLDAP real, lldap-service-group.sh real, unit real"
gq() { # consulta GraphQL como admin dentro do container (a senha do admin só existe lá)
  docker exec -i -e F="${1:-.}" accessgateway-lldap sh -c '
    Q=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" \
      | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql | jq -r "$F"'
}
gidof() { printf '{"query":"{groups{id displayName}}"}' | gq ".data.groups[] | select(.displayName == \"$1\") | .id"; }
gadd() { printf '{"query":"mutation{addUserToGroup(userId:\\"%s\\",groupId:%s){ok}}"}' "$1" "$(gidof "$2")" | gq > /dev/null; }
gdel() { printf '{"query":"mutation{removeUserFromGroup(userId:\\"%s\\",groupId:%s){ok}}"}' "$1" "$(gidof "$2")" | gq > /dev/null; }
expire() { sed -i "s/^[0-9]* ok\$/$(( $(date +%s) - 400 )) ok/" /run/accessgateway-lldap-health/isolation 2> /dev/null || true; }
ISOF=/run/accessgateway-lldap-health/isolation
status_of() { fire | grep -o 'status=[a-z]*&msg=[a-z-]*'; }
printf 'GATEWAY_MODE=lab\n' > $R/accessgateway.env
r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && [ ! -e $ISOF ] && ok "backend file (antes do cutover): UP e o grupo nem é consultado (sem estado gravado)" || bad "backend file: $r"
printf 'GATEWAY_AUTH_BACKEND=ldap\n' >> $R/accessgateway.env
r=$(status_of); [[ "$r" == "status=down&msg=service-accounts-incompleto" ]] && ok "backend ldap + grupo service-accounts AUSENTE → DOWN service-accounts-incompleto" || bad "grupo ausente: $r"
grep -q ' bad$' $ISOF && ok "estado gravado em /run (RuntimeDirectory da unit): 'bad'" || bad "estado: $(cat $ISOF 2>&1)"
[ "$(stat -c '%U:%G %a' /run/accessgateway-lldap-health)" = "root:root 755" ] && ok "diretório de estado root:root, criado pela unit" || bad "dir de estado $(stat -c '%U:%G %a' /run/accessgateway-lldap-health)"
bash $APP/scripts/lldap-service-group.sh apply > /dev/null 2>&1
r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && ok "grupo criado com a conta técnica (e admin): UP já no disparo seguinte (a falha não ficou em cache)" || bad "após apply: $r"
grep -q ' ok$' $ISOF && ok "estado: 'ok' em cache" || bad "estado ok"
printf '{"query":"mutation{createUser(user:{id:\\"maria\\",email:\\"maria@example.test\\"}){id}}"}' | gq > /dev/null; gadd maria service-accounts
r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && ok "humano colocado no grupo dentro dos 5 min: ainda UP (limite conhecido: o 'ok' recente fica em cache)" || bad "cache: $r"
expire; r=$(status_of); [[ "$r" == "status=down&msg=service-accounts-incompleto" ]] && ok "cache vencido: membro humano no grupo → DOWN" || bad "humano: $r"
r=$(status_of); [[ "$r" == "status=down&msg=service-accounts-incompleto" ]] && ok "o DOWN persiste a cada disparo (não é cacheado como UP)" || bad "persistência: $r"
gdel maria service-accounts
r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && ok "humano removido: UP no disparo seguinte" || bad "recuperação: $r"
gdel authelia service-accounts; expire
r=$(status_of); [[ "$r" == "status=down&msg=service-accounts-incompleto" ]] && ok "conta técnica obrigatória (authelia) fora do grupo → DOWN" || bad "authelia fora: $r"
gadd authelia service-accounts
r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && ok "associação recolocada: UP" || bad "authelia de volta: $r"
printf '{"query":"mutation{createUser(user:{id:\\"gateway-api\\",email:\\"gateway-api@example.test\\"}){id}}"}' | gq > /dev/null; expire
r=$(status_of); [[ "$r" == "status=down&msg=service-accounts-incompleto" ]] && ok "conta técnica opcional existente (gateway-api) fora do grupo → DOWN" || bad "gateway-api: $r"
gadd gateway-api service-accounts
r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && ok "gateway-api no grupo: UP" || bad "gateway-api no grupo: $r"
printf '{"query":"mutation{createUser(user:{id:\\"gateway-pw\\",email:\\"gateway-pw@example.test\\"}){id}}"}' | gq > /dev/null; expire
r=$(status_of); [[ "$r" == "status=down&msg=service-accounts-incompleto" ]] && ok "conta técnica opcional existente (gateway-pw, T09.4.4) fora do grupo → DOWN" || bad "gateway-pw: $r"
gadd gateway-pw service-accounts
r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && ok "gateway-api e gateway-pw no grupo: UP (a lista padrão reconhece as duas)" || bad "gateway-pw no grupo: $r"
expire; docker pause accessgateway-lldap > /dev/null; r=$(status_of); docker unpause accessgateway-lldap > /dev/null
[[ "$r" == status=down\&msg=* && "$r" != *service-accounts-incompleto ]] && ok "LLDAP indisponível: DOWN com o motivo atual ($r), não interpretado como isolamento correto" || bad "LLDAP pausado: $r"
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' accessgateway-lldap)" = healthy ] && break; sleep 1; done
expire; r=$(status_of); [[ "$r" == "status=up&msg=ok" ]] && ok "LLDAP de volta: UP" || bad "LLDAP de volta: $r"
J=$(journalctl -u accessgateway-lldap-health --no-pager -o cat 2>&1)
grep -qiE 'maria|gateway-api|authelia' <<< "$(grep -o 'msg=[^ &]*' "$KLOG")" && bad "nomes de contas na mensagem ao Kuma" || ok "a mensagem ao Kuma não contém nomes de contas"
grep -q "$(cat $R/secrets/lldap/ADMIN_PASSWORD)" <<< "$J" && bad "senha do admin no journal" || ok "senha do admin ausente do journal"
grep -q "$TOKEN" <<< "$J" && bad "token no journal" || ok "token ausente do journal"
printf 'GATEWAY_MODE=lab\n' > $R/accessgateway.env

echo "== G. rollback independente do monitor"
bash infra/lldap-monitor/install.sh --revert > /tmp/rev.log 2>&1 && ok "--revert concluído" || bad "revert: $(tail -3 /tmp/rev.log)"
[ ! -e /usr/local/sbin/accessgateway-lldap-health ] && [ ! -e /etc/systemd/system/accessgateway-lldap-health.service ] && [ ! -e /etc/systemd/system/accessgateway-lldap-health.timer ] && ok "script e units removidos" || bad "restos do monitor"
[ "$(systemctl is-active accessgateway-lldap-health.timer 2>&1 || true)" != active ] && ok "timer inativo" || bad "timer ainda ativo"
N=$(hb_count); sleep 70; [ "$(hb_count)" = "$N" ] && ok "nenhum heartbeat depois do revert (70 s)" || bad "ainda enviando"
[ -s $PUSH ] && ok "arquivo de push preservado pelo revert" || bad "push.conf removido"
bash infra/lldap-monitor/install.sh --apply > /dev/null 2>&1 && [ "$(systemctl is-active accessgateway-lldap-health.timer)" = active ] && ok "reinstalação após o revert funciona" || bad "reinstalação"
bash infra/lldap-monitor/install.sh --revert > /dev/null 2>&1 || true

echo "== H. nada mais foi tocado"
[ "$(docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' accessgateway-lldap)" = "$STARTED0" ] && ok "LLDAP não foi reiniciado (mesmo StartedAt, 0 reinícios)" || bad "LLDAP reiniciado"
[ "$(sha256sum $R/secrets/authelia/LDAP_PASSWORD | cut -d' ' -f1)" = "$PW_SHA0" ] && ok "LDAP_PASSWORD intacto" || bad "LDAP_PASSWORD mudou"
bash $APP/scripts/lldap-service-account.sh status > /dev/null 2>&1 && ok "conta técnica continua autenticando (status OK)" || bad "status final"
printf '\nRESULTADO ensaio do monitor: %d PASS, %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
