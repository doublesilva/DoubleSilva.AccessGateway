#!/usr/bin/env bash
# T09.4.5 — Ensaio da instalação seletiva do lldap-service-group.sh DENTRO do contêiner systemd descartável (agsys: Ubuntu 24.04 + systemd +
# dockerd próprio), com o monitor REAL (timer de 1 min), LLDAP real (imagem de produção), Kuma falso em HTTPS e o MESMO preparo do
# ensaio da T09.3.9a.8. Pré-requisitos (feitos por run.sh): repositório em /srv/accessgateway/app, pacote em /tmp/pkg, versão anterior em /tmp/old.sh.
# O Authelia é um contêiner-FANTOCHE (só tem /config/configuration.yml com o backend ldap): o ensaio prova que o instalador o consulta,
# não o Authelia (já provado nos laboratórios da T09.3.8/T09.4.3). Nada de produção.
set -Eeuo pipefail
R=/srv/accessgateway; APP=$R/app; PUSH=/etc/accessgateway/lldap-kuma-push.conf
TOKEN=tokenficticioDeEnsaio0123456789abcdef
KLOG=/tmp/kuma.log
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
hb_count() { grep -c 'api/push' "$KLOG" 2> /dev/null || true; }
# preparo idêntico ao do ensaio do monitor (LLDAP, conta authelia, Kuma falso), reaproveitado do próprio arquivo
SRC=$APP/tests/lldap-monitor/systemd-rehearsal.sh
# shellcheck disable=SC1090
source <(sed -n '/^echo "== preparo/,/^echo "== A\. install/p' "$SRC" | sed '$d')
cd $APP
T=$APP/scripts/lldap-service-group.sh
echo "== preparo do estado de produção: script ANTERIOR instalado, grupo, monitor com timer, Authelia fantoche"
OLD_SHA=$(sha256sum < /tmp/old.sh | cut -d' ' -f1)
install -m 755 -o root -g root /tmp/old.sh $T; touch -d '2026-10-17 18:20:00' $T
ORIG_META="$(stat -c '%U:%G %a %Y' $T)"
bash $T apply > /tmp/g0.log 2>&1 && ok "grupo service-accounts criado pelo script anterior (authelia + admin)" || bad "apply grupo: $(tail -3 /tmp/g0.log)"
( umask 077; printf 'url = "https://kuma.home/api/push/%s"\n' "$TOKEN" > $PUSH )
printf 'GATEWAY_MODE=lab\nGATEWAY_AUTH_BACKEND=ldap\n' > $R/accessgateway.env
bash infra/lldap-monitor/install.sh --apply > /tmp/mon.log 2>&1 && ok "monitor real instalado (timer de 1 min)" || bad "monitor: $(tail -3 /tmp/mon.log)"
LLDAP_IMG=$(docker inspect -f '{{.Config.Image}}' accessgateway-lldap)
docker rm -f accessgateway-authelia > /dev/null 2>&1 || true
docker run -d --name accessgateway-authelia --entrypoint sleep "$LLDAP_IMG" infinity > /dev/null
printf 'authentication_backend:\n  ldap:\n    address: ldap://lldap:3890\n' | docker exec -i accessgateway-authelia sh -c 'mkdir -p /config && cat > /config/configuration.yml'
for _ in $(seq 1 90); do [ "$(hb_count)" -ge 2 ] && break; sleep 1; done
[ "$(hb_count)" -ge 1 ] && grep 'api/push' $KLOG | tail -1 | grep -q 'status=up&msg=ok' && ok "heartbeat inicial do monitor real: status=up msg=ok" || bad "heartbeat inicial: $(tail -1 $KLOG)"

export APP_DIR=$APP GATEWAY_ROOT=$R GREEN_LLDAP=accessgateway-lldap WATCH_CONTAINERS="accessgateway-lldap accessgateway-authelia" MONITOR_WAIT=150
INST() { bash /tmp/pkg/install-service-group.sh "$@"; }
snap() { docker inspect -f '{{.Name}} {{.State.StartedAt}} {{.RestartCount}}' accessgateway-lldap accessgateway-authelia; }
UNITS0="$(sha256sum /usr/local/sbin/accessgateway-lldap-health /etc/systemd/system/accessgateway-lldap-health.service /etc/systemd/system/accessgateway-lldap-health.timer $PUSH)"
SNAP0="$(snap)"
USERS0="$(docker exec accessgateway-lldap sh -c 'ls /data' | tr '\n' ' ')"
gq() { docker exec -i -e F="${1:-.}" accessgateway-lldap sh -c '
    Q=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
    printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql | jq -r "$F"'; }
members() { printf '{"query":"{groups{displayName users{id}}}"}' | gq '[.data.groups[]|select(.displayName=="service-accounts")|.users[].id]|sort|join(",")'; }
M0=$(members)

echo "== 1. pacote"
cp -r /tmp/pkg /tmp/pkg-bad && sed -i 's/^# Instalação SELETIVA/# Instalação ADULTERADA/' /tmp/pkg-bad/install-service-group.sh
bash /tmp/pkg-bad/install-service-group.sh --check > /tmp/p1.log 2>&1 && bad "pacote adulterado aceito" || { grep -q 'pacote corrompido' /tmp/p1.log && ok "pacote adulterado: RECUSADO (SHA256SUMS)" || bad "p1: $(cat /tmp/p1.log)"; }
rm -rf /tmp/pkg-bad
NEW_SHA=$(sed -n 's/^NEW_SHA256=//p' /tmp/pkg/MANIFEST)
[ "$(grep -o 'KNOWN_OLD_SHA256=.*' /tmp/pkg/MANIFEST | cut -d= -f2)" = "$OLD_SHA" ] && ok "MANIFEST: anterior aceito = hash da versão anterior ($OLD_SHA)" || bad "MANIFEST anterior"

echo "== 2. --check (somente leitura)"
H0=$(sha256sum < $T)
INST --check > /tmp/c1.log 2>&1 && grep -q 'PRONTO para --apply' /tmp/c1.log && ok "--check: PRONTO (anterior conhecido → novo), saída 0" || bad "check: $(tail -8 /tmp/c1.log)"
[ "$(sha256sum < $T)" = "$H0" ] && [ "$(stat -c '%U:%G %a %Y' $T)" = "$ORIG_META" ] && [ ! -e $R/backups/service-group ] && ok "--check não gravou nada (script, dono/modo/data e backups intactos)" || bad "--check alterou algo"
grep -q 'status do isolamento ANTES' /tmp/c1.log && [ "$(grep -c '^    \[OK\]' /tmp/c1.log)" -ge 3 ] && ok "status 0 antes: grupo, authelia e admin [OK]" || bad "status antes"

echo "== 3. recusas (nada é alterado)"
cp -p $T /tmp/good.sh
printf '\n# alterado no servidor\n' >> $T
INST --apply > /tmp/r1.log 2>&1 && bad "hash desconhecido aceito" || { grep -q 'hash instalado desconhecido' /tmp/r1.log && ok "hash DESCONHECIDO: RECUSADO (--apply)" || bad "r1: $(tail -3 /tmp/r1.log)"; }
INST --rollback > /tmp/r1b.log 2>&1 && bad "rollback com hash desconhecido aceito" || ok "hash desconhecido: --rollback também RECUSADO"
grep -q '# alterado no servidor' $T && [ ! -e $R/backups/service-group ] && ok "arquivo desconhecido preservado e nenhum backup criado" || bad "recusa alterou algo"
cp -p /tmp/good.sh $T; touch -d '2026-10-17 18:20:00' $T
chmod 644 $T; INST --apply > /tmp/r2.log 2>&1 && bad "modo 644 aceito" || { grep -q 'fora de root:root 755' /tmp/r2.log && ok "modo/dono incorretos: RECUSADO" || bad "r2"; }; chmod 755 $T
M=$(printf '{"query":"mutation{createUser(user:{id:\\"intruso\\",email:\\"i@example.test\\"}){id}}"}' | gq '.data.createUser.id')
printf '{"query":"mutation{addUserToGroup(userId:\\"intruso\\",groupId:%s){ok}}"}' "$(printf '{"query":"{groups{id displayName}}"}' | gq '.data.groups[]|select(.displayName=="service-accounts")|.id')" | gq > /dev/null
INST --apply > /tmp/r3.log 2>&1 && bad "status != 0 aceito" || { grep -q 'status != 0 antes da instalação' /tmp/r3.log && [ "$(sha256sum < $T)" = "$H0" ] && ok "status do isolamento != 0 (humano no grupo): RECUSADO antes de gravar" || bad "r3: $(tail -4 /tmp/r3.log)"; }
printf '{"query":"mutation{deleteUser(userId:\\"intruso\\"){ok}}"}' | gq > /dev/null
[ "$(members)" = "$M0" ] && ok "estado do LLDAP restaurado ($M0)" || bad "membros: $(members)"
docker exec accessgateway-authelia sh -c 'sed -i "s/^  ldap:/  file:/" /config/configuration.yml'
INST --apply > /tmp/r4.log 2>&1 && bad "Authelia sem LDAP aceito" || { grep -q 'NÃO está com backend LDAP' /tmp/r4.log && ok "Authelia fora do LDAP: RECUSADO" || bad "r4"; }
docker exec accessgateway-authelia sh -c 'sed -i "s/^  file:/  ldap:/" /config/configuration.yml'
[ "$(sha256sum < $T)" = "$H0" ] && ok "script instalado ainda é o anterior após todas as recusas" || bad "script mudou"

echo "== 4. --apply"
T0=$(date +%s); HB0=$(hb_count)
INST --apply > /tmp/a1.log 2>&1 && ok "--apply: saída 0" || bad "apply: $(tail -12 /tmp/a1.log)"
grep -q 'RESULTADO: INSTALADO' /tmp/a1.log && ok "INSTALADO ($OLD_SHA → $NEW_SHA)" || bad "mensagem final: $(tail -2 /tmp/a1.log)"
[ "$(sha256sum < $T | cut -d' ' -f1)" = "$NEW_SHA" ] && [ "$(stat -c '%U:%G %a' $T)" = "root:root 755" ] && ok "instalado: hash novo, root:root 755" || bad "estado instalado"
BK=$R/backups/service-group/lldap-service-group.sh.$OLD_SHA.bak
[ "$(sha256sum < $BK | cut -d' ' -f1)" = "$OLD_SHA" ] && [ "$(stat -c '%U:%G %a' $R/backups/service-group)" = "root:root 700" ] && ok "backup da versão anterior (hash conferido) em diretório root 700" || bad "backup"
[ -x $R/backups/service-group/restore-$OLD_SHA.sh ] && ok "restaurador independente do pacote criado" || bad "restaurador"
grep -q 'heartbeat após a instalação: up, HTTP 200, ok:true' /tmp/a1.log && ok "monitor: heartbeat up, HTTP 200, ok:true DEPOIS da instalação" || bad "heartbeat"
[ "$(hb_count)" -gt "$HB0" ] && grep 'api/push' $KLOG | tail -1 | grep -q 'status=up&msg=ok' && ok "Kuma falso recebeu heartbeat novo: $(grep 'api/push' $KLOG | tail -1 | sed 's/tokenficticio[A-Za-z0-9]*/<token>/')" || bad "Kuma sem heartbeat novo"
journalctl -u accessgateway-lldap-health --since "@$T0" --no-pager -o cat | grep -q 'enviado ao Kuma: status=up (HTTP 200, ok:true)' && ok "journal do monitor: enviado ao Kuma: status=up (HTTP 200, ok:true)" || bad "journal"
[ "$(snap)" = "$SNAP0" ] && ok "nenhum contêiner reiniciado (StartedAt e RestartCount idênticos)" || bad "contêiner alterado"
[ "$(sha256sum /usr/local/sbin/accessgateway-lldap-health /etc/systemd/system/accessgateway-lldap-health.service /etc/systemd/system/accessgateway-lldap-health.timer $PUSH)" = "$UNITS0" ] && ok "monitor, units, timer e arquivo de push byte a byte intactos" || bad "monitor alterado"
[ "$(systemctl is-active accessgateway-lldap-health.timer)" = active ] && ok "timer segue ativo" || bad "timer"
bash $T status > /tmp/s1.log 2>&1 && grep -q "'gateway-pw' não existe: ignorada" /tmp/s1.log && ok "status com o script novo: 0 (gateway-api/gateway-pw inexistentes são ignoradas)" || bad "status novo: $(cat /tmp/s1.log)"
[ "$(members)" = "$M0" ] && ok "grupo service-accounts inalterado ($M0)" || bad "membros mudaram"

echo "== 5. segunda execução (idempotente)"
M1=$(stat -c '%Y' $T); B1=$(sha256sum < $BK | cut -d' ' -f1)
INST --apply > /tmp/a2.log 2>&1 && grep -q 'JÁ INSTALADO\|já instalado' /tmp/a2.log && ok "--apply repetido: já instalado, saída 0" || bad "apply 2: $(tail -3 /tmp/a2.log)"
[ "$(stat -c '%Y' $T)" = "$M1" ] && [ "$(sha256sum < $BK | cut -d' ' -f1)" = "$B1" ] && ok "nada regravado (data do script e backup idênticos)" || bad "reescreveu"
INST --check > /tmp/c2.log 2>&1 && grep -q 'JÁ INSTALADO' /tmp/c2.log && ok "--check: JÁ INSTALADO" || bad "check 2"

echo "== 6. --rollback"
HB1=$(hb_count)
INST --rollback > /tmp/rb1.log 2>&1 && ok "--rollback: saída 0" || bad "rollback: $(tail -8 /tmp/rb1.log)"
[ "$(sha256sum < $T | cut -d' ' -f1)" = "$OLD_SHA" ] && ok "hash restaurado = hash original ($OLD_SHA)" || bad "hash após rollback"
[ "$(stat -c '%U:%G %a %Y' $T)" = "$ORIG_META" ] && ok "dono, modo e data de modificação restaurados exatamente ($ORIG_META)" || bad "meta após rollback: $(stat -c '%U:%G %a %Y' $T) ≠ $ORIG_META"
cmp -s $T /tmp/old.sh && ok "conteúdo byte a byte igual à versão anterior" || bad "conteúdo difere"
[ "$(snap)" = "$SNAP0" ] && ok "rollback sem reiniciar contêiner" || bad "contêiner alterado no rollback"
INST --rollback > /tmp/rb2.log 2>&1 && grep -q 'já está em uma versão anterior' /tmp/rb2.log && ok "rollback repetido: idempotente" || bad "rollback 2"
for _ in $(seq 1 90); do [ "$(hb_count)" -gt "$HB1" ] && break; sleep 1; done
[ "$(hb_count)" -gt "$HB1" ] && grep 'api/push' $KLOG | tail -1 | grep -q 'status=up&msg=ok' && ok "monitor continua enviando heartbeat up depois do rollback" || bad "heartbeat após rollback"

echo "== 7. nova instalação depois do rollback e restaurador independente"
INST --apply > /tmp/a3.log 2>&1 && [ "$(sha256sum < $T | cut -d' ' -f1)" = "$NEW_SHA" ] && ok "reinstalação após o rollback: OK (backup reaproveitado)" || bad "reinstalação: $(tail -5 /tmp/a3.log)"
mv /tmp/pkg /tmp/pkg.away
bash $R/backups/service-group/restore-$OLD_SHA.sh > /tmp/rs.log 2>&1 && [ "$(sha256sum < $T | cut -d' ' -f1)" = "$OLD_SHA" ] && [ "$(stat -c '%U:%G %a %Y' $T)" = "$ORIG_META" ] && ok "restaurador independente (SEM o pacote): restaura hash, dono, modo e data" || bad "restaurador: $(cat /tmp/rs.log)"
mv /tmp/pkg.away /tmp/pkg

echo "== 8. falha pós-instalação reverte sozinha (monitor sem heartbeat)"
rm -f /tmp/f1.rc
( MONITOR_WAIT=25 INST --apply > /tmp/f1.log 2>&1 && echo 0 > /tmp/f1.rc || echo $? > /tmp/f1.rc ) &
BGPID=$!
for _ in $(seq 1 60); do [ "$(sha256sum < $T | cut -d' ' -f1)" = "$NEW_SHA" ] && break; sleep 0.2; done
pkill -f /tmp/kuma.py || true
wait "$BGPID" || true
[ "$(cat /tmp/f1.rc)" = 1 ] && grep -q 'revertendo automaticamente' /tmp/f1.log && [ "$(sha256sum < $T | cut -d' ' -f1)" = "$OLD_SHA" ] && ok "sem heartbeat após a instalação: REVERTIDO sozinho (saída 1, hash anterior de volta)" || bad "auto-reversão: rc=$(cat /tmp/f1.rc) $(tail -4 /tmp/f1.log)"
[ "$(stat -c '%U:%G %a %Y' $T)" = "$ORIG_META" ] && ok "a reversão automática também preserva dono, modo e data" || bad "meta após auto-reversão"
nohup python3 /tmp/kuma.py > /tmp/kuma.out 2>&1 &
sleep 2

echo "== 9. integridade do ambiente e segredos"
[ "$(snap)" = "$SNAP0" ] && ok "ao final: nenhum contêiner reiniciado em todo o ensaio" || bad "contêiner alterado ao final"
[ "$(sha256sum /usr/local/sbin/accessgateway-lldap-health /etc/systemd/system/accessgateway-lldap-health.service /etc/systemd/system/accessgateway-lldap-health.timer $PUSH)" = "$UNITS0" ] && ok "ao final: monitor e timers byte a byte intactos" || bad "monitor mudou"
[ "$(members)" = "$M0" ] && [ "$(docker exec accessgateway-lldap sh -c 'ls /data' | tr '\n' ' ')" = "$USERS0" ] && ok "LLDAP: grupo e dados sem alteração" || bad "LLDAP mudou"
ADMINPW=$(docker exec accessgateway-lldap cat /secrets/ADMIN_PASSWORD)
cat /tmp/c1.log /tmp/a1.log /tmp/a2.log /tmp/rb1.log /tmp/f1.log /tmp/r*.log "$R"/backups/service-group/*.meta > /tmp/all.log
grep -qF -e "$TOKEN" -e "$ADMINPW" -e "$(cat $R/secrets/authelia/LDAP_PASSWORD)" /tmp/all.log && bad "segredo nas saídas do instalador" || ok "saídas do instalador sem token nem senhas"

printf '\nRESULTADO ensaio da instalação seletiva: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
