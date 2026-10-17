#!/usr/bin/env bash
# T09.3.9b.8 — Ensaio do pacote seletivo do cutover em Ubuntu 24.04 descartável (dockerd próprio, root), com o "estado de produção":
# /srv/accessgateway/app com os 5 arquivos ANTERIORES (hashes de produção), LLDAP real healthy, grupo service-accounts correto,
# "Authelia" e "Caddy" substituídos por containers simples (o instalador só lê o estado deles). Nada acessa o servidor.
# Preparo (host): ver docs/T09.3.9b.8-pacote-cutover.md §5. Pré-requisitos no container: /srv/accessgateway/app (git archive),
# /old/<5 arquivos anteriores> e /root/p9b8 (pacote extraído).
set -Eeuo pipefail
R=/srv/accessgateway; APP=$R/app; PK=/root/p9b8
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }
declare -A REL=([authelia-backend.sh]=scripts/authelia-backend.sh [common.sh]=scripts/lib/common.sh [lldap-migrate.sh]=scripts/lldap-migrate.sh
  [configuration.ldap.yml]=authelia/configuration.ldap.yml [compose_check.py]=tests/tools/compose_check.py)
FILES=(authelia-backend.sh common.sh lldap-migrate.sh configuration.ldap.yml compose_check.py)
export GATEWAY_ENV_FILE=$R/accessgateway.env
run() { bash $PK/run.sh "$@" > /tmp/run.out 2>&1; }
snap() { for f in "${FILES[@]}"; do echo "$(sha "$APP/${REL[$f]}") $f"; done; }
conts() { docker inspect -f '{{.Name}} {{.State.StartedAt}}' accessgateway-lldap accessgateway-authelia accessgateway-caddy; }
guard() { (cd $APP && sha256sum compose.yml compose.lldap.yml authelia/configuration.yml scripts/lldap-service-group.sh scripts/lib/images.sh infra/home-server-backup/backup.conf caddy/sites/*.caddy; sha256sum $R/accessgateway.env $R/data/authelia/users_database.yml $R/secrets/authelia/LDAP_PASSWORD); }
wait_h() { for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$1")" = "$2" ] && return 0; sleep 1; done; return 1; }

echo "== preparo"
printf 'GATEWAY_MODE=lab\n' > $R/accessgateway.env
cd $APP
bash scripts/lldap-provision.sh > /tmp/prov.log 2>&1 && ok "lldap-provision.sh" || { bad "provision"; exit 1; }
docker compose --env-file $R/accessgateway.env --project-directory $APP -f $APP/compose.yml --profile lldap up -d --wait --wait-timeout 90 lldap > /tmp/up.log 2>&1 && ok "LLDAP real healthy" || { bad "LLDAP: $(tail -3 /tmp/up.log)"; exit 1; }
mkdir -p $R/secrets/authelia $R/data/authelia
bash scripts/lldap-service-account.sh apply > /dev/null 2>&1 && bash scripts/lldap-service-group.sh apply > /dev/null 2>&1 && bash scripts/lldap-service-group.sh status > /dev/null 2>&1 \
  && ok "estado de produção reproduzido: conta técnica e grupo service-accounts corretos (status 0)" || { bad "grupo"; exit 1; }
docker run -d --name accessgateway-authelia --health-cmd true --health-interval 2s ubuntu:24.04 sleep infinity > /dev/null
docker run -d --name accessgateway-caddy ubuntu:24.04 sleep infinity > /dev/null
wait_h accessgateway-authelia healthy
printf 'users:\n  diego:\n    password: x\n' > $R/data/authelia/users_database.yml
printf 'x' > $R/secrets/authelia/LDAP_PASSWORD
mkdir -p $APP/caddy/sites; printf 'a\n' > $APP/caddy/sites/saldo360.caddy
declare -A PM=([authelia-backend.sh]=755 [common.sh]=644 [lldap-migrate.sh]=755 [configuration.ldap.yml]=644 [compose_check.py]=644)
for f in "${FILES[@]}"; do install -m "${PM[$f]}" -o root -g root /old/$f "$APP/${REL[$f]}"; done
OLD_SNAP=$(snap)
CONT0=$(conts); GUARD0=$(guard)

echo "== A. pacote íntegro, estado de produção: --check"
run --check && grep -q 'CHECK concluído' /tmp/run.out && ok "--check passa ($(grep -c '^\[PASS\]' /tmp/run.out) verificações)" || bad "--check: $(tail -5 /tmp/run.out)"
[ "$(snap)" = "$OLD_SNAP" ] && ok "--check não alterou nenhum arquivo" || bad "--check alterou"

echo "== B. recusas (nada pode ser alterado)"
refuse() { # descrição, trecho esperado
  if run --apply; then bad "$1: NÃO recusou"; else grep -q "$2" /tmp/run.out && [ "$(snap)" = "$OLD_SNAP" ] && [ ! -e /root/t09.3.9b.8-backup ] && ok "$1: recusado sem alterar nada" || bad "$1: $(tail -4 /tmp/run.out)"; fi
}
cp $APP/scripts/lldap-migrate.sh /tmp/mig.bak
echo '# inesperado' >> $APP/scripts/lldap-migrate.sh; OLD_SNAP2=$(snap)
if run --apply; then bad "destino com hash desconhecido aceito"; else grep -q 'DESCONHECIDO' /tmp/run.out && [ "$(snap)" = "$OLD_SNAP2" ] && [ ! -e /root/t09.3.9b.8-backup ] && ok "arquivo instalado com hash desconhecido: recusado, não sobrescrito" || bad "desconhecido: $(tail -4 /tmp/run.out)"; fi
install -m 755 -o root -g root /tmp/mig.bak $APP/scripts/lldap-migrate.sh
touch $PK/extra.txt; refuse "arquivo extra no pacote" 'inesperados no pacote'; rm -f $PK/extra.txt
cp $PK/MANIFEST.sha256 /tmp/man.bak; sed -i '1s/^./0/' $PK/MANIFEST.sha256; refuse "manifesto adulterado" 'MANIFEST.sha256 não confere'; cp /tmp/man.bak $PK/MANIFEST.sha256
cp $PK/common.sh /tmp/common.bak; echo '# x' >> $PK/common.sh; refuse "arquivo do pacote alterado" 'common.sh ausente ou diferente'; cp /tmp/common.bak $PK/common.sh
printf 'GATEWAY_AUTH_BACKEND=ldap\n' >> $R/accessgateway.env; refuse "backend já ldap" 'o backend já é ldap'; sed -i '/GATEWAY_AUTH_BACKEND/d' $R/accessgateway.env
docker pause accessgateway-lldap > /dev/null
wait_h accessgateway-lldap unhealthy
refuse "LLDAP unhealthy" 'não está healthy'; docker unpause accessgateway-lldap > /dev/null
wait_h accessgateway-lldap healthy
CONT0=$(conts)

echo "== C. --apply"
run --apply && grep -q 'RESULTADO: PASS' /tmp/run.out && ok "--apply: RESULTADO PASS" || bad "--apply: $(tail -8 /tmp/run.out)"
NEW_OK=1; for f in "${FILES[@]}"; do [ "$(sha "$APP/${REL[$f]}")" = "$(sha "$PK/$f")" ] || NEW_OK=0; done
[ $NEW_OK = 1 ] && ok "os 5 destinos = arquivos do pacote" || bad "destinos diferem do pacote"
[ "$(stat -c '%U:%G %a' $APP/scripts/authelia-backend.sh)" = "root:root 755" ] && [ "$(stat -c '%U:%G %a' $APP/scripts/lib/common.sh)" = "root:root 644" ] && ok "dono e modos preservados" || bad "modos"
[ "$(conts)" = "$CONT0" ] && ok "nenhum container reiniciado" || bad "container mudou"
[ "$(guard)" = "$GUARD0" ] && ok "Compose, Caddy (inclui saldo360.caddy), backup.conf, configuration.yml, env, users_database.yml, segredos e demais scripts byte a byte iguais" || bad "arquivo fora do pacote mudou"
[ "$(stat -c %a /root/t09.3.9b.8-backup)" = 700 ] && [ "$(ls /root/t09.3.9b.8-backup | wc -l)" = 5 ] && ok "backup 700 com os 5 arquivos anteriores" || bad "backup"
if find $APP -name '*.t9b8.tmp' | grep -q .; then bad "temporário esquecido"; else ok "nenhum temporário esquecido"; fi
stat -c %a /root/t09.3.9b.8-evidencia-* | grep -qv '^600$' && bad "evidência fora de 600" || ok "evidência root 600"
if grep -q "$(cat $R/secrets/lldap/ADMIN_PASSWORD)" /root/t09.3.9b.8-evidencia-*; then bad "senha na evidência"; else ok "evidência sem a senha do admin"; fi

echo "== D. idempotência"
run --apply && grep -q 'já atualizado' /tmp/run.out && ok "--apply repetido: nada a fazer, PASS" || bad "reaplicar: $(tail -4 /tmp/run.out)"
run --check && ok "--check depois de aplicar" || bad "check pós"

echo "== E. pré-flight com os arquivos NOVOS instalados (to-ldap SEM --apply; só no laboratório, sem usuários migrados)"
bash scripts/lldap-migrate.sh prepare > /dev/null 2>&1 || true
GREEN_AUTHELIA=accessgateway-authelia bash scripts/authelia-backend.sh to-ldap > /tmp/plan.out 2>&1 || true
grep -q 'users_filter exclui service-accounts' /tmp/plan.out && ok "pré-flight do to-ldap executa e aprova o isolamento (users_filter + grupo)" || bad "pré-flight: $(tail -5 /tmp/plan.out)"
bash scripts/lldap-service-group.sh status > /dev/null 2>&1 && ok "grupo service-accounts continua correto" || bad "grupo"

echo "== F. rollback"
run --rollback; grep -q 'PLANO apenas' /tmp/run.out && [ "$(snap | sha256sum)" != "$(echo "$OLD_SNAP" | sha256sum)" ] && ok "--rollback sem --yes: só o plano, nada alterado" || bad "plano do rollback: $(tail -4 /tmp/run.out)"
printf 'GATEWAY_AUTH_BACKEND=ldap\n' >> $R/accessgateway.env
if run --rollback --yes; then bad "rollback com backend ldap aceito"; else grep -q 'backend atual é ldap' /tmp/run.out && ok "rollback recusado com backend ldap"; fi
sed -i '/GATEWAY_AUTH_BACKEND/d' $R/accessgateway.env
run --rollback --yes && grep -q 'RESULTADO: PASS' /tmp/run.out && [ "$(snap)" = "$OLD_SNAP" ] && ok "--rollback --yes: os 5 arquivos voltaram byte a byte" || bad "rollback: $(tail -6 /tmp/run.out)"
run --apply && grep -q 'RESULTADO: PASS' /tmp/run.out && ok "reaplicação depois do rollback" || bad "reapply"
run --check && ok "estado final: pacote instalado" || bad "check final"
echo
echo "RESULTADO: $PASS PASS, $FAIL FAIL"
[ "$FAIL" = 0 ]
