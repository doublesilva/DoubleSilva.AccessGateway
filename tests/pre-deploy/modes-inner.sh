#!/usr/bin/env bash
# T09.10.7 (correção) — Executado como ROOT dentro de um contêiner descartável (stubs de docker/restic/systemctl/curl em /usr/bin, que é o PATH fixo dos roteiros).
# Prova que cada modo executa SÓ o que lhe cabe: `finish` é terminal; backup.sh --check/--verify nunca chegam às operações de --apply (instalação, dump, snapshot);
# post-deploy-check.sh --baseline só registra o baseline. Inclui sucesso e falha (códigos de saída) e que --apply/--verify continuam completos.
set -u
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
CALLS=/tmp/calls.log; export CALLS
S=/repo/deploy/server/pre-deploy

# ---------- ambiente de mentira ----------
mkdir -p /etc/home-server-backup /etc/accessgateway/app/secrets/api/cpf-encryption /var/backups/accessgateway-db/daily /usr/local/sbin /etc/systemd/system /mnt/bk
cat > /etc/home-server-backup/backup.conf << 'EOC'
BACKUP_MOUNT="/mnt/bk"
BACKUP_TAG="home-server-v2"
RESTIC_REPOSITORY="/mnt/bk/r"
RESTIC_PASSWORD_FILE="/root/.pw"
RESTIC_CACHE_DIR="/tmp/rc"
BACKUP_PATHS=(
  /home/diego/containers
  /srv/accessgateway
  /etc/accessgateway
  /etc/homeautomation
  /usr/local/sbin
  /etc/systemd/system
)
EOC
chmod 600 /etc/home-server-backup/backup.conf
for f in cpf-encryption/k2026a.key cpf-hmac.key idempotency-hmac.key; do head -c 44 /dev/urandom | base64 -w0 > "/etc/accessgateway/app/secrets/api/$f"; done
chmod 700 /var/backups/accessgateway-db /var/backups/accessgateway-db/daily; head -c 777 /dev/urandom > /var/backups/accessgateway-db/daily/accessgateway-20261022T171348Z.dump; chmod 600 /var/backups/accessgateway-db/daily/*.dump
cat > /usr/bin/restic << 'EOS'
#!/bin/bash
echo "restic $*" >> "$CALLS"
a=("$@"); [ "${a[0]:-}" = --cache-dir ] && a=("${a[@]:2}")
case "${a[0]:-}" in
  snapshots) echo "ff2665b5  2026-10-22 17:13:48  home-server  home-server-v2  /etc/accessgateway" ;;
  ls)
    case "$*" in *--help*) echo "      --recursive   include files in subfolders"; exit 0 ;; esac
    [ -z "${STUB_SNAP_EMPTY:-}" ] || exit 0
    dir=${a[-1]}; find "$dir" -type f -printf '-rw-------     0     0 %s 2026-10-22 17:13:48 %p\n' ;;
  restore) t=""; while [ $# -gt 0 ]; do [ "$1" = --target ] && t=$2; shift; done; for f in /etc/accessgateway/app/secrets/api/cpf-encryption/*.key /etc/accessgateway/app/secrets/api/cpf-hmac.key /etc/accessgateway/app/secrets/api/idempotency-hmac.key; do mkdir -p "$t$(dirname "$f")"; cp "$f" "$t$f"; done ;;
  *) ;;
esac
EOS
cat > /usr/bin/systemctl << 'EOS'
#!/bin/bash
echo "systemctl $*" >> "$CALLS"
case "$1" in is-enabled) exit 1 ;; list-timers) echo "NEXT"; echo "Fri 02:34 accessgateway-db-dump.timer" ;; *) exit 0 ;; esac
EOS
cat > /usr/bin/docker << 'EOS'
#!/bin/bash
echo "docker $*" >> "$CALLS"
case "$1" in
  ps) printf 'homeautomation-api-1\nsaldo360-api-1\njarvis-jarvis-api-1\naccessgateway-caddy\n' ;;
  inspect) echo "${STUB_STARTED:-2026-10-20T15:00:00Z} 0 running" ;;
esac
exit 0
EOS
cat > /usr/bin/curl << 'EOS'
#!/bin/bash
echo "curl $*" >> "$CALLS"
printf '200'
EOS
chmod +x /usr/bin/restic /usr/bin/systemctl /usr/bin/docker /usr/bin/curl
CONF_SHA=$(sha256sum /etc/home-server-backup/backup.conf | cut -d' ' -f1)
snap_state() { find /usr/local/sbin /etc/systemd/system /etc/home-server-backup /var/backups -type f -printf '%p %s\n' | sort | sha256sum | cut -d' ' -f1; }
run() { : > "$CALLS"; OUTF=/tmp/out.$$; "$@" > "$OUTF" 2>&1; RC=$?; }

echo "== finish (lib.sh) é terminal"
cat > /tmp/f1.sh << 'EOS'
. /repo/deploy/server/pre-deploy/lib.sh
ok "tudo certo"
finish teste
echo "DEPOIS_DO_FINISH"
EOS
cat > /tmp/f2.sh << 'EOS'
. /repo/deploy/server/pre-deploy/lib.sh
bad "algo falhou"
finish teste
echo "DEPOIS_DO_FINISH"
EOS
run bash /tmp/f1.sh; { [ "$RC" = 0 ] && ! grep -q DEPOIS_DO_FINISH "$OUTF" && grep -q "RESULTADO (teste): OK" "$OUTF"; } && ok "finish com sucesso: exit 0 e NADA executa depois" || bad "finish sucesso (rc=$RC): $(cat "$OUTF")"
run bash /tmp/f2.sh; { [ "$RC" = 1 ] && ! grep -q DEPOIS_DO_FINISH "$OUTF"; } && ok "finish com falha: exit 1 e NADA executa depois" || bad "finish falha (rc=$RC)"

echo "== backup.sh --check"
B0=$(snap_state)
run bash "$S/backup.sh" --check
[ "$RC" = 0 ] && grep -q "RESULTADO (backup): OK" "$OUTF" && ok "--check: exit 0 e resultado OK" || { bad "--check (rc=$RC)"; tail -n 5 "$OUTF"; }
grep -q "CHECK concluído: nada foi alterado" "$OUTF" && ok "--check terminou no ponto previsto" || bad "--check não chegou ao fim do check"
! grep -qE "== instalação do dump diário|== cobertura do restic|== dump consistente|== snapshot do restic|Cópia OFFLINE" "$OUTF" && ok "--check NÃO executou nenhuma seção de --apply" || bad "--check executou seções de --apply"
WRITE_SYS='^systemctl (start|enable|disable|restart|daemon-reload)'; WRITE_RESTIC='^restic( --cache-dir [^ ]+)? (backup|forget|init|prune|unlock|rewrite)'
! grep -qE "$WRITE_SYS|$WRITE_RESTIC|^restic( --cache-dir [^ ]+)? restore|^dump-stub|accessgateway-db-dump --" "$CALLS" && ok "--check não iniciou serviço, snapshot nem restauração (chamadas, só leitura: $(grep -c . "$CALLS"))" || bad "--check chamou operação de escrita: $(grep -E "$WRITE_SYS|$WRITE_RESTIC|^dump-stub" "$CALLS")"
[ ! -e /usr/local/sbin/accessgateway-db-dump ] && [ ! -e /etc/systemd/system/accessgateway-db-dump.timer ] && [ "$(sha256sum /etc/home-server-backup/backup.conf | cut -d' ' -f1)" = "$CONF_SHA" ] && [ "$(snap_state)" = "$B0" ] && ok "--check: nenhum arquivo criado ou alterado (script, units, backup.conf, dumps)" || bad "--check alterou o servidor"

echo "== backup.sh --check com falha (backup.conf ausente)"
mv /etc/home-server-backup/backup.conf /tmp/backup.conf.bak
run bash "$S/backup.sh" --check
{ [ "$RC" = 1 ] && grep -q "RESULTADO (backup): [0-9]* FALHA" "$OUTF" && ! grep -q "== instalação" "$OUTF"; } && ok "--check com falha: exit 1 e nada além disso" || bad "--check falha (rc=$RC)"
mv /tmp/backup.conf.bak /etc/home-server-backup/backup.conf

echo "== backup.sh --verify"
B0=$(snap_state)
run bash "$S/backup.sh" --verify
[ "$RC" = 0 ] && grep -q "RESULTADO (backup-verify): OK" "$OUTF" && ok "--verify: exit 0 e resultado OK" || { bad "--verify (rc=$RC)"; tail -n 6 "$OUTF"; }
grep -q "pertence ao snapshot ff2665b5" "$OUTF" && grep -q "chaves (cifra do CPF, HMAC do CPF, HMAC da idempotência)" "$OUTF" && ok "--verify conferiu o dump (caminho e tamanho) e as chaves no snapshot" || bad "--verify sem as conferências"
! grep -qE "== instalação do dump diário|== cobertura do restic|== dump consistente|== snapshot do restic|Cópia OFFLINE|CHECK concluído" "$OUTF" && ok "--verify NÃO executou instalação, dump, snapshot nem outra seção de --apply" || bad "--verify executou seção de --apply"
! grep -qE "$WRITE_SYS|$WRITE_RESTIC|^dump-stub|accessgateway-db-dump --" "$CALLS" && ok "--verify não chamou systemctl start/enable, restic backup/forget/init nem o script de dump (só leitura e restauração temporária das chaves)" || bad "--verify chamou operação proibida: $(grep -E "$WRITE_SYS|$WRITE_RESTIC|^dump-stub" "$CALLS")"
[ ! -e /usr/local/sbin/accessgateway-db-dump ] && [ ! -e /etc/systemd/system/accessgateway-db-dump.timer ] && [ "$(sha256sum /etc/home-server-backup/backup.conf | cut -d' ' -f1)" = "$CONF_SHA" ] && [ "$(snap_state)" = "$B0" ] && ok "--verify: nenhum arquivo criado ou alterado no servidor" || bad "--verify alterou o servidor"
[ -z "$(ls -d /root/.agw-restore.* 2> /dev/null)" ] && ok "--verify: o diretório temporário da restauração das chaves foi destruído" || bad "sobrou diretório temporário"

echo "== backup.sh --verify com falha (dump ausente do snapshot)"
STUB_SNAP_EMPTY=1 run bash "$S/backup.sh" --verify
{ [ "$RC" = 1 ] && grep -q "NÃO está no snapshot" "$OUTF" && ! grep -qE "== instalação|== dump consistente|== snapshot do restic|Cópia OFFLINE" "$OUTF" && ! grep -qE "$WRITE_SYS|$WRITE_RESTIC|^dump-stub" "$CALLS"; } && ok "--verify com falha: exit 1, falha apontada e NENHUMA operação de --apply" || bad "--verify falha (rc=$RC)"
[ "$(snap_state)" = "$B0" ] && ok "--verify com falha também não alterou nada" || bad "--verify falha alterou o servidor"

echo "== backup.sh --apply preservado (ordem das operações; dump simulado)"
rm -rf /tmp/srv && mkdir -p /tmp/srv && cp -r /repo/deploy/server/. /tmp/srv/
cat > /tmp/srv/accessgateway-db-dump << 'EOS'
#!/bin/bash
echo "dump-stub $*" >> "$CALLS"
case "$1" in --dump) head -c 555 /dev/urandom > /var/backups/accessgateway-db/daily/accessgateway-20261022T181818Z.dump; chmod 600 /var/backups/accessgateway-db/daily/accessgateway-20261022T181818Z.dump ;; esac
exit 0
EOS
chmod +x /tmp/srv/accessgateway-db-dump
run bash /tmp/srv/pre-deploy/backup.sh --apply
[ "$RC" = 0 ] && grep -q "RESULTADO (backup): OK" "$OUTF" && ok "--apply: exit 0" || { bad "--apply (rc=$RC)"; tail -n 8 "$OUTF"; }
seq=$(grep -E "^(systemctl (daemon-reload|enable|start)|dump-stub)" "$CALLS" | sed -E 's/ --now.*//; s/systemctl enable.*/enable/; s/systemctl start.*/start/; s/systemctl daemon-reload.*/reload/; s/dump-stub (.*)/dump \1/' | tr '\n' '|')
[ "$seq" = "reload|enable|dump --dump|dump --restore-test|start|" ] && ok "--apply: ordem preservada (units -> timer -> dump -> restauração isolada -> snapshot)" || bad "ordem do --apply: $seq"
[ -x /usr/local/sbin/accessgateway-db-dump ] && [ -f /etc/systemd/system/accessgateway-db-dump.timer ] && ok "--apply instalou o script de dump e as units" || bad "--apply não instalou"
grep -qx "  /var/backups/accessgateway-db" /etc/home-server-backup/backup.conf && ls /etc/home-server-backup/backup.conf.prev-* > /dev/null 2>&1 && ok "--apply acrescentou o caminho ao backup.conf com cópia do original" || bad "--apply não atualizou o backup.conf"
grep -q "Cópia OFFLINE das chaves" "$OUTF" && grep -q "pertence ao snapshot" "$OUTF" && ok "--apply chegou ao fim e fez as provas de recuperação" || bad "--apply incompleto"

echo "== post-deploy-check.sh --baseline"
export AGW_PD_BASELINE=/tmp/base.txt; rm -f "$AGW_PD_BASELINE"
run bash "$S/post-deploy-check.sh" --baseline
[ "$RC" = 0 ] && grep -q "RESULTADO (baseline): OK" "$OUTF" && ok "--baseline: exit 0" || { bad "--baseline (rc=$RC)"; cat "$OUTF"; }
[ -s "$AGW_PD_BASELINE" ] && [ "$(stat -c %a "$AGW_PD_BASELINE")" = 600 ] && [ "$(grep -c '^container' "$AGW_PD_BASELINE")" -ge 3 ] && [ "$(grep -c '^host' "$AGW_PD_BASELINE")" -ge 8 ] && ok "baseline gravado (0600): $(grep -c '^container' "$AGW_PD_BASELINE") contêineres e $(grep -c '^host' "$AGW_PD_BASELINE") hosts" || bad "baseline incompleto"
! grep -qE "^== (app|db|auth|oidc|others|route)" "$OUTF" && ok "--baseline NÃO iniciou nenhuma verificação pós-Deploy" || bad "--baseline executou verificações"
! grep -qE "127\.0\.0\.1:(5700|5800)|/api/|/bff/" "$CALLS" && ok "--baseline não fez nenhuma requisição à API/BFF (só aos hosts do Caddy)" || bad "--baseline chamou API/BFF"
! grep -qE "^docker (exec|run|compose|stop|rm|restart)" "$CALLS" && ok "--baseline só leu o estado (docker ps/inspect)" || bad "--baseline chamou docker com escrita"
echo "== post-deploy-check.sh --baseline com falha (sem root)"
rm -f /tmp/base2.txt; : > "$CALLS"; setpriv --reuid=1000 --regid=1000 --clear-groups env AGW_PD_BASELINE=/tmp/base2.txt bash "$S/post-deploy-check.sh" --baseline > /tmp/o2 2>&1; rc2=$?
{ [ "$rc2" = 1 ] && [ ! -e /tmp/base2.txt ] && ! grep -qE "^== (app|db|auth)" /tmp/o2; } && ok "--baseline sem root: exit 1, nada gravado, nenhuma verificação" || bad "--baseline sem root (rc=$rc2)"

echo "== post-deploy-check.sh --verify preservado"
run bash "$S/post-deploy-check.sh" --verify others
[ "$RC" = 0 ] && grep -q "RESULTADO (verify): OK" "$OUTF" && grep -q "== others" "$OUTF" && ok "--verify others: compara com o baseline (exit 0)" || { bad "--verify others (rc=$RC)"; tail -n 6 "$OUTF"; }
STUB_STARTED=2026-10-22T20:00:00Z run bash "$S/post-deploy-check.sh" --verify others
{ [ "$RC" = 1 ] && grep -q "mudou: antes" "$OUTF"; } && ok "--verify detecta contêiner reiniciado em relação ao baseline (exit 1)" || bad "--verify não detectou mudança (rc=$RC)"
run bash "$S/post-deploy-check.sh" --verify app
grep -q "== app" "$OUTF" && ok "--verify executa as seções pedidas (app)" || bad "--verify sem seção"

echo "== post-deploy-check.sh --verify oidc (BFF emulado: só aceita o domínio HTTPS esperado via Host e cabeçalhos do proxy)"
cp /usr/bin/curl /tmp/curl.generic
cat > /usr/bin/curl << 'EOS'
#!/bin/bash
echo "curl $*" >> "$CALLS"
case "$*" in *"/bff/login"*) ;; *) printf '200'; exit 0 ;; esac
host=0; proto=0; fhost=0
for ((i = 1; i <= $#; i++)); do
  if [ "${!i}" = -H ]; then j=$((i + 1)); case "${!j}" in "Host: gateway.home.doublesilva.com") host=1 ;; "X-Forwarded-Proto: https") proto=1 ;; "X-Forwarded-Host: gateway.home.doublesilva.com") fhost=1 ;; esac; fi
  case "${!i}" in -L | --location) echo "SEGUIU O REDIRECIONAMENTO" >> "$CALLS" ;; esac
done
if [ $((host + proto + fhost)) -ne 3 ] || [ "${STUB_BFF:-}" = erro ]; then printf 'HTTP/1.1 500 Internal Server Error\r\n\r\n'; exit 0; fi
loc='https://auth.home.doublesilva.com/api/oidc/authorization?client_id=gateway-admin-bff&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc'
ck1='.AspNetCore.OpenIdConnect.Nonce.x=v; path=/signin-oidc; secure; samesite=lax; httponly'
ck2='.AspNetCore.Correlation.x=v; path=/signin-oidc; secure; samesite=lax; httponly'
case "${STUB_BFF:-}" in
  sem-secure) ck2='.AspNetCore.Correlation.x=v; path=/; samesite=lax; httponly' ;;
  sem-httponly) ck2='.AspNetCore.Correlation.x=v; path=/; secure; samesite=lax' ;;
  samesite-none) ck2='.AspNetCore.Correlation.x=v; path=/; secure; samesite=none; httponly' ;;
  sem-cookie) ck1=; ck2= ;;
  sem-par) loc='https://auth.home.doublesilva.com/api/oidc/authorization?client_id=gateway-admin-bff&state=x' ;;
  location-errado) loc='https://outro.example/api/oidc/authorization?client_id=gateway-admin-bff&request_uri=x' ;;
esac
code=302; [ "${STUB_BFF:-}" = status-200 ] && code=200
printf 'HTTP/1.1 %s Found\r\nLocation: %s\r\n' "$code" "$loc"
[ -z "$ck1" ] || printf 'Set-Cookie: %s\r\n' "$ck1"
[ -z "$ck2" ] || printf 'Set-Cookie: %s\r\n' "$ck2"
printf '\r\n'
EOS
chmod +x /usr/bin/curl
run bash "$S/post-deploy-check.sh" --verify oidc
{ [ "$RC" = 0 ] && grep -q "= 302" "$OUTF" && grep -q "Location aponta" "$OUTF" && grep -q "Secure" "$OUTF" && grep -q "HttpOnly" "$OUTF" && grep -q "SameSite=Lax" "$OUTF" && ! grep -q "SEGUIU" "$CALLS" && ! grep -qE ' -L | --location' "$CALLS"; } && ok "oidc: /bff/login com Host e X-Forwarded-* do domínio HTTPS = 302 ao Authelia com PAR; cookies Secure, HttpOnly e SameSite=Lax; redirecionamento não seguido" || { bad "oidc no caminho feliz (rc=$RC)"; tail -n 8 "$OUTF"; }
for m in erro status-200 sem-par location-errado sem-secure sem-httponly samesite-none sem-cookie; do
  STUB_BFF=$m run bash "$S/post-deploy-check.sh" --verify oidc
  [ "$RC" = 1 ] && grep -q '^\[FALHA\]' "$OUTF" && ok "oidc: falha real detectada ($m): exit 1" || { bad "oidc não detectou $m (rc=$RC)"; tail -n 4 "$OUTF"; }
done
cp /tmp/curl.generic /usr/bin/curl; chmod +x /usr/bin/curl

printf '\nRESULTADO modos: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
