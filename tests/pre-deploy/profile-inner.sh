#!/usr/bin/env bash
# T09.10.8 — activate-profile.sh em contêiner root descartável com stubs de docker/curl: --check não altera nada; --apply instala o Authelia novo, acrescenta os blocos de perfil
# (idempotente, dono e modo preservados), recria só Authelia, API e BFF (sem build); --rollback e a reversão automática devolvem os arquivos EXATOS do backup. Dados fictícios.
set -u
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
CALLS=/tmp/calls.log; export CALLS
W=/tmp/agw; rm -rf "$W" /tmp/pkg /tmp/st; mkdir -p "$W/srv/app/authelia" "$W/srv/app/scripts" "$W/srv/secrets/authelia" "$W/etc" "$W/state" "$W/deploy" /tmp/pkg /tmp/st /etc/accessgateway/ca
cd /repo || exit 1
git show 99fd9dc:authelia/configuration.ldap.yml | tr -d '\r' > "$W/srv/app/authelia/configuration.ldap.yml"
git show 99fd9dc:authelia/configuration.yml | tr -d '\r' > "$W/srv/app/authelia/configuration.yml"
cp /repo/deploy/server/pre-deploy/activate-profile.sh /repo/deploy/server/pre-deploy/lib.sh /tmp/pkg/
# a versão que o roteiro instala (hashes fixos nele); a T10.1 altera o notificador depois
git show 0e9af19:authelia/configuration.ldap.yml | tr -d '\r' > /tmp/pkg/configuration.ldap.yml; git show 0e9af19:authelia/configuration.yml | tr -d '\r' > /tmp/pkg/configuration.yml
printf '#!/bin/sh\necho "oidc-clients-check: 10 verificações OK"\n' > "$W/srv/app/scripts/oidc-clients-check.sh"
: > "$W/srv/app/compose.yml"; : > "$W/srv/app/compose.lldap.yml"; : > "$W/srv/accessgateway.env"; : > "$W/deploy/compose.yml"; : > /etc/accessgateway/ca/caddy-root.crt
printf 'ASPNETCORE_ENVIRONMENT=Production\nAdminApi__Authentication__Audience=accessgateway-admin-api' > "$W/etc/api.env"   # sem newline final de propósito
printf 'Bff__ClientId=gateway-admin-bff\n' > "$W/etc/bff.env"
chmod 640 "$W/etc/api.env" "$W/etc/bff.env"; chown 1654:1654 "$W/etc/api.env"; chmod 644 "$W/etc/bff.env"
printf '%s' 0123456789abcdef0123456789abcdef > "$W/state/deployed-sha"
cp "$W/etc/api.env" /tmp/api.env.orig; cp "$W/etc/bff.env" /tmp/bff.env.orig
cp "$W/srv/app/authelia/configuration.ldap.yml" /tmp/ldap.orig; cp "$W/srv/app/authelia/configuration.yml" /tmp/file.orig

cat > /usr/bin/docker << 'EOS'
#!/bin/bash
echo "docker $*" >> "$CALLS"
bump() { echo $(( $(cat "/tmp/st/$1" 2> /dev/null || echo 0) + 1 )) > "/tmp/st/$1"; }
case "$*" in
  *"Health.Status"*) echo healthy ;;
  *"StartedAt"*) echo "T$(cat "/tmp/st/${*: -1}" 2> /dev/null || echo 0) 0" ;;
  "compose"*" up "*)
    case "$*" in *authelia*) bump accessgateway-authelia ;; esac
    case "$*" in *accessgateway-api*) bump accessgateway-app-accessgateway-api-1; bump accessgateway-app-accessgateway-bff-1 ;; esac ;;
  "run "*) exit "${STUB_VALIDATE:-0}" ;;
esac
exit 0
EOS
cat > /usr/bin/curl << 'EOS'
#!/bin/bash
echo "curl $*" >> "$CALLS"
all="$*"
if [[ "$all" == *"%{redirect_url}"* ]]; then
  if [ -n "${STUB_REJECT:-}" ] && [[ "$all" == *"client_id=$STUB_REJECT"* ]]; then printf '303 https://auth.home.doublesilva.com/?error=invalid_request'; else printf '302 https://auth.home.doublesilva.com/?flow=openid_connect&flow_id=abc'; fi
  exit 0
fi
active=0; grep -qF 'T09.10.8 perfil' /tmp/agw/etc/bff.env && active=1
case "$all" in
  *5700/api/me*) printf '%s' "${STUB_API_ME:-401}" ;;
  *5800/api/me*) if [ "$active" = 1 ]; then printf '%s' "${STUB_BFF_ME:-401}"; else printf 404; fi ;;
  *5700/health/ready*) printf 200 ;;
  *5800/bff/user*) printf 401 ;;
  *5800/api/admin/users*) printf 401 ;;
  *saldo360.home.doublesilva.com*) printf 200 ;;
  *) printf 200 ;;
esac
EOS
printf '#!/bin/sh\necho "$3"\n' > /usr/bin/python3
chmod +x /usr/bin/docker /usr/bin/curl /usr/bin/python3

export AGW_ROOT="$W/srv" AGW_APP_ETC="$W/etc" AGW_DEPLOY_STATE="$W/state" AGW_APP_COMPOSE="$W/deploy/compose.yml" AGW_PROFILE_BACKUP="$W/backup" OIDC_STATE_UNUSED=1
S=/tmp/pkg/activate-profile.sh
run() { : > "$CALLS"; OUTF=/tmp/out.$$; "$@" > "$OUTF" 2>&1; RC=$?; }
same() { cmp -s "$1" "$2"; }
orig_ok() { same "$W/etc/api.env" /tmp/api.env.orig && same "$W/etc/bff.env" /tmp/bff.env.orig && same "$W/srv/app/authelia/configuration.ldap.yml" /tmp/ldap.orig && same "$W/srv/app/authelia/configuration.yml" /tmp/file.orig; }

echo "== --check"
run bash "$S" --check
{ [ "$RC" = 0 ] && grep -q "CHECK concluído: nada foi alterado" "$OUTF" && orig_ok && ! grep -qE "^docker compose" "$CALLS"; } && ok "--check aprova o estado atual e não altera nada (arquivos idênticos, nenhuma recriação)" || { bad "--check (rc=$RC)"; grep -E "FALHA|RECUSADO" "$OUTF"; }
STUB_API_ME=404 run bash "$S" --check
{ [ "$RC" = 1 ] && grep -q "ANTES" "$OUTF" && orig_ok; } && ok "--check recusa quando a API implantada ainda não tem /api/me (Deploy da release primeiro)" || bad "--check sem /api/me (rc=$RC)"
printf '# alterado\n' >> "$W/srv/app/authelia/configuration.yml"; run bash "$S" --check
{ [ "$RC" = 1 ] && grep -q "DESCONHECIDO" "$OUTF"; } && ok "--check recusa configuração instalada desconhecida" || bad "hash desconhecido aceito (rc=$RC)"
cp /tmp/file.orig "$W/srv/app/authelia/configuration.yml"
STUB_REJECT=saldo360 run bash "$S" --check
{ [ "$RC" = 1 ] && grep -q "saldo360 NÃO aceito" "$OUTF"; } && ok "--check recusa quando um cliente existente já não é aceito" || bad "cliente recusado não detectado (rc=$RC)"
printf '\nAdminApi__Profile__Audience=x\n' >> "$W/etc/api.env"; run bash "$S" --check
{ [ "$RC" = 1 ] && grep -q "FORA do bloco" "$OUTF"; } && ok "--check recusa configuração de perfil fora do bloco gerenciado" || { bad "fora do bloco aceito (rc=$RC)"; grep -E "FALHA|RECUSADO|CHECK" "$OUTF"; }
cp /tmp/api.env.orig "$W/etc/api.env"; chmod 640 "$W/etc/api.env"; chown 1654:1654 "$W/etc/api.env"

echo "== --apply"
run bash "$S" --apply
{ [ "$RC" = 0 ] && grep -q "RESULTADO (profile): OK" "$OUTF"; } && ok "--apply conclui sem falhas" || { bad "--apply (rc=$RC)"; grep -E "FALHA" "$OUTF"; }
{ [ "$(sha256sum "$W/srv/app/authelia/configuration.ldap.yml" | cut -c1-12)" = 5aec15db0f14 ] && [ "$(sha256sum "$W/srv/app/authelia/configuration.yml" | cut -c1-12)" = 2d078f9ec2ea ]; } && ok "Authelia: arquivos = hashes aprovados" || bad "hashes do Authelia"
[ "$(grep -c 'T09.10.8 perfil (activate' "$W/etc/api.env")" = 1 ] && grep -q '^AdminApi__Profile__Clients__1__ClientId=saldo360$' "$W/etc/api.env" && grep -q '^AdminApi__Profile__Clients__0__Attributes__1=cpf:write$' "$W/etc/api.env" && grep -q '^Bff__ProfileEnabled=true$' "$W/etc/bff.env" && ok "api.env e bff.env com o bloco de perfil (uma vez)" || bad "blocos"
[ "$(head -n 2 "$W/etc/api.env")" = "$(cat /tmp/api.env.orig)" ] && ok "o conteúdo anterior do api.env foi preservado (inclusive a linha sem newline final)" || bad "conteúdo anterior alterado"
{ [ "$(stat -c '%a %u' "$W/etc/api.env")" = "640 1654" ] && [ "$(stat -c '%a' "$W/etc/bff.env")" = 644 ]; } && ok "dono e modo dos .env preservados" || bad "dono/modo: $(stat -c '%a %u' "$W/etc/api.env")"
{ grep -E "^docker compose" "$CALLS" | grep -q "force-recreate authelia" && grep -E "^docker compose -p accessgateway-app" "$CALLS" | grep -q "up -d --no-deps --force-recreate accessgateway-api accessgateway-bff" && ! grep -qE " (build|down|rm) " "$CALLS"; } && ok "recriou só Authelia, API e BFF (sem build, down ou rm)" || bad "comandos docker"
{ [ "$(stat -c %a "$W/backup")" = 700 ] && [ -s "$W/backup/api.env.prev" ] && same "$W/backup/api.env.prev" /tmp/api.env.orig && same "$W/backup/configuration.ldap.yml.prev" /tmp/ldap.orig; } && ok "backup 0700 com os arquivos anteriores idênticos" || bad "backup"
run bash "$S" --apply
{ [ "$RC" = 0 ] && grep -q "Nada a fazer" "$OUTF" && ! grep -qE "^docker compose" "$CALLS" && [ "$(grep -c 'T09.10.8 perfil (activate' "$W/etc/api.env")" = 1 ] && [ "$(grep -c '^Bff__ProfileEnabled' "$W/etc/bff.env")" = 1 ]; } && ok "--apply repetido é idempotente (um único bloco)" || { bad "idempotência (rc=$RC)"; grep -E "FALHA|RECUSADO" "$OUTF"; }

echo "== --rollback"
run bash "$S" --rollback
{ [ "$RC" = 0 ] && grep -q "RESULTADO (profile-rollback): OK" "$OUTF" && orig_ok; } && ok "--rollback devolve os arquivos EXATOS do backup (Authelia, api.env, bff.env)" || { bad "--rollback (rc=$RC)"; grep FALHA "$OUTF"; }

echo "== reversão automática"
rm -rf "$W/backup"; STUB_BFF_ME=500 run bash "$S" --apply
{ [ "$RC" = 1 ] && grep -q "executando a reversão automática" "$OUTF" && orig_ok; } && ok "falha de verificação depois da mudança ⇒ reversão automática para os arquivos originais" || { bad "reversão automática (rc=$RC)"; grep -E "FALHA|RECUSADO|reversão" "$OUTF"; }
rm -rf "$W/backup"; STUB_REJECT=gateway-admin-bff run bash "$S" --apply
{ [ "$RC" = 1 ] && orig_ok; } && ok "(--check embutido) cliente do BFF recusado antes de qualquer mudança ⇒ nada alterado" || { bad "recusa prévia (rc=$RC)"; grep -E "FALHA|RECUSADO" "$OUTF"; }
run bash "$S" --bogus
[ "$RC" = 2 ] && ok "modo desconhecido ⇒ uso (2)" || bad "modo desconhecido (rc=$RC)"

printf '\nRESULTADO perfil: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
