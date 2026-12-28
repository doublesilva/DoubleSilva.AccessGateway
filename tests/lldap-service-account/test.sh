#!/usr/bin/env bash
# T09.3.9a.6 — scripts/lldap-service-account.sh e o monitor (lldap-health-push) contra um LLDAP REAL descartável:
# compose.yml real + tests/lldap/compose.test.yml (container agldaptest-lldap, rede interna), GATEWAY_ROOT temporário,
# segredos e dados fictícios. Nunca toca accessgateway-*; não acessa o servidor.
#   1 status antes (sem alterar)      5 permissão mínima (sem criar usuários; troca senha de outro)
#   2 apply (conta, grupo, segredo)   6 reinício simulado (docker restart) → persiste
#   3 idempotência                    7 monitor: up / down por motivo; independente do Authelia
#   4 bind LDAP real (3890)           8 revert (guarda do backend ldap), varredura de vazamentos
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOST_REPO=$(pwd -W 2> /dev/null || pwd)
T=.tmp/svc-account-test
R="$T/srv/accessgateway"
ROOT="$HOST_REPO/$R"
C=agldaptest-lldap
DC=(docker compose -p agldaptest -f compose.yml -f tests/lldap/compose.test.yml --profile lldap)
PASS=0
FAIL=0
jq() { docker exec -i "$C" jq "$@"; }   # sem jq no host (Windows): usa o do container
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
check() { local d=$1; shift; if "$@" > /dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
dc() { GATEWAY_ROOT="$ROOT" "${DC[@]}" "$@"; }

REAL=0
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] && REAL=1
ENVV=(GATEWAY_ROOT="$ROOT" GREEN_LLDAP="$C" GATEWAY_ENV_FILE="$ROOT/accessgateway.env")
[ "$REAL" = 1 ] || ENVV+=(ALLOW_NON_ROOT=1)
sa() { env "${ENVV[@]}" bash "${SA_SCRIPT:-scripts/lldap-service-account.sh}" "$@"; }   # SA_SCRIPT: cópia com o common.sh INSTALADO (d940161)
LOG="$T/scripts.log"
sal() { sa "$@" 2>&1 | tee -a "$LOG"; return "${PIPESTATUS[0]}"; }
mon() { env "${ENVV[@]}" LLDAP_MONITOR_DRY_RUN=1 bash infra/lldap-monitor/lldap-health-push 2>&1 | tee -a "$LOG"; return "${PIPESTATUS[0]}"; }

cleanup() {
  [ -n "${KEEP_STACK:-}" ] || dc down -v --remove-orphans > /dev/null 2>&1 || true
  [ -n "${KEEP_TMP:-}" ] || rm -rf "$T"
}
trap cleanup EXIT
rm -rf "$T"; mkdir -p "$R/data/lldap" "$R/secrets/lldap" "$R/secrets/authelia"
: > "$LOG"
ADMIN_PW=Admin-Ficticio-123
printf %s "seed-ficticia-0123456789abcdef0123456789abcdef0123456789abcdef" > "$R/secrets/lldap/KEY_SEED"
printf %s jwt-ficticio-0123456789abcdef0123456789 > "$R/secrets/lldap/JWT_SECRET"
printf %s "$ADMIN_PW" > "$R/secrets/lldap/ADMIN_PASSWORD"
if [ "$REAL" = 1 ]; then chown -R 1000:1000 "$R/data/lldap" "$R/secrets/lldap"; chmod 700 "$R/data/lldap"; chmod 500 "$R/secrets/lldap"; chmod 400 "$R/secrets/lldap"/*; fi
printf 'GATEWAY_MODE=lab\n' > "$R/accessgateway.env"

echo "== sobe o LLDAP descartável"
dc up -d --wait --wait-timeout 90 lldap > "$T/up.log" 2>&1 && ok "LLDAP sobe healthy (container $C)" || { bad "LLDAP não subiu: $(tail -3 "$T/up.log")"; exit 1; }
PW="$R/secrets/authelia/LDAP_PASSWORD"
fingerprint() { docker exec "$C" sh -c 'jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token'; }
gqlq() { printf '%s' "$1" | docker exec -i -e T="$(fingerprint)" "$C" sh -c 'curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql'; }
users_list() { gqlq '{"query":"{users{id}}"}' | jq -r '[.data.users[].id]|sort|join(",")'; }
groups_list() { gqlq '{"query":"{groups{displayName}}"}' | jq -r '[.data.groups[].displayName]|sort|join(",")'; }

# conta fictícia "alvo" para provar a troca de senha pela conta técnica
gqlq '{"query":"mutation{createUser(user:{id:\"alvo\",email:\"alvo@example.test\",displayName:\"Alvo\"}){id}}"}' > /dev/null
U0=$(users_list); G0=$(groups_list)

echo "== 1. status antes (somente leitura)"
if sal status > "$T/s1.log" 2>&1; then bad "status deveria acusar falta antes do apply"; else grep -q 'LDAP_PASSWORD ausente' "$T/s1.log" && grep -q 'conta authelia não existe' "$T/s1.log" && ok "status antes: acusa segredo e conta ausentes (exit 1)" || bad "status antes: $(cat "$T/s1.log")"; fi
[ ! -e "$PW" ] && [ "$(users_list)" = "$U0" ] && ok "status não criou segredo nem conta" || bad "status alterou algo"
mon > "$T/m0.log" 2>&1 && bad "monitor deveria dar down sem a conta" || { grep -q 'senha-de-servico-ausente' "$T/m0.log" && ok "monitor antes do apply: down (senha-de-servico-ausente)" || bad "monitor antes: $(tail -2 "$T/m0.log")"; }

echo "== 2. apply"
sal apply > "$T/a1.log" 2>&1 && ok "apply termina com sucesso" || bad "apply: $(tail -3 "$T/a1.log")"
[ "$(wc -c < "$PW")" = 48 ] && ok "LDAP_PASSWORD gerado com 48 caracteres" || bad "tamanho do LDAP_PASSWORD"
if [ "$REAL" = 1 ]; then [ "$(stat -c '%U:%G %a' "$PW")" = "root:root 600" ] && ok "LDAP_PASSWORD root:root 600" || bad "modo do LDAP_PASSWORD: $(stat -c '%U:%G %a' "$PW")"
else ok "LDAP_PASSWORD criado (modo verificado só no Linux/root: o laboratório Windows não tem modos reais)"; fi
[ "$(users_list)" = "$(printf '%s\n' admin alvo authelia | sort | paste -sd, -)" ] && ok "usuários: só authelia foi criada (admin e alvo intactos)" || bad "usuários: $(users_list)"
[ "$(groups_list)" = "$G0" ] && ok "nenhum grupo criado (home-admin/home-user/gateway-disabled ficam para a migração)" || bad "grupos mudaram: $(groups_list)"
GRP=$(gqlq '{"query":"{user(userId:\"authelia\"){groups{displayName}}}"}' | jq -r '[.data.user.groups[].displayName]|join(",")')
[ "$GRP" = lldap_password_manager ] && ok "conta authelia: somente lldap_password_manager (sem lldap_admin)" || bad "grupos da conta: $GRP"
sal status > "$T/s2.log" 2>&1 && ok "status depois: tudo OK" || bad "status depois: $(cat "$T/s2.log")"

echo "== 3. idempotência"
SHA1=$(sha256sum "$PW" | cut -d' ' -f1)
sal apply > "$T/a2.log" 2>&1 && [ "$(sha256sum "$PW" | cut -d' ' -f1)" = "$SHA1" ] && grep -q 'já existe' "$T/a2.log" && ! grep -q 'criada\|gerado' "$T/a2.log" \
  && ok "reexecução: nada recriado, segredo mantido, bind OK" || bad "idempotência: $(tail -4 "$T/a2.log")"
[ "$(users_list)" = "$(printf '%s\n' admin alvo authelia | sort | paste -sd, -)" ] && ok "reexecução não duplicou nem alterou usuários" || bad "usuários após reexecução"

echo "== 3b. o grupo service-accounts (isolamento, T09.3.9b.2) é compatível com o mínimo privilégio"
gqlq '{"query":"mutation{createGroup(name:\"service-accounts\"){id}}"}' > /dev/null
SGID=$(gqlq '{"query":"{groups{id displayName}}"}' | jq -r '.data.groups[] | select(.displayName == "service-accounts") | .id')
gqlq "{\"query\":\"mutation{addUserToGroup(userId:\\\"authelia\\\",groupId:$SGID){ok}}\"}" > /dev/null
sal status > "$T/s2b.log" 2>&1 && ok "status continua OK com a conta também em service-accounts" || bad "status com service-accounts: $(cat "$T/s2b.log")"
sal apply > "$T/a2b.log" 2>&1 && ! grep -qE 'criada|gerado|definida' "$T/a2b.log" && ok "apply continua idempotente (não recusa nem remove service-accounts)" || bad "apply com service-accounts: $(tail -3 "$T/a2b.log")"
gqlq "{\"query\":\"mutation{removeUserFromGroup(userId:\\\"authelia\\\",groupId:$SGID){ok}}\"}" > /dev/null

echo "== 4. bind LDAP real na porta 3890 (cliente Python na rede interna)"
BIND=$(cat <<'EOF'
import socket, sys
host, dn = sys.argv[1], sys.argv[2]
pw = sys.stdin.read().encode()
d = dn.encode()
body = b"\x02\x01\x03" + bytes([4, len(d)]) + d + bytes([0x80, len(pw)]) + pw
op = bytes([0x60, len(body)]) + body
msg = b"\x02\x01\x01" + op
s = socket.create_connection((host, 3890), timeout=5)
s.sendall(bytes([0x30, len(msg)]) + msg)
r = s.recv(512)
i = r.index(b"\x61")
print(r[i + 4])
EOF
)
ldap_code() { # senha pela entrada padrão → código LDAP (0 = sucesso, 49 = credenciais inválidas)
  docker run --rm -i --network agldaptest_internal python:3.12-slim python -I -c "$BIND" "$C" "uid=authelia,ou=people,dc=home,dc=doublesilva,dc=com" 2> /dev/null
}
[ "$(ldap_code < "$PW")" = 0 ] && ok "bind LDAP independente (BER direto) com LDAP_PASSWORD: sucesso (código 0)" || bad "bind LDAP independente"
[ "$(printf %s senha-errada-qualquer | ldap_code)" = 49 ] && ok "bind LDAP com senha errada: recusado (49)" || bad "bind com senha errada"
sa status > /dev/null 2>&1 && ok "o bind do próprio script (nc no container) concorda com o cliente independente" || bad "bind do script"

echo "== 5. permissão mínima da conta técnica"
TOK=$(docker exec -i -e U=authelia "$C" sh -c 'P=$(cat); jq -n --arg u "$U" --arg p "$P" "{username:\$u,password:\$p}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token' < "$PW")
[ -n "$TOK" ] && [ "$TOK" != null ] && ok "a conta obtém token (login HTTP com o mesmo segredo)" || bad "token da conta"
as_authelia() { printf '%s' "$1" | docker exec -i -e T="$TOK" "$C" sh -c 'curl -s -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql'; }
as_authelia '{"query":"mutation{createUser(user:{id:\"intruso\",email:\"i@example.test\"}){id}}"}' | jq -e 'has("errors")' > /dev/null && [ "$(users_list)" = "$(printf '%s\n' admin alvo authelia | sort | paste -sd, -)" ] \
  && ok "a conta NÃO cria usuários (GraphQL de administração negado)" || bad "a conta conseguiu criar usuário"
as_authelia '{"query":"mutation{createGroup(name:\"intruso\"){id}}"}' | jq -e 'has("errors")' > /dev/null && ok "a conta NÃO cria grupos" || bad "a conta criou grupo"
docker exec -i -e T="$TOK" "$C" sh -c 'LLDAP_USER_PASSWORD="Alvo-Nova-Senha-1" /app/lldap_set_password -b http://localhost:17170 -t "$T" -u alvo' > /dev/null 2>&1 \
  && printf %s 'Alvo-Nova-Senha-1' | docker exec -i -e U=alvo "$C" sh -c 'P=$(cat); jq -n --arg u "$U" --arg p "$P" "{username:\$u,password:\$p}" | curl -sf -o /dev/null -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login' \
  && ok "a conta TROCA a senha de outro usuário (necessário ao Authelia)" || bad "a conta não conseguiu trocar a senha de outro usuário"

echo "== 6. reinício simulado do LLDAP (docker restart)"
docker restart "$C" > /dev/null
for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$C")" = healthy ] && break; sleep 1; done
sa status > "$T/s3.log" 2>&1 && [ "$(sha256sum "$PW" | cut -d' ' -f1)" = "$SHA1" ] && ok "após o reinício: conta, grupo, segredo e bind persistem (status OK)" || bad "após reinício: $(cat "$T/s3.log")"
[ "$(ldap_code < "$PW")" = 0 ] && ok "bind LDAP independente após o reinício: sucesso" || bad "bind após reinício"

echo "== 7. monitor (lldap-health-push em dry-run)"
mon > "$T/m1.log" 2>&1 && grep -q 'LLDAP: up (ok' "$T/m1.log" && ok "monitor: up (container, healthcheck e bind LDAP da conta técnica)" || bad "monitor up: $(tail -2 "$T/m1.log")"
cp "$PW" "$T/pw.bak"; printf %s 'senha-divergente-do-lldap-0123456789abcdef0123456' > "$PW"
mon > "$T/m2.log" 2>&1 && bad "monitor deveria dar down com segredo divergente" || { grep -q 'conta-de-servico-recusada' "$T/m2.log" && ok "monitor: down por segredo divergente (conta-de-servico-recusada)" || bad "monitor divergente: $(tail -2 "$T/m2.log")"; }
sal apply > "$T/a3.log" 2>&1 && bad "apply deveria recusar segredo divergente" || { grep -q 'apply --reset-password' "$T/a3.log" && ok "apply com segredo divergente: recusa com a instrução --reset-password" || bad "mensagem: $(tail -2 "$T/a3.log")"; }
sal apply --reset-password > "$T/a4.log" 2>&1 && mon > "$T/m3.log" 2>&1 && ok "apply --reset-password: redefine a senha da conta a partir do arquivo e o monitor volta a up" || bad "reset: $(tail -3 "$T/a4.log")"
docker pause "$C" > /dev/null; mon > "$T/m4.log" 2>&1 && bad "monitor deveria dar down com o LLDAP pausado" || ok "monitor: down com o LLDAP pausado ($(grep -o 'down ([a-z-]*' "$T/m4.log" | head -1))"; docker unpause "$C" > /dev/null
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$C")" = healthy ] && break; sleep 1; done
grep -qE 'authelia|Authelia' infra/lldap-monitor/lldap-health-push && grep -v '^#' infra/lldap-monitor/lldap-health-push | grep -qE 'accessgateway-authelia|auth\.home|portal' && bad "monitor depende do Authelia/portal" || ok "monitor não consulta o container, o portal nem o login do Authelia (só a conta técnica no LLDAP)"

echo "== 8. revert e varredura"
printf 'GATEWAY_AUTH_BACKEND=ldap\n' > "$R/accessgateway.env"
sal revert --yes > "$T/r1.log" 2>&1 && bad "revert deveria recusar com o backend ldap" || { grep -q 'backend do Authelia é ldap' "$T/r1.log" && [ -s "$PW" ] && ok "revert recusado com o backend ldap (nada removido)" || bad "revert ldap: $(tail -2 "$T/r1.log")"; }
printf 'GATEWAY_AUTH_BACKEND=file\n' > "$R/accessgateway.env"
sal revert > "$T/r2.log" 2>&1 && grep -q PLANO "$T/r2.log" && [ -s "$PW" ] && ok "revert sem --yes: só o plano" || bad "plano do revert"
sal revert --yes > "$T/r3.log" 2>&1 && [ ! -e "$PW" ] && [ "$(users_list)" = "$(printf '%s\n' admin alvo | paste -sd, -)" ] && ok "revert --yes: conta e segredo removidos; admin e alvo intactos" || bad "revert: $(tail -3 "$T/r3.log")"
sal revert --yes > /dev/null 2>&1 && ok "revert idempotente (já ausente)" || bad "revert repetido"
sal apply > "$T/a5.log" 2>&1 && sa status > /dev/null 2>&1 && ok "apply depois do revert recria tudo (procedimento reversível)" || bad "reapply: $(tail -3 "$T/a5.log")"

LEAK=0
for v in "$(cat "$PW")" "$(cat "$T/pw.bak")" "Alvo-Nova-Senha-1" "$ADMIN_PW" "senha-divergente-do-lldap"; do
  grep -rqF -- "$v" "$T"/*.log 2> /dev/null && { LEAK=1; echo "  vazamento de um segredo"; }
done
[ "$LEAK" = 0 ] && ok "nenhum segredo (LDAP_PASSWORD, senha do admin, senhas de teste) nos logs dos scripts" || bad "segredo exposto em log"
printf '\nRESULTADO lldap-service-account: %d PASS, %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
