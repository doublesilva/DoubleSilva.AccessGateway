#!/usr/bin/env bash
# T09.3.9b.8 — Instalação SELETIVA dos arquivos do cutover Authelia file -> LLDAP (somente os 5 arquivos abaixo).
# NÃO executa cutover, `lldap-service-group.sh apply`, `lldap-migrate.sh prepare/users`, não toca Caddy, Compose, backup.conf,
# timers, segredos, usuários, grupos, backend nem containers (nenhum reinício; a configuration.ldap.yml só é montada no cutover).
#
#   sudo bash run.sh --check               somente leitura (confere pacote, arquivos instalados e estado)
#   sudo bash run.sh --apply               backup + instalação atômica + verificação
#   sudo bash run.sh --rollback            mostra o plano de reversão (nada alterado)
#   sudo bash run.sh --rollback --yes      restaura os arquivos do backup
# O pacote é o diretório deste roteiro: run.sh, MANIFEST.sha256 e exatamente os 5 arquivos. Qualquer arquivo a mais,
# a menos ou com hash diferente do manifesto/roteiro RECUSA tudo antes de qualquer alteração.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
APP="${APP_DIR:-$ROOT/app}"
LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"
AUTHELIA="${GREEN_AUTHELIA:-accessgateway-authelia}"
CADDY="${GREEN_CADDY:-accessgateway-caddy}"
ENVF="${GATEWAY_ENV_FILE:-$ROOT/accessgateway.env}"
BK="${BACKUP_DIR:-/root/t09.3.9b.8-backup}"
# arquivo do pacote -> destino relativo a $APP, modo, hash NOVO, hash ANTERIOR (o de produção em 2026-10-17)
declare -A REL=([authelia-backend.sh]=scripts/authelia-backend.sh [common.sh]=scripts/lib/common.sh [lldap-migrate.sh]=scripts/lldap-migrate.sh
  [configuration.ldap.yml]=authelia/configuration.ldap.yml [compose_check.py]=tests/tools/compose_check.py)
declare -A MODE=([authelia-backend.sh]=755 [common.sh]=644 [lldap-migrate.sh]=755 [configuration.ldap.yml]=644 [compose_check.py]=644)
declare -A NEW=(
  [authelia-backend.sh]=e5ae29db5c6fa930aa111ef11537c8d726c870cbb3f4f1ee3ab68af7b7f31266
  [common.sh]=890fc29746bdeebb08bcd4d662d58eb64dd9cd39d3b153123a29dd40801a5413
  [lldap-migrate.sh]=cc28e3c4b8f0f4dfe8ee647f674896b69029c31c235d3db758c4606520049b55
  [configuration.ldap.yml]=af63ec4a487eeda501a99b5a60fc542d41ff8a2216c043aedab60d4f9c1a6ee7
  [compose_check.py]=ea00267aaabd92aac0d5f0718c0035b1273620e3e6f715cb74b3d05e03e3615e)
declare -A OLD=(
  [authelia-backend.sh]=cecd1df742b2dfe9915f61fc3b52e508f1bd331ca3f8df73e24f3abb6b0e11bc
  [common.sh]=a6450cf4c6d16e20eeaaea1532edb565b71799acbca85ecb519cf88d2a9ce328
  [lldap-migrate.sh]=0fcd6c47f88afeedef5f32c79887ec17751162bedf36940d9f075a2b771ebe53
  [configuration.ldap.yml]=d3839482542c3c2ff1150cdf7d4d95b7540ced27c12304a1862ba1bd9002f5bd
  [compose_check.py]=73605709ee0bbe76289c1012aeb0c6de8d622c5cb5cb24fdeba02d2b1cedb2f1)
FILES=(authelia-backend.sh common.sh lldap-migrate.sh configuration.ldap.yml compose_check.py)
# arquivos que NÃO podem mudar (provam que nada além do pacote foi tocado)
GUARD=("$APP/compose.yml" "$APP/compose.lldap.yml" "$APP/authelia/configuration.yml" "$APP/lldap/lldap_config.toml" "$APP/scripts/lldap-service-group.sh"
  "$APP/scripts/lldap-service-account.sh" "$APP/scripts/lldap-backup.sh" "$APP/scripts/lldap-restore.sh" "$APP/scripts/lldap-provision.sh"
  "$APP/scripts/lib/images.sh" "$APP/infra/home-server-backup/backup.conf" "$APP/caddy/sites/doublesilva.caddy" "$APP/caddy/sites/saldo360.caddy"
  "$ROOT/accessgateway.env" "$ROOT/data/authelia/users_database.yml" "$ROOT/secrets/authelia/LDAP_PASSWORD")
FAIL=0
pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
sha() { sha256sum "$1" | cut -d' ' -f1; }
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$1" 2> /dev/null || echo ausente; }
backend() { sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$ENVF" 2> /dev/null | tail -1 | tr -d "\"' \r"; }
guard_state() { for g in "${GUARD[@]}"; do [ -e "$g" ] && echo "$(sha "$g") $g" || echo "ausente $g"; done; }

MODE_=${1:---check}; YES=${2:-}
case "$MODE_" in --check|--apply|--rollback) ;; *) echo "uso: sudo bash run.sh --check|--apply|--rollback [--yes]" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }
if [ "$MODE_" = --apply ] || { [ "$MODE_" = --rollback ] && [ "$YES" = --yes ]; }; then
  EV="/root/t09.3.9b.8-evidencia-$(date +%Y%m%dT%H%M%S).txt"; ( umask 077; : > "$EV" ); exec > >(tee -a "$EV") 2>&1; echo "evidência: $EV"
fi
echo "== T09.3.9b.8 ($MODE_${YES:+ $YES}) $(date --iso-8601=seconds)"

if [ "$MODE_" = --rollback ]; then
  [ -d "$BK" ] || { echo "RECUSADO: não há backup em $BK"; exit 1; }
  if [ "$(backend)" = ldap ] && [ "${FORCE_ROLLBACK:-}" != 1 ]; then
    echo "RECUSADO: o backend atual é ldap. Reverter estes arquivos agora tiraria o pré-flight/isolamento do to-file/to-ldap em uso. Use primeiro: authelia-backend.sh to-file --apply (ou FORCE_ROLLBACK=1 sabendo o que faz)"; exit 1
  fi
  for f in "${FILES[@]}"; do
    [ -s "$BK/$f" ] || { echo "RECUSADO: backup de $f ausente"; exit 1; }
    echo "   $f -> ${REL[$f]}: voltará a ${OLD[$f]:0:12}… (backup $(sha "$BK/$f" | cut -c1-12)…)"
    [ "$(sha "$BK/$f")" = "${OLD[$f]}" ] || { echo "RECUSADO: o backup de $f não é a versão anterior conhecida"; exit 1; }
  done
  [ "$YES" = --yes ] || { echo "PLANO apenas. Para restaurar: sudo bash $0 --rollback --yes"; exit 0; }
  for f in "${FILES[@]}"; do
    d="$APP/${REL[$f]}"; install -m "${MODE[$f]}" -o root -g root "$BK/$f" "$d.t9b8.tmp" && mv -f "$d.t9b8.tmp" "$d"
    [ "$(sha "$d")" = "${OLD[$f]}" ] && pass "$f restaurado (${OLD[$f]:0:12}…)" || fail "$f após restaurar"
  done
  echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"; [ "$FAIL" = 0 ]; exit
fi

echo "== 1. pacote (manifesto e conteúdo exato)"
extra=$(find "$HERE" -mindepth 1 -maxdepth 1 ! -name run.sh ! -name MANIFEST.sha256 ! -name authelia-backend.sh ! -name common.sh ! -name lldap-migrate.sh ! -name configuration.ldap.yml ! -name compose_check.py -printf '%f
')
[ -z "$extra" ] && pass "o pacote contém apenas run.sh, MANIFEST.sha256 e os 5 arquivos" || fail "arquivos inesperados no pacote: $(echo "$extra" | tr '\n' ' ')"
if [ -f "$HERE/MANIFEST.sha256" ] && [ "$(wc -l < "$HERE/MANIFEST.sha256")" = 5 ]; then
  (cd "$HERE" && sha256sum -c --quiet MANIFEST.sha256 > /dev/null 2>&1) && pass "MANIFEST.sha256 confere com os 5 arquivos" || fail "MANIFEST.sha256 não confere"
else fail "MANIFEST.sha256 ausente ou com número de linhas diferente de 5"; fi
for f in "${FILES[@]}"; do
  [ -f "$HERE/$f" ] && [ "$(sha "$HERE/$f")" = "${NEW[$f]}" ] && pass "$f = ${NEW[$f]:0:12}… (aprovado)" || fail "$f ausente ou diferente do aprovado"
done
if [ "$FAIL" = 0 ]; then
  bash -n "$HERE/authelia-backend.sh" && bash -n "$HERE/common.sh" && bash -n "$HERE/lldap-migrate.sh" && python3 -c "import ast,sys;ast.parse(open(sys.argv[1]).read())" "$HERE/compose_check.py" \
    && pass "sintaxe dos scripts e do compose_check.py" || fail "sintaxe"
  grep -qE '^ *service_isolation_preflight \|\| die ' "$HERE/authelia-backend.sh"     && pass "pré-flight de isolamento presente e chamado no authelia-backend.sh" || fail "pré-flight de isolamento ausente/não chamado"
  grep -qF '(!(memberOf=cn=service-accounts,ou=groups,dc=home,dc=doublesilva,dc=com))' "$HERE/configuration.ldap.yml" \
    && grep -qF '(!(memberOf=cn=gateway-disabled,ou=groups,dc=home,dc=doublesilva,dc=com))' "$HERE/configuration.ldap.yml" \
    && pass "users_filter exclui service-accounts e gateway-disabled" || fail "users_filter sem as exclusões"
  grep -qF 'https://saldo360.home.doublesilva.com/signin-oidc' "$HERE/configuration.ldap.yml" && pass "redirect OIDC de produção do Saldo360 preservado na variante LDAP" || fail "redirect do Saldo360 ausente"
  grep -q 'lldap-only' "$HERE/compose_check.py" && pass "compose_check.py aceita --lldap-only (usado pelo to-ldap)" || fail "compose_check.py sem --lldap-only"
fi

echo "== 2. arquivos instalados (cada um deve ser a versão anterior conhecida ou a nova)"
for f in "${FILES[@]}"; do
  d="$APP/${REL[$f]}"
  if [ ! -e "$d" ]; then fail "$f ausente em $d"; continue; fi
  c=$(sha "$d")
  if [ "$c" = "${NEW[$f]}" ]; then pass "${REL[$f]}: já é a versão nova"
  elif [ "$c" = "${OLD[$f]}" ]; then pass "${REL[$f]}: versão anterior conhecida (${c:0:12}…)"
  else fail "${REL[$f]} com hash DESCONHECIDO (${c:0:12}…): recusado (não sobrescrevo arquivo inesperado)"; fi
  [ "$(stat -c '%U:%G %a' "$d")" = "root:root ${MODE[$f]}" ] && pass "${REL[$f]}: dono e modo root:root ${MODE[$f]}" || fail "${REL[$f]}: dono/modo $(stat -c '%U:%G %a' "$d")"
done

echo "== 3. estado atual (somente leitura)"
[ "$(backend)" != ldap ] && pass "backend do Authelia: '$(backend)' (vazio = file); esta etapa não o altera" || fail "o backend já é ldap: esta instalação é pré-cutover"
for c in "$LLDAP" "$AUTHELIA"; do [ "$(docker inspect -f '{{.State.Health.Status}}' "$c" 2> /dev/null)" = healthy ] && pass "$c healthy" || fail "$c não está healthy"; done
if [ -f "$APP/scripts/lldap-service-group.sh" ]; then
  R=0; bash "$APP/scripts/lldap-service-group.sh" status > /tmp/.9b8g.$$ 2>&1 || R=$?; sed 's/^/   /' /tmp/.9b8g.$$; rm -f /tmp/.9b8g.$$
  [ "$R" = 0 ] && pass "service-accounts: status 0 (grupo e associações corretos)" || echo "   service-accounts: status $R (informativo; o to-ldap exigirá 0)"
else fail "lldap-service-group.sh não instalado (pré-requisito da T09.3.9b.5)"; fi
[ -s "$ROOT/secrets/authelia/LDAP_PASSWORD" ] && pass "LDAP_PASSWORD presente (não lido)" || echo "   LDAP_PASSWORD ausente (o to-ldap exigirá lldap-migrate.sh prepare — NÃO executado aqui)"
[ "$FAIL" = 0 ] || { echo "RECUSADO: nada foi alterado"; exit 1; }
[ "$MODE_" = --apply ] || { echo "CHECK concluído: nada foi alterado."; exit 0; }

echo "== 4. backup e instalação atômica"
S_L=$(started "$LLDAP"); S_A=$(started "$AUTHELIA"); S_C=$(started "$CADDY"); G0=$(guard_state)
mkdir -p "$BK"; chmod 700 "$BK"
for f in "${FILES[@]}"; do
  d="$APP/${REL[$f]}"
  [ "$(sha "$d")" != "${NEW[$f]}" ] || { echo "   $f: já atualizado"; continue; }
  [ -s "$BK/$f" ] || cp -p "$d" "$BK/$f"          # nunca sobrescreve um backup existente
  install -m "${MODE[$f]}" -o root -g root "$HERE/$f" "$d.t9b8.tmp" && mv -f "$d.t9b8.tmp" "$d"
  [ "$(sha "$d")" = "${NEW[$f]}" ] && pass "${REL[$f]} instalado (${MODE[$f]} root:root; anterior em $BK)" || fail "${REL[$f]}: hash após instalar"
done
[ "$FAIL" = 0 ] || { echo "ABORTADO: use sudo bash $0 --rollback --yes"; exit 1; }

echo "== 5. verificação (somente leitura)"
bash "$APP/scripts/authelia-backend.sh" status > /tmp/.9b8s.$$ 2>&1 && pass "authelia-backend.sh status executa com os arquivos novos" || fail "authelia-backend.sh status"; sed 's/^/   /' /tmp/.9b8s.$$; rm -f /tmp/.9b8s.$$
[ "$(started "$LLDAP")" = "$S_L" ] && [ "$(started "$AUTHELIA")" = "$S_A" ] && [ "$(started "$CADDY")" = "$S_C" ] && pass "LLDAP, Authelia e Caddy sem reinício" || fail "container mudou"
[ "$(guard_state)" = "$G0" ] && pass "Compose, Caddy, backup.conf, configuration.yml, env, users_database.yml, segredos e demais scripts intactos" || fail "um arquivo fora do pacote mudou"
[ "$(backend)" != ldap ] && pass "backend continua '$(backend)'" || fail "backend mudou"
echo "== RESULTADO: $([ "$FAIL" = 0 ] && echo PASS || echo "FAIL ($FAIL)")"
[ "$FAIL" = 0 ] || echo "Rollback: sudo bash $0 --rollback --yes"
[ "$FAIL" = 0 ]
