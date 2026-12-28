#!/usr/bin/env bash
# Instalação SELETIVA do contrato service-accounts (T09.4.5): substitui SOMENTE scripts/lldap-service-group.sh por uma versão
# homologada (T09.4.4), com backup, trava de hash e rollback exato. Faz parte do pacote gerado por build-service-group-package.sh.
#
#   install-service-group.sh --check      (padrão) somente leitura: confere pacote, hash instalado, status e o estado do ambiente
#   install-service-group.sh --apply      instala; reverte sozinho se o status, o ambiente ou o monitor não confirmarem
#   install-service-group.sh --rollback   restaura EXATAMENTE a versão anterior a partir do backup (hash, dono, modo, data)
#
# Trava de hash: o arquivo instalado precisa ser uma das versões ANTERIORES conhecidas (KNOWN_OLD_SHA256 do MANIFEST) ou a nova;
# qualquer outro conteúdo é RECUSADO (alguém mexeu no servidor). Não reinicia container, não toca monitor/timers, Authelia, Caddy,
# Compose, segredos, usuários, grupos ou senhas. Exige: LLDAP healthy e `lldap-service-group.sh status` == 0 ANTES e DEPOIS.
# Variáveis: APP_DIR, GATEWAY_ROOT, BACKUP_DIR, GREEN_LLDAP, AUTHELIA_CONTAINER, WATCH_CONTAINERS, MONITOR_WAIT (s, 0 = não espera),
# ALLOW_NON_ROOT=1 (somente ensaios).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="${APP_DIR:-/srv/accessgateway/app}"
GATEWAY_ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
BACKUP_DIR="${BACKUP_DIR:-$GATEWAY_ROOT/backups/service-group}"
GREEN_LLDAP="${GREEN_LLDAP:-accessgateway-lldap}"
AUTHELIA_CONTAINER="${AUTHELIA_CONTAINER:-accessgateway-authelia}"
WATCH_CONTAINERS="${WATCH_CONTAINERS-accessgateway-authelia accessgateway-lldap accessgateway-caddy uptime-kuma}"
MONITOR_WAIT="${MONITOR_WAIT:-150}"
UNIT=accessgateway-lldap-health
MODE=check
case "${1:-}" in --apply) MODE=apply ;; --rollback) MODE=rollback ;; --check | "") ;; *) echo "uso: $0 [--check|--apply|--rollback]" >&2; exit 2 ;; esac
[ "$MODE" = check ] || [ "${ALLOW_NON_ROOT:-}" = 1 ] || [ "$(id -u)" = 0 ] || { echo "ERRO: --$MODE exige root" >&2; exit 2; }

REL=scripts/lldap-service-group.sh
TARGET="$APP_DIR/$REL"
say() { printf '%s\n' "$*"; }
die() { printf 'RECUSADO: %s\n' "$*" >&2; exit 1; }
sha() { sha256sum < "$1" | cut -d' ' -f1; }
meta() { stat -c '%U:%G %a' "$1"; }
manifest() { sed -n "s/^$1=//p" "$HERE/MANIFEST" | head -1; }

# ------------------------------------------------------------------------------------------------ pacote e alvo
cd "$HERE"
sha256sum -c SHA256SUMS --quiet 2> /dev/null || die "pacote corrompido (SHA256SUMS não confere)"
NEW_SHA=$(manifest NEW_SHA256); KNOWN_OLD=$(manifest KNOWN_OLD_SHA256); NEWFILE="$HERE/files/$REL"
[ -n "$NEW_SHA" ] && [ -n "$KNOWN_OLD" ] || die "MANIFEST incompleto"
[ "$(sha "$NEWFILE")" = "$NEW_SHA" ] || die "arquivo novo não confere com o MANIFEST"
[ "$(tr -cd '\r' < "$NEWFILE" | wc -c)" = 0 ] || die "arquivo novo com CRLF"
bash -n "$NEWFILE" || die "arquivo novo com erro de sintaxe"
grep -q 'OPTIONAL_SERVICE_ACCOUNTS="${OPTIONAL_SERVICE_ACCOUNTS-gateway-api gateway-pw admin}"' "$NEWFILE" || die "arquivo novo não contém o contrato esperado"
[ -d "$APP_DIR" ] || die "$APP_DIR não existe"
[ -f "$TARGET" ] && [ ! -L "$TARGET" ] || die "$TARGET não é um arquivo comum"
CUR_SHA=$(sha "$TARGET")
say "pacote: $(grep -m1 '^commit' PACKAGE.txt) · hash novo $NEW_SHA"
say "instalado: $CUR_SHA ($(meta "$TARGET"))"

state=unknown
[ "$CUR_SHA" = "$NEW_SHA" ] && state=new
for o in $KNOWN_OLD; do [ "$CUR_SHA" = "$o" ] && state=old; done

owner_ok() { [ "$(meta "$1")" = "root:root 755" ] || { [ "${ALLOW_NON_ROOT:-}" = 1 ] && [ "$(stat -c %a "$1")" = 755 ]; }; }
run_status() { # arquivo; imprime e devolve o código de saída
  local rc=0; GREEN_LLDAP="$GREEN_LLDAP" ALLOW_NON_ROOT="${ALLOW_NON_ROOT:-}" bash "$1" status > "$WORK/status.out" 2>&1 || rc=$?
  sed 's/^/    /' "$WORK/status.out"; return "$rc"
}
snapshot() { # container: início e reinícios (somente leitura)
  local c; for c in $WATCH_CONTAINERS; do
    docker inspect -f '{{.Name}} {{.State.StartedAt}} restarts={{.RestartCount}} {{.State.Status}}' "$c" 2> /dev/null | sed 's#^/##' || echo "$c AUSENTE"
  done
}
authelia_ldap() { # 0 se o Authelia continua com backend LDAP (e não file)
  docker exec "$AUTHELIA_CONTAINER" sh -c 'grep -qE "^  ldap:" /config/configuration.yml && ! grep -qE "^  file:" /config/configuration.yml' > /dev/null 2>&1
}
monitor_ok_before() {
  [ "$(systemctl is-active "$UNIT.timer" 2> /dev/null)" = active ] && [ "$(systemctl show "$UNIT.service" -p Result --value 2> /dev/null)" = success ]
}
heartbeat_since() { # epoch
  journalctl -u "$UNIT" --since "@$1" --no-pager -o cat 2> /dev/null | grep -q 'enviado ao Kuma: status=up (HTTP 200, ok:true)'
}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

# ------------------------------------------------------------------------------------------------ verificações comuns
preflight() { # imprime e recusa em qualquer falha
  say "[1] hash do instalado: $state"
  [ "$state" != unknown ] || die "hash instalado desconhecido ($CUR_SHA): o script no servidor não é uma versão conhecida; NADA foi alterado"
  owner_ok "$TARGET" || die "dono/modo do instalado fora de root:root 755 ($(meta "$TARGET"))"
  say "[2] status do isolamento ANTES (script instalado):"
  run_status "$TARGET" || die "lldap-service-group.sh status != 0 antes da instalação: corrija o isolamento primeiro"
  say "[3] Authelia usa LDAP:"
  if docker inspect "$AUTHELIA_CONTAINER" > /dev/null 2>&1; then authelia_ldap && say "    ok ($AUTHELIA_CONTAINER, backend ldap)" || die "o Authelia NÃO está com backend LDAP"
  else die "contêiner $AUTHELIA_CONTAINER não encontrado"; fi
  say "[4] monitor:"
  if monitor_ok_before; then say "    timer ativo, último disparo do serviço: success"; else die "monitor ($UNIT) não está saudável (timer inativo ou último disparo falhou)"; fi
  say "[5] contêineres (referência):"; snapshot | sed 's/^/    /'
}

case "$MODE" in
check)
  preflight
  case "$state" in
    new) say "RESULTADO: JÁ INSTALADO (hash novo); --apply não fará nada" ;;
    old) say "RESULTADO: PRONTO para --apply (versão anterior conhecida → nova). Nada foi gravado." ;;
  esac
  ;;
apply)
  preflight
  if [ "$state" = new ]; then say "RESULTADO: já instalado; nada a fazer"; exit 0; fi
  BEFORE=$(snapshot)
  install -d -m 700 "$BACKUP_DIR"; [ "${ALLOW_NON_ROOT:-}" = 1 ] || chown root:root "$BACKUP_DIR"
  BK="$BACKUP_DIR/lldap-service-group.sh.$CUR_SHA.bak"
  if [ -e "$BK" ]; then [ "$(sha "$BK")" = "$CUR_SHA" ] || die "backup existente com conteúdo diferente: $BK"; else cp -p "$TARGET" "$BK"; fi
  [ "$(sha "$BK")" = "$CUR_SHA" ] || die "backup não confere"
  printf 'sha256=%s\nowner_mode=%s\nmtime=%s\nbackup_of=%s\ninstalled_new_sha256=%s\ndate=%s\n' "$CUR_SHA" "$(meta "$TARGET")" "$(stat -c %Y "$TARGET")" "$TARGET" "$NEW_SHA" "$(date -u +%FT%TZ)" > "$BK.meta"
  # restaurador independente do pacote (mesmo conteúdo lógico do --rollback, com os hashes embutidos)
  RS="$BACKUP_DIR/restore-$CUR_SHA.sh"
  cat > "$RS" << EOF
#!/usr/bin/env bash
# Restaura EXATAMENTE a versão anterior de $REL (sha256 $CUR_SHA). Independente do pacote de instalação.
set -Eeuo pipefail
T="$TARGET"; B="$BK"; OLD=$CUR_SHA; NEW=$NEW_SHA
[ "\$(id -u)" = 0 ] || [ "\${ALLOW_NON_ROOT:-}" = 1 ] || { echo "exige root" >&2; exit 2; }
h() { sha256sum < "\$1" | cut -d' ' -f1; }
[ "\$(h "\$B")" = "\$OLD" ] || { echo "backup não confere" >&2; exit 1; }
c=\$(h "\$T"); [ "\$c" != "\$OLD" ] || { echo "já está na versão anterior"; exit 0; }
[ "\$c" = "\$NEW" ] || { echo "RECUSADO: hash atual desconhecido (\$c)" >&2; exit 1; }
cp -p "\$B" "\$T.restore.\$\$"; [ "\${ALLOW_NON_ROOT:-}" = 1 ] || chown root:root "\$T.restore.\$\$"; chmod 755 "\$T.restore.\$\$"; mv -f "\$T.restore.\$\$" "\$T"
[ "\$(h "\$T")" = "\$OLD" ] && echo "restaurado: \$OLD" || { echo "ERRO: restauração não confere" >&2; exit 1; }
EOF
  chmod 700 "$RS"
  say "backup: $BK (+ .meta) · restaurador independente: $RS"
  TMP="$(dirname "$TARGET")/.lldap-service-group.sh.new.$$"
  install -m 755 "$NEWFILE" "$TMP"; [ "${ALLOW_NON_ROOT:-}" = 1 ] || chown root:root "$TMP"
  [ "$(sha "$TMP")" = "$NEW_SHA" ] || { rm -f "$TMP"; die "cópia temporária não confere"; }
  mv -f "$TMP" "$TARGET"; T0=$(date +%s)   # só heartbeats POSTERIORES à troca valem como prova
  say "instalado: $(sha "$TARGET") ($(meta "$TARGET"))"
  fail=""
  [ "$(sha "$TARGET")" = "$NEW_SHA" ] || fail="hash instalado não confere"
  owner_ok "$TARGET" || fail="${fail:+$fail; }dono/modo incorretos"
  say "status DEPOIS (script novo):"; run_status "$TARGET" || fail="${fail:+$fail; }status != 0 depois"
  authelia_ldap || fail="${fail:+$fail; }Authelia deixou de usar LDAP"
  AFTER=$(snapshot); [ "$BEFORE" = "$AFTER" ] || fail="${fail:+$fail; }contêiner reiniciado ou alterado"
  if [ -z "$fail" ] && [ "$MONITOR_WAIT" -gt 0 ]; then
    say "aguardando o próximo heartbeat do monitor (até ${MONITOR_WAIT}s) …"
    okhb=0; for _ in $(seq 1 "$MONITOR_WAIT"); do heartbeat_since "$T0" && { okhb=1; break; }; sleep 1; done
    [ "$okhb" = 1 ] && say "    heartbeat após a instalação: up, HTTP 200, ok:true" || fail="sem heartbeat up (HTTP 200, ok:true) depois da instalação"
  elif [ -z "$fail" ]; then say "    (MONITOR_WAIT=0: heartbeat NÃO verificado — verifique manualmente)"; fi
  if [ -n "$fail" ]; then
    say "FALHA ($fail): revertendo automaticamente"
    bash "$RS" && say "revertido para $CUR_SHA" || say "ERRO: reversão automática falhou; use $RS"
    exit 1
  fi
  say "RESULTADO: INSTALADO ($CUR_SHA → $NEW_SHA); status 0 antes e depois; contêineres intactos; monitor confirmado"
  ;;
rollback)
  [ "$state" != unknown ] || die "hash instalado desconhecido ($CUR_SHA): rollback recusado"
  if [ "$state" = old ]; then say "RESULTADO: já está em uma versão anterior conhecida ($CUR_SHA); nada a fazer"; exit 0; fi
  BK=""; for o in $KNOWN_OLD; do [ -f "$BACKUP_DIR/lldap-service-group.sh.$o.bak" ] && BK="$BACKUP_DIR/lldap-service-group.sh.$o.bak" && OLD=$o; done
  [ -n "$BK" ] || die "nenhum backup da versão anterior em $BACKUP_DIR"
  [ "$(sha "$BK")" = "$OLD" ] || die "backup corrompido"
  BEFORE=$(snapshot)
  bash "$BACKUP_DIR/restore-$OLD.sh"
  fail=""; [ "$(sha "$TARGET")" = "$OLD" ] || fail="hash restaurado não confere"
  want=$(sed -n 's/^owner_mode=//p' "$BK.meta"); [ "$(meta "$TARGET")" = "$want" ] || [ "${ALLOW_NON_ROOT:-}" = 1 ] || fail="${fail:+$fail; }dono/modo diferentes do original ($want)"
  [ "$(stat -c %Y "$TARGET")" = "$(sed -n 's/^mtime=//p' "$BK.meta")" ] || fail="${fail:+$fail; }data de modificação diferente da original"
  say "status depois do rollback:"; run_status "$TARGET" || fail="${fail:+$fail; }status != 0"
  [ "$BEFORE" = "$(snapshot)" ] || fail="${fail:+$fail; }contêiner alterado"
  [ -z "$fail" ] || die "rollback executado mas $fail"
  say "RESULTADO: ROLLBACK concluído: $OLD restaurado ($(meta "$TARGET"))"
  ;;
esac
