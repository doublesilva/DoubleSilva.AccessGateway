#!/usr/bin/env bash
# Renovação e rollback dos ARQUIVOS do certificado TLS do LLDAP (T09.4.8). Cobre só arquivos: reiniciar/recarregar os serviços é um passo
# explícito do operador (impresso ao final), para que a janela seja decidida por quem renova.
#
#   lldap-tls-rotate.sh --check NOVO_DIR      valida o par novo (scripts/lldap-tls-check.sh certs) sem gravar nada
#   lldap-tls-rotate.sh --apply NOVO_DIR      valida, guarda o par atual em backups/lldap-tls/<data>/ e instala o novo de forma atômica
#   lldap-tls-rotate.sh --rollback            restaura EXATAMENTE o par do último backup (bytes, dono, modo e data)
#
# NOVO_DIR contém cert.pem e key.pem. A CA é a de $TLS_DIR/ca.pem (troca de CA é um procedimento separado). Instala em $TLS_DIR com o dono e o modo
# dos arquivos atuais (1000:1000, chave 400). Não toca LLDAP, proxy, Authelia, Compose nem segredos.
# Variáveis: GATEWAY_ROOT, TLS_DIR, BACKUP_ROOT, ALLOW_NON_ROOT=1 (ensaios).
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
GATEWAY_ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"
TLS_DIR="${TLS_DIR:-$GATEWAY_ROOT/secrets/lldap/tls}"
BACKUP_ROOT="${BACKUP_ROOT:-$GATEWAY_ROOT/backups/lldap-tls}"
MODE=${1:-}; NEW=${2:-}
die() { printf 'RECUSADO: %s\n' "$*" >&2; exit 1; }
case "$MODE" in --check | --apply | --rollback) ;; *) echo "uso: $0 --check NOVO_DIR | --apply NOVO_DIR | --rollback" >&2; exit 2 ;; esac
[ "$MODE" = --check ] || [ "${ALLOW_NON_ROOT:-}" = 1 ] || [ "$(id -u)" = 0 ] || { echo "ERRO: $MODE exige root" >&2; exit 2; }
sha() { sha256sum < "$1" | cut -d' ' -f1; }
meta() { stat -c '%u:%g %a %Y' "$1"; }

if [ "$MODE" != --rollback ]; then
  [ -n "$NEW" ] && [ -s "$NEW/cert.pem" ] && [ -s "$NEW/key.pem" ] || die "informe NOVO_DIR com cert.pem e key.pem"
  [ "$(realpath "$NEW")" != "$(realpath "$TLS_DIR")" ] || die "NOVO_DIR não pode ser o diretório em uso"
  echo "validando o par novo:"
  bash "$HERE/lldap-tls-check.sh" certs "$NEW" | sed 's/^/    /' && rc=0 || rc=$?
  [ "${rc:-0}" = 0 ] || die "o par novo não passou nas verificações; nada foi alterado"
  [ "$(openssl x509 -in "$NEW/cert.pem" -noout -fingerprint -sha256)" != "$(openssl x509 -in "$TLS_DIR/cert.pem" -noout -fingerprint -sha256 2> /dev/null || true)" ] || die "o certificado novo é igual ao instalado"
  [ "$MODE" = --apply ] || { echo "PRONTO: o par novo é válido; --apply instalaria (nada gravado)"; exit 0; }
  [ -s "$TLS_DIR/cert.pem" ] && [ -s "$TLS_DIR/key.pem" ] || die "não há par atual em $TLS_DIR para guardar"
  B="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
  install -d -m 700 "$B"
  for f in cert.pem key.pem; do cp -p "$TLS_DIR/$f" "$B/$f"; printf '%s %s\n' "$(meta "$TLS_DIR/$f")" "$f" >> "$B/META"; done
  ( cd "$B" && sha256sum cert.pem key.pem > SHA256SUMS && sha256sum -c SHA256SUMS --quiet ) || die "backup não confere"
  for f in cert.pem key.pem; do
    own=$(stat -c '%u:%g' "$TLS_DIR/$f"); mod=$(stat -c '%a' "$TLS_DIR/$f")
    install -m "$mod" "$NEW/$f" "$TLS_DIR/.$f.new.$$"
    [ "${ALLOW_NON_ROOT:-}" = 1 ] || chown "$own" "$TLS_DIR/.$f.new.$$"
    mv -f "$TLS_DIR/.$f.new.$$" "$TLS_DIR/$f"
  done
  bash "$HERE/lldap-tls-check.sh" certs "$TLS_DIR" > /dev/null || { echo "ERRO: par instalado não passou nas verificações; revertendo"; bash "$0" --rollback; exit 1; }
  echo "INSTALADO: backup em $B"
  echo "PRÓXIMO PASSO (manual): docker exec accessgateway-lldap-tls-proxy caddy reload --force --config /etc/caddy/Caddyfile --address unix//tmp/caddy-admin.sock"
  echo "                        e reiniciar o LLDAP (ele só relê o certificado ao iniciar): docker restart accessgateway-lldap  (recriar o proxy depois)"
  exit 0
fi

# --rollback
B=$(ls -1d "$BACKUP_ROOT"/*/ 2> /dev/null | sort | tail -1 || true)
[ -n "$B" ] || die "nenhum backup em $BACKUP_ROOT"
B=${B%/}
( cd "$B" && sha256sum -c SHA256SUMS --quiet ) || die "backup corrompido: $B"
while read -r uid_gid mode mtime f; do
  cp -p "$B/$f" "$TLS_DIR/.$f.rb.$$"
  [ "${ALLOW_NON_ROOT:-}" = 1 ] || chown "$uid_gid" "$TLS_DIR/.$f.rb.$$"
  chmod "$mode" "$TLS_DIR/.$f.rb.$$"; touch -d "@$mtime" "$TLS_DIR/.$f.rb.$$"
  mv -f "$TLS_DIR/.$f.rb.$$" "$TLS_DIR/$f"
done < "$B/META"
for f in cert.pem key.pem; do cmp -s "$B/$f" "$TLS_DIR/$f" || die "restauração não confere ($f)"; done
echo "ROLLBACK concluído a partir de $B (bytes, dono, modo e data restaurados)"
echo "PRÓXIMO PASSO (manual): recarregar o proxy e reiniciar o LLDAP, como na renovação."
