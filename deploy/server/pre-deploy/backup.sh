#!/usr/bin/env bash
# T09.10.6 — Backup e recuperação do AccessGateway: instala o dump diário do PostgreSQL, garante que o restic cobre /etc/accessgateway (chaves do CPF/HMAC, segredos,
# configuração) e /var/backups/accessgateway-db, executa um snapshot e PROVA a recuperação (dump restaurado em PostgreSQL isolado; chaves restauradas do restic e
# comparadas por hash com as vivas, num diretório temporário que é apagado). Nada é restaurado sobre o banco produtivo.
#   backup.sh --check   inspeciona cobertura, unidades e último snapshot; NÃO altera nada
#   backup.sh --apply   instala script/timer, acrescenta o caminho ao backup.conf (com cópia), faz dump, snapshot e as provas de recuperação
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$HERE/pre-deploy/lib.sh"
MODE=${1:---check}
case "$MODE" in --check | --apply | --verify) ;; *) echo "uso: backup.sh --check | --apply | --verify [id-do-snapshot]" >&2; exit 2 ;; esac
need_root
CONF=/etc/home-server-backup/backup.conf; NEWPATH=/var/backups/accessgateway-db; CPFDIR=/etc/accessgateway/app/secrets/api/cpf-encryption
DUMP=/usr/local/sbin/accessgateway-db-dump; UNITDIR=/etc/systemd/system

[ -r "$CONF" ] && ok "backup.conf legível (root): $CONF ($(stat -c '%U:%G %a' "$CONF"))" || { bad "backup.conf ausente"; finish backup; }
# shellcheck disable=SC1090
( . "$CONF"; : "${BACKUP_PATHS[@]}" "$RESTIC_REPOSITORY" "$RESTIC_PASSWORD_FILE" "$BACKUP_TAG" ) 2> /dev/null && ok "backup.conf carrega e define BACKUP_PATHS, repositório, senha (arquivo) e tag" || { bad "backup.conf não carrega"; finish backup; }
# shellcheck disable=SC1090
. "$CONF"
covered() { local p=$1 b; for b in "${BACKUP_PATHS[@]}"; do [ "$p" = "$b" ] || [[ "$p" == "$b"/* ]] && return 0; done; return 1; }
excluded_hint() { grep -nE "EXCLUDE|exclude" "$CONF" | grep -E "accessgateway|secrets|\\.key|\\.pw" | head -n 3 || true; }
covered /etc/accessgateway && ok "restic cobre /etc/accessgateway (chaves do CPF/HMAC, segredos, configuração, chave pública, CA)" || bad "/etc/accessgateway NÃO coberto"
covered /srv/accessgateway && ok "restic cobre /srv/accessgateway (Authelia, LLDAP, Caddy: dados e segredos)" || bad "/srv/accessgateway NÃO coberto"
covered /usr/local/sbin && ok "restic cobre /usr/local/sbin (contrato e script de dump)" || bad "/usr/local/sbin NÃO coberto"
covered /etc/systemd/system && ok "restic cobre /etc/systemd/system (units)" || say "AVISO: /etc/systemd/system não consta em BACKUP_PATHS (a unit é reconstruível do repositório)"
if covered "$NEWPATH"; then ok "restic já cobre $NEWPATH"; else say "PENDENTE: $NEWPATH não consta em BACKUP_PATHS (será acrescentado no --apply)"; fi
[ -z "$(excluded_hint)" ] && ok "nenhuma exclusão do backup.conf atinge segredos/chaves do AccessGateway" || { bad "exclusões suspeitas:"; excluded_hint; }
ls "$BACKUP_MOUNT/" > /dev/null 2>&1 || true
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE
R() { restic --cache-dir "${RESTIC_CACHE_DIR:-/var/cache/home-server-backup/restic}" "$@"; }
last=$(R snapshots --tag "$BACKUP_TAG" --compact 2> /dev/null | grep -E '^[0-9a-f]{8} ' | tail -n 1 || true)
[ -n "$last" ] && ok "último snapshot (tag $BACKUP_TAG): $(cut -c1-60 <<< "$last")" || bad "nenhum snapshot com a tag $BACKUP_TAG (repositório/montagem indisponível?)"
[ -x "$DUMP" ] && ok "$DUMP já instalado" || say "PENDENTE: instalar $DUMP"
systemctl is-enabled accessgateway-db-dump.timer > /dev/null 2>&1 && ok "timer do dump habilitado" || say "PENDENTE: habilitar accessgateway-db-dump.timer"
df -h "$BACKUP_MOUNT" /var/backups 2> /dev/null | tail -n 2 | sed "s/^/       /" || true
verify_snapshot() { # usa $snap e $f (dump mais recente em disco)
  say "snapshot mais recente: $snap"
  # O dump gerado NESTA execução tem de estar no snapshot com o MESMO caminho e o MESMO tamanho (listagem recursiva: o dump fica em .../daily/).
  sz=$(snap_file_size "$snap" "$f")
  [ -n "$sz" ] && [ "$sz" = "$(stat -c %s "$f")" ] && ok "o dump ${f#"$NEWPATH"/} ($sz bytes) pertence ao snapshot $snap (caminho e tamanho idênticos)" || bad "o dump $f NÃO está no snapshot $snap (ou tem outro tamanho): snapshot='${sz:-ausente}' disco='$(stat -c %s "$f")'"
  nk=0; for k in "$CPFDIR"/*.key /etc/accessgateway/app/secrets/api/cpf-hmac.key /etc/accessgateway/app/secrets/api/idempotency-hmac.key; do
    s=$(snap_file_size "$snap" "$k"); [ -n "$s" ] && [ "$s" = "$(stat -c %s "$k")" ] && nk=$((nk + 1)) || bad "chave ${k#/etc/accessgateway/app/secrets/api/} ausente do snapshot ou com outro tamanho"
  done
  [ "$nk" -ge 3 ] && ok "snapshot contém as $nk chaves (cifra do CPF, HMAC do CPF, HMAC da idempotência) com caminho e tamanho idênticos aos vivos" || bad "chaves ausentes do snapshot"
  T=$(mktemp -d /root/.agw-restore.XXXXXX); trap 'find "$T" -type f -exec shred -u {} + 2> /dev/null; rm -rf "$T"' EXIT
  R restore "$snap" --target "$T" --include "$CPFDIR" --include /etc/accessgateway/app/secrets/api/cpf-hmac.key --include /etc/accessgateway/app/secrets/api/idempotency-hmac.key > /dev/null 2>&1 && ok "chaves restauradas do restic para diretório temporário (0700 root)" || bad "restauração das chaves"
  okall=1; for k in "$CPFDIR"/*.key /etc/accessgateway/app/secrets/api/cpf-hmac.key /etc/accessgateway/app/secrets/api/idempotency-hmac.key; do
    [ -f "$k" ] && [ "$(sha "$k")" = "$(sha "$T$k" 2> /dev/null || echo x)" ] || okall=0
  done
  [ "$okall" = 1 ] && ok "chaves do CPF/HMAC/idempotência restauradas = vivas (hash idêntico; conteúdo não impresso)" || bad "chaves restauradas divergem das vivas"
  find "$T" -type f -exec shred -u {} + 2> /dev/null; rm -rf "$T"; trap - EXIT; ok "diretório temporário de restauração destruído (shred)"
}

if [ "$MODE" = --verify ]; then
  # Somente leitura: NÃO faz dump nem snapshot. Confere o dump mais recente em disco e as chaves contra o snapshot informado (ou o mais recente da tag).
  f=$(ls -1t "$NEWPATH"/daily/accessgateway-*.dump 2> /dev/null | head -n 1); [ -n "$f" ] || { bad "nenhum dump em $NEWPATH/daily"; finish backup; }
  snap=${2:-$(R snapshots --tag "$BACKUP_TAG" --compact | grep -E '^[0-9a-f]{8} ' | tail -n 1 | cut -d' ' -f1)}
  verify_snapshot; finish backup-verify; exit "$?"
fi
[ "$MODE" = --apply ] || { say "CHECK concluído: nada foi alterado."; finish backup; exit "$?"; }
# Barreira: daqui em diante só existem operações de --apply (instalação, dump, snapshot). Qualquer outro modo que chegue aqui é erro interno e ENCERRA sem tocar em nada.
[ "$MODE" = --apply ] || { echo "ERRO INTERNO: o modo $MODE chegou às operações de --apply; nada foi executado" >&2; exit 70; }
[ "$FAIL" = 0 ] || { echo "RECUSADO: corrija as falhas acima antes do --apply"; exit 1; }

echo "== instalação do dump diário"
install -m 0755 -o root -g root "$HERE/accessgateway-db-dump" "$DUMP" && ok "instalado $DUMP (0755 root)"
install -m 0644 -o root -g root "$HERE/systemd/accessgateway-db-dump.service" "$UNITDIR/accessgateway-db-dump.service"
install -m 0644 -o root -g root "$HERE/systemd/accessgateway-db-dump.timer" "$UNITDIR/accessgateway-db-dump.timer"
systemctl daemon-reload && systemctl enable --now accessgateway-db-dump.timer > /dev/null 2>&1 && ok "timer habilitado: $(systemctl list-timers accessgateway-db-dump.timer --no-pager 2> /dev/null | sed -n 2p | cut -c1-80)" || bad "timer"

echo "== cobertura do restic"
if ! covered "$NEWPATH"; then
  cp -p "$CONF" "$CONF.prev-$(date -u +%Y%m%dT%H%M%SZ)"
  tmp=$(mktemp); awk -v n="  $NEWPATH" '{print} /^  \/etc\/accessgateway$/ && !d {print "  # Dumps lógicos do PostgreSQL do AccessGateway (T09.10.6)"; print n; d=1}' "$CONF" > "$tmp"
  grep -q "^  $NEWPATH$" "$tmp" || { rm -f "$tmp"; bad "não achei a âncora '  /etc/accessgateway' em BACKUP_PATHS para inserir o caminho"; finish backup; }
  # shellcheck disable=SC1090
  bash -n "$tmp" && ( . "$tmp"; printf '%s\n' "${BACKUP_PATHS[@]}" | grep -qx "$NEWPATH" ) && install -m "$(stat -c %a "$CONF")" -o root -g root "$tmp" "$CONF" && ok "BACKUP_PATHS agora inclui $NEWPATH (cópia do original em $CONF.prev-*)" || bad "falha ao atualizar o backup.conf"
  rm -f "$tmp"; # shellcheck disable=SC1090
  . "$CONF"
fi
covered "$NEWPATH" && ok "cobertura confirmada em BACKUP_PATHS" || bad "cobertura não confirmada"

echo "== dump consistente + restauração isolada (sem tocar no banco produtivo)"
"$DUMP" --dump && ok "dump gerado" || bad "dump"
f=$(ls -1t "$NEWPATH"/daily/accessgateway-*.dump | head -n 1)
[ "$(stat -c '%a %U' "$f")" = "600 root" ] && [ "$(stat -c '%a %U' "$NEWPATH")" = "700 root" ] && ok "permissões: dump 0600 root, diretório 0700 root" || bad "permissões dos dumps"
"$DUMP" --restore-test && ok "restauração em PostgreSQL descartável sem rede: estrutura, migrations e contagens idênticas" || bad "teste de restauração"

echo "== snapshot do restic e provas de recuperação"
systemctl start home-server-backup.service && ok "home-server-backup.service concluído (snapshot executado)" || bad "snapshot falhou (veja: journalctl -u home-server-backup)"
snap=$(R snapshots --tag "$BACKUP_TAG" --compact | grep -E '^[0-9a-f]{8} ' | tail -n 1 | cut -d' ' -f1)
verify_snapshot
say "Cópia OFFLINE das chaves: sudo bash deploy/server/pre-deploy/keys-export.sh --export <arquivo> (procedimento em docs/T09.10.6)"
finish backup
