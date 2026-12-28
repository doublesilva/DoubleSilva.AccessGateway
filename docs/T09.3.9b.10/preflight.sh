#!/usr/bin/env bash
# T09.3.9b.10 — Pré-flight operacional da migração de identidade: coleta de evidências SOMENTE LEITURA e SANITIZADA no Home Server.
# Não escreve nada (nem arquivos temporários), não cria/altera usuários, grupos, segredos, backend ou containers, não lê o conteúdo
# de nenhum segredo (só dono/modo/tamanho), não imprime hashes de senha nem e-mails (só "definido"/"ausente").
#
#   sudo bash preflight.sh            evidências do ambiente, do backup e do cadastro do diego
#   sudo bash preflight.sh --restic   + lista (só nomes) do que o último snapshot do restic contém do LLDAP (lê o repositório)
set -uo pipefail
ROOT="${GATEWAY_ROOT:-/srv/accessgateway}"; APP="${APP_DIR:-$ROOT/app}"
LLDAP=${GREEN_LLDAP:-accessgateway-lldap}; AUTHELIA=${GREEN_AUTHELIA:-accessgateway-authelia}
ENVF="$ROOT/accessgateway.env"; USERS="$ROOT/data/authelia/users_database.yml"
BACKUP_CONF="${BACKUP_CONF:-/etc/home-server-backup/backup.conf}"
PYTHON_IMAGE=python@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
[ "${ALLOW_NON_ROOT:-}" = 1 ] || [ "$(id -u)" = 0 ] || { echo "ERRO: execute com sudo" >&2; exit 2; }
PASS=0; BAD=0
ok() { printf '[OK]   %s\n' "$1"; PASS=$((PASS + 1)); }
no() { printf '[FALTA] %s\n' "$1"; BAD=$((BAD + 1)); }
sec() { printf '\n== %s\n' "$1"; }
st() { stat -c '%U:%G %a' "$1" 2> /dev/null || echo ausente; }
sha() { sha256sum "$1" 2> /dev/null | cut -d' ' -f1; }
want() { # arquivo hash-esperado descrição
  [ "$(sha "$1")" = "$2" ] && ok "$3: ${2:0:12}… (homologado)" || no "$3: hash $(sha "$1" | cut -c1-12)… diferente do homologado ${2:0:12}…"
}

sec "1. Arquivos homologados, backend, saúde e service-accounts"
want "$APP/scripts/authelia-backend.sh" e5ae29db5c6fa930aa111ef11537c8d726c870cbb3f4f1ee3ab68af7b7f31266 authelia-backend.sh
want "$APP/scripts/lib/common.sh" 890fc29746bdeebb08bcd4d662d58eb64dd9cd39d3b153123a29dd40801a5413 common.sh
want "$APP/scripts/lldap-migrate.sh" cc28e3c4b8f0f4dfe8ee647f674896b69029c31c235d3db758c4606520049b55 lldap-migrate.sh
want "$APP/authelia/configuration.ldap.yml" af63ec4a487eeda501a99b5a60fc542d41ff8a2216c043aedab60d4f9c1a6ee7 configuration.ldap.yml
want "$APP/tests/tools/compose_check.py" ea00267aaabd92aac0d5f0718c0035b1273620e3e6f715cb74b3d05e03e3615e compose_check.py
want "$APP/scripts/lldap-service-group.sh" 6002fa7cfb6060c0325f26c0bb0dfcf1e7843bf3e04949d5e26873479c7953dc lldap-service-group.sh
B=$(sed -n 's/^GATEWAY_AUTH_BACKEND=//p' "$ENVF" 2> /dev/null | tail -1 | tr -d "\"' \r")
[ "$B" != ldap ] && ok "backend configurado: '${B:-<vazio>}' (vazio = file)" || no "backend já é ldap"
MOUNT=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/config/configuration.yml"}}{{.Source}}{{end}}{{end}}' "$AUTHELIA" 2> /dev/null | sed 's#.*/##')
[ "$MOUNT" = configuration.yml ] && ok "Authelia em execução com configuration.yml (backend file)" || no "Authelia monta '$MOUNT'"
for c in "$LLDAP" "$AUTHELIA"; do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$c" 2> /dev/null)" = healthy ] && ok "$c healthy (início $(docker inspect -f '{{.State.StartedAt}}' "$c" | cut -c1-19))" || no "$c não está healthy"
done
bash "$APP/scripts/lldap-service-group.sh" status > /tmp/.p10g.$$ 2>&1; R=$?; sed 's/^/        /' /tmp/.p10g.$$; rm -f /tmp/.p10g.$$
[ "$R" = 0 ] && ok "service-accounts: status 0" || no "service-accounts: status $R"

sec "2. Segredos (somente dono, modo e tamanho; conteúdo nunca lido)"
perm() { # caminho esperado "dono:grupo modo" descrição
  local g; g=$(st "$1"); [ "$g" = "$2" ] && ok "$3: $g" || no "$3: $g (esperado $2)"
}
if [ -e "$ROOT/secrets/authelia/LDAP_PASSWORD" ]; then
  perm "$ROOT/secrets/authelia/LDAP_PASSWORD" "root:root 600" "LDAP_PASSWORD"
  [ -s "$ROOT/secrets/authelia/LDAP_PASSWORD" ] && ok "LDAP_PASSWORD não vazio ($(stat -c %s "$ROOT/secrets/authelia/LDAP_PASSWORD") bytes)" || no "LDAP_PASSWORD vazio"
else no "LDAP_PASSWORD ausente (o prepare/lldap-service-account.sh o cria)"; fi
bash "$APP/scripts/lldap-service-account.sh" status > /tmp/.p10s.$$ 2>&1 && ok "conta técnica authelia autentica com o LDAP_PASSWORD (bind)" || no "conta técnica não autentica"
sed 's/^/        /' /tmp/.p10s.$$ | sed -E 's/(senha|password)[^ ]*[:=] *[^ ]+/\1: <oculto>/I'; rm -f /tmp/.p10s.$$
LU=$(stat -c '%u:%g' "$ROOT/data/lldap" 2> /dev/null); [ "$LU" = 1000:1000 ] && ok "data/lldap pertence a 1000:1000" || no "data/lldap: $LU"
perm "$ROOT/data/lldap" "$(stat -c '%U:%G' "$ROOT/data/lldap" 2> /dev/null) 700" "data/lldap (modo)"
perm "$ROOT/data/lldap/users.db" "$(stat -c '%U:%G' "$ROOT/data/lldap" 2> /dev/null) 600" "users.db"
perm "$ROOT/secrets/lldap" "$(stat -c '%U:%G' "$ROOT/data/lldap" 2> /dev/null) 500" "secrets/lldap"
for f in KEY_SEED JWT_SECRET ADMIN_PASSWORD; do perm "$ROOT/secrets/lldap/$f" "$(stat -c '%U:%G' "$ROOT/data/lldap" 2> /dev/null) 400" "secrets/lldap/$f"; done
[ -d "$ROOT/secrets/migration" ] && echo "        secrets/migration existe: $(st "$ROOT/secrets/migration") ($(ls -A "$ROOT/secrets/migration" | wc -l) arquivo(s))" || echo "        secrets/migration ausente (ainda não houve migração)"

sec "3. Backup agendado do LLDAP"
echo "        timer: enabled=$(systemctl is-enabled home-server-backup.timer 2> /dev/null) active=$(systemctl is-active home-server-backup.timer 2> /dev/null); $(systemctl list-timers home-server-backup.timer --no-pager 2> /dev/null | sed -n 2p | cut -c1-90)"
LAST=$(journalctl -u home-server-backup --no-pager -o short-iso 2> /dev/null | grep -E 'Concluído\.' | tail -1)
[ -n "$LAST" ] && ok "última execução concluída: $(echo "$LAST" | cut -c1-25)" || no "nenhuma execução concluída no journal"
RUN=$(journalctl -u home-server-backup -n 400 --no-pager -o cat 2> /dev/null)
echo "$RUN" | grep -A1 'SQLite accessgateway-lldap:' | tail -1 | grep -q '"integrity_check": "ok"' && ok "snapshot SQLite do users.db do LLDAP na última execução, integrity_check ok" || no "snapshot SQLite do LLDAP ausente/inválido na última execução"
echo "        $(echo "$RUN" | grep -E 'restic backup \(' | tail -1)"; echo "        $(echo "$RUN" | grep -E 'resumo:' | tail -1 | cut -c1-140)"
echo "        Kuma: $(echo "$RUN" | grep -E 'Kuma notificado' | tail -1)"
if [ -r "$BACKUP_CONF" ]; then
  echo "        configuração efetiva ($BACKUP_CONF, $(st "$BACKUP_CONF")), linhas relevantes (caminhos; sem segredos):"
  grep -nE 'lldap|/srv/accessgateway|secrets|migration|KEY_SEED' "$BACKUP_CONF" | grep -v '^[0-9]*:[[:space:]]*#' | sed 's/^/          /'
  grep -qE '"accessgateway-lldap\|/srv/accessgateway/data/lldap/users.db"' "$BACKUP_CONF" && ok "backup.conf efetivo lista o snapshot consistente do users.db" || no "backup.conf efetivo sem o snapshot do users.db"
  grep -qE '^[[:space:]]*"?/srv/accessgateway"?[[:space:]]*$' "$BACKUP_CONF" && ok "BACKUP_PATHS inclui /srv/accessgateway (secrets/lldap/KEY_SEED vêm por aqui)" || echo "        (revisar manualmente: /srv/accessgateway não aparece como linha própria em BACKUP_PATHS)"
  grep -nE 'secrets/lldap|users\.db|data/lldap' "$BACKUP_CONF" | grep -iE 'exclu|^[0-9]+:[[:space:]]*"?!' | sed 's/^/          EXCLUSÃO? /'
else no "backup.conf efetivo ilegível"; fi
perm "$(awk -F'"' '/^RESTIC_PASSWORD_FILE=/{print $2}' "$BACKUP_CONF" 2> /dev/null)" "root:root 600" "arquivo de senha do restic (só modo)"
echo "        cópias do LLDAP em backups/lldap:"; ls -l --time-style=long-iso "$ROOT/backups/lldap" 2> /dev/null | awk 'NR>1{print "          "$1" "$3":"$4" "$5" "$6" "$7" "$8}' | tail -6
echo "        restaurações registradas: $(ls -d "$ROOT"/backups/lldap-restore-* 2> /dev/null | wc -l) em backups/lldap-restore-*; evidências de troca de backend: $(ls -d "$ROOT"/backups/backend-switch-* 2> /dev/null | wc -l)"
if [ "${1:-}" = --restic ]; then
  echo "        restic: conteúdo do último snapshot relativo ao LLDAP (somente nomes):"
  # shellcheck disable=SC1090
  ( set -a; . "$BACKUP_CONF"; set +a; restic -r "$RESTIC_REPOSITORY" --password-file "$RESTIC_PASSWORD_FILE" ls latest --tag "$BACKUP_TAG" 2> /dev/null | grep -E 'lldap' | sed 's/^/          /' | head -20 )
fi

sec "4. Cadastro atual no users_database.yml (sanitizado: sem hashes, sem e-mails)"
if [ -s "$USERS" ]; then
  echo "        arquivo: $(st "$USERS"), $(wc -l < "$USERS") linhas, sha256 $(sha "$USERS" | cut -c1-16)…"
  docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$ROOT/data/authelia:/src:ro" -v "$APP/scripts/migrate:/app:ro" "$PYTHON_IMAGE" python /app/authelia_users_export.py /src/users_database.yml --tsv 2> /dev/null \
    | awk -F'\037' 'BEGIN{print "        usuario | nome | e-mail | grupos | desativado"} {printf "        %s | %s | %s | %s | %s\n", $1, $2, ($4==""?"ausente":"definido"), $5, $6}'
else no "users_database.yml ilegível/ausente"; fi

sec "5. Grupos: o que o prepare criará / preservará"
GR=$(docker exec -i "$LLDAP" sh -c '
  T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token)
  echo "{\"query\":\"{groups{displayName users{id}}}\"}" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql | jq -r ".data.groups[] | \"\(.displayName)=\(.users|length)\""' 2> /dev/null)
echo "$GR" | sed 's/^/        grupo LLDAP atual: /'
for g in home-admin home-user gateway-disabled; do echo "$GR" | grep -q "^$g=" && echo "        $g: já existe (o prepare não recria)" || echo "        $g: será CRIADO pelo prepare"; done
echo "        O prepare só cria grupos faltantes e não remove/renomeia nenhum; membros de service-accounts não são tocados."

printf '\n== RESULTADO: %d OK, %d FALTA (somente leitura; nada foi alterado)\n' "$PASS" "$BAD"
[ "$BAD" = 0 ]
