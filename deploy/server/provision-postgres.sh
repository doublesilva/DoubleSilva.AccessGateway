#!/usr/bin/env bash
# T09.10.4 — Provisiona o PostgreSQL EXCLUSIVO do AccessGateway no Home Server e liga o contrato de deploy a ele.
# Cria: contêiner "accessgateway-postgres" (projeto compose accessgateway-db, rede accessgateway_app, volume próprio, porta SÓ em loopback),
# banco "accessgateway" com dono "agw_owner" (sem SUPERUSER/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS), os 6 papéis do módulo SEM login
# e SEM privilégios (os GRANTs vêm de identity-roles.sql DEPOIS das migrations, no primeiro Deploy) e as credenciais em arquivos root 0600.
# NÃO executa migrations, NÃO cria o esquema funcional, NÃO inicia API/BFF/worker, NÃO toca no PostgreSQL do Saldo360, Authelia, LLDAP ou Caddy.
#
#   provision-postgres.sh --check            valida entradas e mostra o plano (sem escrever)
#   sudo provision-postgres.sh --apply       provisiona (idempotente) e valida
#   sudo provision-postgres.sh --rotate-owner  gera nova senha do agw_owner, aplica e verifica (a anterior fica em .prev-<data>, 0600)
# Recuperação de credenciais: root consegue SEMPRE rotacionar (--rotate-owner usa o socket local do contêiner); perdendo o arquivo da senha do dono,
# basta rotacionar. O volume `accessgateway_pgdata` e os dumps do contrato (BACKUP_DIR) são a base de restauração de DADOS.
set -Eeuo pipefail
umask 077
[ "$(id -u)" != 0 ] || export PATH=/usr/sbin:/usr/bin:/sbin:/bin
HERE="$(cd "$(dirname "$0")" && pwd)"
MODE=${1:-}
case "$MODE" in --check | --apply | --rotate-owner) ;; *) echo "uso: provision-postgres.sh --check | --apply | --rotate-owner" >&2; exit 2 ;; esac

# Valores fixos de produção. Só um processo NÃO root (laboratório) pode redirecioná-los.
ETC=/etc/accessgateway; DB_PORT=5710; CONTAINER=accessgateway-postgres; NETWORK=accessgateway_app; VOLUME=accessgateway_pgdata
PG_IMAGE='postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24'   # postgres:17-alpine, o mesmo digest do Saldo360/laboratórios
if [ "$(id -u)" != 0 ]; then
  ETC=${AGW_PROV_ETC:-$ETC}; DB_PORT=${AGW_DB_PORT:-$DB_PORT}; CONTAINER=${AGW_DB_CONTAINER:-$CONTAINER}; NETWORK=${AGW_APP_NETWORK:-$NETWORK}; VOLUME=${AGW_DB_VOLUME:-$VOLUME}; PG_IMAGE=${AGW_PG_IMAGE:-$PG_IMAGE}
fi
DB_NAME=accessgateway; DB_OWNER=agw_owner; DB_HOST=127.0.0.1
ROLES=(agw_api agw_api_ro agw_invite agw_worker agw_monitor agw_authz)
OWNER_PW="$ETC/deploy/db-owner.pw"; ADMIN_PW="$ETC/db/pg-admin.pw"; CONF="$ETC/deploy/deploy.conf"
fail=0
ok() { printf '[ OK ] %s\n' "$1"; }
bad() { printf '[FALHA] %s\n' "$1"; fail=1; }
say() { printf '       %s\n' "$1"; }
mountpath() { (cd "$1" && { pwd -W 2> /dev/null || pwd; }); }   # caminho de host para o Docker (Windows no laboratório, Linux no servidor)

compose() { AGW_DB_ETC=$DBETC_HOST AGW_DB_PORT=$DB_PORT AGW_DB_CONTAINER=$CONTAINER AGW_APP_NETWORK=$NETWORK AGW_DB_VOLUME=$VOLUME AGW_PG_IMAGE=$PG_IMAGE docker compose -p accessgateway-db -f "$DBETC_HOST/compose.yml" "$@"; }
sql_admin() { docker exec -i "$CONTAINER" psql -U agw_admin -d "${1:-postgres}" -v ON_ERROR_STOP=1 -q -X; }   # SQL pela entrada padrão; nada em argv
# Cliente como o do contrato: contêiner de cliente, rede do host/da aplicação, pgpass montado somente leitura.
pg_as_owner() { # <rede> <host> <porta> <argumentos do psql...>: o pgpass viaja pela ENTRADA PADRÃO para um arquivo 0600 dentro do contêiner (nunca argv/ambiente)
  local net=$1 host=$2 port=$3; shift 3
  { printf '%s:%s:%s:%s:' "$host" "$port" "$DB_NAME" "$DB_OWNER"; tr -d '
' < "$OWNER_PW" | sed 's/[\:]/\&/g'; printf '
'; }     | docker run --rm -i --network "$net" --user 0 --entrypoint sh "$PG_IMAGE" -c 'cat > /tmp/pgpass; chmod 600 /tmp/pgpass; PGPASSFILE=/tmp/pgpass exec psql "$@"' sh       -h "$host" -p "$port" -U "$DB_OWNER" -d "$DB_NAME" -X -At "$@"
}

for f in compose.accessgateway-db.yml pg_hba.accessgateway.conf; do [ -f "$HERE/$f" ] && [ ! -L "$HERE/$f" ] && ok "arquivo presente: $f" || bad "arquivo ausente: $f"; done
command -v docker > /dev/null && docker compose version > /dev/null 2>&1 && ok "docker compose disponível" || bad "docker compose indisponível"
docker image inspect "$PG_IMAGE" > /dev/null 2>&1 && ok "imagem do PostgreSQL já presente (sem download): ${PG_IMAGE:0:30}…" || bad "imagem $PG_IMAGE ausente (docker pull exige autorização explícita)"
grep -q 'host    all             all                                     all                                 reject' "$HERE/pg_hba.accessgateway.conf" && ok "pg_hba: regra final reject" || bad "pg_hba sem reject final"
! grep -Eq '^host[[:space:]].*trust' "$HERE/pg_hba.accessgateway.conf" && ok "pg_hba: nenhum trust por TCP" || bad "pg_hba com trust por TCP"
if [ "$MODE" != --rotate-owner ] && [ -z "$(docker ps -a --filter "name=^${CONTAINER}$" --format '{{.Names}}' 2> /dev/null)" ]; then
  ss -ltnH 2> /dev/null | awk '{print $4}' | grep -qE "[:.]${DB_PORT}$" && bad "porta ${DB_PORT} em uso" || ok "porta ${DB_PORT} livre"
fi
if [ "$MODE" = --check ] || [ "$fail" != 0 ]; then
  [ "$fail" = 0 ] || exit 1
  say "plano (--apply): $ETC/db (0700) com pg-admin.pw (0600, gerada) + pg_hba.conf + compose.yml; $OWNER_PW (root 0600, gerada); sobe $CONTAINER (rede $NETWORK, 127.0.0.1:$DB_PORT);"
  say "cria o papel $DB_OWNER (sem privilégios globais), o banco $DB_NAME e os papéis ${ROLES[*]} (NOLOGIN, sem privilégios); atualiza DB_* em $CONF (0600). Sem migrations."
  exit 0
fi

[ "$(id -u)" = 0 ] || [ -n "${AGW_PROV_ETC:-}" ] || { echo "execute com sudo" >&2; exit 1; }
owner_chown() { [ "$(id -u)" != 0 ] || chown root:root "$@"; }
# Em NTFS (laboratório no Windows) chmod não tem efeito; como root (produção) qualquer falha é fatal.
setmode() { chmod "$1" "${@:2}" 2> /dev/null || [ "$(id -u)" != 0 ]; }
NTFS=0; case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) NTFS=1 ;; esac
mkdir -p "$ETC" "$ETC/deploy" "$ETC/db"; setmode 0755 "$ETC" "$ETC/deploy"; setmode 0700 "$ETC/db"
owner_chown "$ETC/db"
DBETC_HOST=$(mountpath "$ETC/db")

genpw() { [ -s "$1" ] && return 1; (umask 077; openssl rand -hex 24 > "$1"); setmode 0600 "$1"; owner_chown "$1"; return 0; }
if genpw "$ADMIN_PW"; then ok "senha do bootstrap gerada: $ADMIN_PW (0600)"; else ok "senha do bootstrap já existe (preservada)"; fi
if [ "$MODE" = --apply ]; then
  if genpw "$OWNER_PW"; then ok "senha do dono gerada: $OWNER_PW (0600)"; else ok "senha do dono já existe (preservada)"; fi
fi
cp -f "$HERE/pg_hba.accessgateway.conf" "$ETC/db/pg_hba.conf"; cp -f "$HERE/compose.accessgateway-db.yml" "$ETC/db/compose.yml"; setmode 0644 "$ETC/db/pg_hba.conf" "$ETC/db/compose.yml"
owner_chown "$ETC/db/pg_hba.conf" "$ETC/db/compose.yml"
ok "arquivos de configuração instalados em $ETC/db"

if [ "$MODE" = --apply ]; then
  compose config --quiet && ok "compose do PostgreSQL válido"
  compose up -d > /dev/null 2>&1 && ok "contêiner $CONTAINER iniciado (porta ${DB_PORT} só em loopback)" || { bad "falha ao iniciar o PostgreSQL"; exit 1; }
  for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$CONTAINER" 2> /dev/null)" = healthy ] && break; sleep 2; done
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$CONTAINER")" = healthy ] && ok "PostgreSQL saudável" || { bad "PostgreSQL não ficou saudável"; exit 1; }
fi

rolelist=$(printf "'%s'," "${ROLES[@]}"); rolelist=${rolelist%,}
if [ "$MODE" = --apply ]; then
  { printf "\\\\set owner_pw '%s'\n" "$(tr -d '\r\n' < "$OWNER_PW")"; cat << SQL
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$DB_OWNER') AS mk_owner \\gset
\\if :mk_owner
CREATE ROLE $DB_OWNER LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD :'owner_pw';
\\endif
SELECT NOT EXISTS (SELECT FROM pg_database WHERE datname = '$DB_NAME') AS mk_db \\gset
\\if :mk_db
CREATE DATABASE $DB_NAME OWNER $DB_OWNER ENCODING 'UTF8' TEMPLATE template0;
\\endif
REVOKE ALL ON DATABASE $DB_NAME FROM PUBLIC;
DO \$\$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY[$rolelist] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT', r);
    END IF;
  END LOOP;
END \$\$;
\\c $DB_NAME
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
  } | sql_admin postgres && ok "banco $DB_NAME, dono $DB_OWNER e papéis ${#ROLES[@]} sem login criados (idempotente)"
fi

if [ "$MODE" = --rotate-owner ]; then
  [ -s "$OWNER_PW" ] && cp -p "$OWNER_PW" "$OWNER_PW.prev-$(date -u +%Y%m%dT%H%M%SZ)"
  (umask 077; openssl rand -hex 24 > "$OWNER_PW.new"); setmode 0600 "$OWNER_PW.new"
  { printf "\\\\set owner_pw '%s'\n" "$(tr -d '\r\n' < "$OWNER_PW.new")"; printf "ALTER ROLE %s PASSWORD :'owner_pw';\n" "$DB_OWNER"; } | sql_admin postgres
  mv -f "$OWNER_PW.new" "$OWNER_PW"; owner_chown "$OWNER_PW"; ok "senha do dono rotacionada (a anterior foi guardada em .prev-<data>, 0600)"
fi

# --- deploy.conf: valores reais de conectividade (demais chaves preservadas) ---
if [ -f "$CONF" ]; then
  cp -p "$CONF" "$CONF.prev-$(date -u +%Y%m%dT%H%M%SZ)"
  setkey() { # chave valor: substitui "K=" ou "#K=", senão acrescenta
    if grep -qE "^#?$1=" "$CONF"; then awk -v k="$1" -v v="$2" 'BEGIN{FS=OFS="="} $1==k||$1=="#"k{print k"="v; next} {print}' "$CONF" > "$CONF.tmp" && mv "$CONF.tmp" "$CONF"; else printf '%s=%s\n' "$1" "$2" >> "$CONF"; fi
  }
  setkey DB_HOST "$DB_HOST"; setkey DB_PORT "$DB_PORT"; setkey DB_NAME "$DB_NAME"; setkey DB_OWNER "$DB_OWNER"; setkey DB_OWNER_PASSWORD_FILE "$OWNER_PW"; setkey PG_CLIENT_IMAGE "$PG_IMAGE"
  setmode 0600 "$CONF"; owner_chown "$CONF"
  ok "deploy.conf atualizado (0600): DB_HOST=$DB_HOST DB_PORT=$DB_PORT DB_NAME=$DB_NAME DB_OWNER=$DB_OWNER"
else
  bad "deploy.conf ausente ($CONF): rode antes install-deploy-infra.sh --apply"
fi

# --- validações (somente leitura) ---
echo "== validações"
[ "$(pg_as_owner "$NETWORK" accessgateway-postgres 5432 -c 'select 1')" = 1 ] && ok "dono conecta pela rede $NETWORK com SCRAM e arquivo de senha" || bad "dono não conecta pela rede interna"
attrs=$(pg_as_owner "$NETWORK" accessgateway-postgres 5432 -c "select concat(rolsuper::int,rolcreatedb::int,rolcreaterole::int,rolreplication::int,rolbypassrls::int) from pg_roles where rolname = current_user")
[ "$attrs" = 00000 ] && ok "dono sem SUPERUSER, CREATEDB, CREATEROLE, REPLICATION e BYPASSRLS" || bad "atributos do dono: $attrs"
[ "$(pg_as_owner "$NETWORK" accessgateway-postgres 5432 -c "select count(*) from pg_roles where rolname in ($rolelist) and not rolcanlogin and not rolsuper and not rolcreaterole and not rolcreatedb")" = "${#ROLES[@]}" ] && ok "${#ROLES[@]} papéis do módulo existem, NOLOGIN e sem atributos" || bad "papéis do módulo"
[ "$(pg_as_owner "$NETWORK" accessgateway-postgres 5432 -c "select count(*) from pg_namespace where nspname not like 'pg\\_%' and nspname not in ('public','information_schema')")" = 0 ] && ok "nenhum esquema funcional criado (sem 'identity')" || say "esquema funcional já presente (migrations aplicadas por um Deploy anterior): nada a verificar aqui"
[ "$(pg_as_owner "$NETWORK" accessgateway-postgres 5432 -c "select count(*) from pg_tables where schemaname not in ('pg_catalog','information_schema')")" = 0 ] && ok "nenhuma tabela criada" || say "tabelas já presentes (migrations de um Deploy anterior)"
[ "$(pg_as_owner "$NETWORK" accessgateway-postgres 5432 -c "select has_database_privilege('public','$DB_NAME','CONNECT')::int")" = 0 ] && ok "PUBLIC sem CONNECT no banco" || bad "PUBLIC conecta no banco"
if docker run --rm --network "$NETWORK" --user 0 -e PGPASSWORD=x "$PG_IMAGE" psql -h accessgateway-postgres -U agw_admin -d postgres -X -At -c 'select 1' > /dev/null 2>&1; then bad "agw_admin conseguiu conectar por TCP"; else ok "superusuário de bootstrap rejeitado por TCP"; fi
if docker run --rm --network "$NETWORK" --user 0 -e PGPASSWORD=errada "$PG_IMAGE" psql -h accessgateway-postgres -U "$DB_OWNER" -d "$DB_NAME" -X -At -c 'select 1' > /dev/null 2>&1; then bad "senha errada foi aceita"; else ok "senha incorreta rejeitada"; fi
published=$(docker port "$CONTAINER" 5432/tcp | tr '\n' ' ')
case "$published" in "127.0.0.1:$DB_PORT "*) ok "porta publicada somente em loopback: $published" ;; *) bad "publicação inesperada: $published" ;; esac
[ "$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$CONTAINER")" = "$NETWORK " ] && ok "contêiner somente na rede $NETWORK" || bad "redes do contêiner"
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$CONTAINER" | grep -E '^POSTGRES_PASSWORD=' > /dev/null && bad "senha em variável de ambiente do contêiner" || ok "nenhuma senha em variável de ambiente (apenas POSTGRES_PASSWORD_FILE)"
if [ "$NTFS" = 1 ]; then say "NTFS (laboratório no Windows): verificação de modos 0600/dono pulada; ela roda no Linux/servidor"; else
for f in "$OWNER_PW" "$ADMIN_PW" "$CONF"; do m=$(stat -c '%a' "$f"); [ "$m" = 600 ] && ok "permissão 0600: $f" || bad "permissão $m em $f"; done
fi
[ "$(id -u)" != 0 ] || for f in "$OWNER_PW" "$ADMIN_PW" "$CONF"; do [ "$(stat -c '%U:%G' "$f")" = root:root ] && ok "dono root:root: $f" || bad "dono de $f"; done
! docker logs "$CONTAINER" 2>&1 | grep -qF "$(tr -d '\r\n' < "$OWNER_PW")" && ok "senha do dono ausente dos logs do PostgreSQL" || bad "senha do dono no log"
[ "$fail" = 0 ] || { echo "RESULTADO: FALHAS"; exit 1; }
echo "RESULTADO: PostgreSQL do AccessGateway provisionado e validado; nenhuma migration executada; API/BFF/worker não iniciados."
