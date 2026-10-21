#!/usr/bin/env bash
# T09.10.3 — Prepara o Home Server para receber o pipeline de Deploy do AccessGateway. NÃO implanta API/BFF, NÃO inicia contêineres, NÃO executa
# migrations, NÃO toca em Authelia/LLDAP/Caddy/TLS, Saldo360, Jarvis ou HomeAutomation.
#
# Roda a partir do diretório de staging com os arquivos (copiados do repositório + a chave PÚBLICA):
#   deploy-accessgateway  compose.accessgateway-app.yml  sudoers-deploy-accessgateway  deploy.conf.template  release-signing-public.pem
#   ./install-deploy-infra.sh --check     valida os arquivos e mostra o que seria feito (sem escrever; funciona sem root)
#   sudo ./install-deploy-infra.sh --apply   cria diretórios, instala contrato, compose, chave pública, sudoers e deploy.conf (se ausente)
# Idempotente: arquivo existente e diferente é preservado como <arquivo>.prev-<data> antes de ser substituído.
set -Eeuo pipefail
umask 022
[ "$(id -u)" != 0 ] || export PATH=/usr/sbin:/usr/bin:/sbin:/bin   # como root o PATH é fixo; o --check sem root usa o PATH do operador
HERE="$(cd "$(dirname "$0")" && pwd)"
MODE=${1:-}
case "$MODE" in --check | --apply) ;; *) echo "uso: install-deploy-infra.sh --check | --apply" >&2; exit 2 ;; esac
DEPLOY_USER=${AGW_DEPLOY_USER:-deploy}
ROOT=${AGW_INSTALL_ROOT:-}   # somente testes: prefixo para ensaiar em diretório descartável
fail=0
ok() { printf '[ OK ] %s\n' "$1"; }
bad() { printf '[FALHA] %s\n' "$1"; fail=1; }
say() { printf '       %s\n' "$1"; }

for f in deploy-accessgateway compose.accessgateway-app.yml sudoers-deploy-accessgateway deploy.conf.template release-signing-public.pem; do
  [ -f "$HERE/$f" ] && [ ! -L "$HERE/$f" ] && ok "arquivo presente: $f" || bad "arquivo ausente: $f"
done
[ "$fail" = 0 ] || exit 1

# --- validações estáticas ---
bash -n "$HERE/deploy-accessgateway" && ok "contrato: sintaxe bash válida" || bad "contrato: sintaxe inválida"
head -n1 "$HERE/deploy-accessgateway" | grep -q '^#!/usr/bin/env bash$' && ok "contrato: shebang" || bad "contrato: shebang"
! grep -q $'\r' "$HERE/deploy-accessgateway" && ok "contrato: sem CRLF" || bad "contrato: contém CRLF"
[ "$(bash "$HERE/deploy-accessgateway" --protocol-version)" = 1 ] && ok "contrato: --protocol-version = 1" || bad "contrato: protocolo"
if openssl pkey -pubin -in "$HERE/release-signing-public.pem" -noout 2> /dev/null; then
  ok "chave pública: PEM válido ($(openssl pkey -pubin -in "$HERE/release-signing-public.pem" -noout -text 2> /dev/null | head -n1))"
else bad "chave pública: PEM inválido"; fi
if grep -q 'PRIVATE' "$HERE/release-signing-public.pem"; then bad "o arquivo contém material PRIVADO — abortando"; exit 1; fi
fp=$(openssl pkey -pubin -in "$HERE/release-signing-public.pem" -outform DER 2> /dev/null | sha256sum | awk '{print $1}')
say "fingerprint SHA-256 (DER) da chave pública: $fp  <- compare com o valor impresso no Windows"
if command -v visudo > /dev/null; then
  visudo -cf "$HERE/sudoers-deploy-accessgateway" > /dev/null 2>&1 && ok "sudoers: sintaxe válida (visudo -c)" || bad "sudoers: sintaxe inválida"
else say "visudo ausente aqui: a validação do sudoers é refeita no --apply"; fi
grep -E '^[^#]*ALL *= *\(ALL' "$HERE/sudoers-deploy-accessgateway" > /dev/null && bad "sudoers: concede ALL" || ok "sudoers: sem sudo irrestrito"
[ "$(grep -c 'NOPASSWD' "$HERE/sudoers-deploy-accessgateway")" = 1 ] && ok "sudoers: uma única regra NOPASSWD, restrita ao contrato" || bad "sudoers: regras inesperadas"
if command -v docker > /dev/null && docker compose version > /dev/null 2>&1; then
  svcs=$(docker compose -p accessgateway-app -f "$HERE/compose.accessgateway-app.yml" config --services 2> /dev/null | sort | tr '\n' ' ')
  [ "$svcs" = "accessgateway-api accessgateway-bff " ] && ok "compose válido; serviços: $svcs" || bad "compose: serviços inesperados ($svcs)"
  docker compose -p accessgateway-app -f "$HERE/compose.accessgateway-app.yml" config 2> /dev/null | grep -qi worker && bad "compose menciona worker" || ok "compose: worker ausente"
else say "docker compose ausente: validação do compose não executada"; fi
[ "$fail" = 0 ] || exit 1

d() { printf '%s%s' "$ROOT" "$1"; }
if [ "$MODE" = --check ]; then
  say "plano (--apply): cria $(d /srv/accessgateway-deploy) ($DEPLOY_USER:$DEPLOY_USER 0750), $(d /etc/accessgateway/deploy) (root 0755) com secrets/ (0700), $(d /etc/accessgateway/app) com secrets/ (0700) e tls/,"
  say "$(d /var/lib/accessgateway-deploy) (0700), $(d /var/backups/accessgateway-db) (0700); instala deploy-accessgateway em $(d /usr/local/sbin) (0755), compose.yml, chave pública (0644),"
  say "deploy.conf (somente se ausente) e /etc/sudoers.d/deploy-accessgateway (0440, validado com visudo antes). Nenhum contêiner, migration ou banco."
  exit 0
fi

[ "$(id -u)" = 0 ] || [ -n "$ROOT" ] || { echo "execute com sudo para --apply" >&2; exit 1; }
id "$DEPLOY_USER" > /dev/null 2>&1 || [ -n "$ROOT" ] || { echo "usuário $DEPLOY_USER inexistente" >&2; exit 1; }

install_file() { # origem destino modo
  local src=$1 dst=$2 mode=$3
  install -d -m 0755 "$(dirname "$dst")"
  if [ -f "$dst" ] && ! cmp -s "$src" "$dst"; then cp -p "$dst" "$dst.prev-$(date -u +%Y%m%dT%H%M%SZ)"; fi
  install -m "$mode" -o "${4:-root}" -g "${5:-root}" "$src" "$dst"
  ok "instalado: $dst ($mode)"
}
mkdir_owned() { install -d -m "$2" -o "${3:-root}" -g "${4:-root}" "$1"; ok "diretório: $1 ($2 ${3:-root}:${4:-root})"; }

if [ -n "$ROOT" ]; then own_deploy=(root root); else own_deploy=("$DEPLOY_USER" "$DEPLOY_USER"); fi
mkdir_owned "$(d /srv/accessgateway-deploy)" 0750 "${own_deploy[@]}"
mkdir_owned "$(d /etc/accessgateway)" 0755
mkdir_owned "$(d /etc/accessgateway/deploy)" 0755
mkdir_owned "$(d /etc/accessgateway/deploy/secrets)" 0700
mkdir_owned "$(d /etc/accessgateway/app)" 0755
mkdir_owned "$(d /etc/accessgateway/app/secrets)" 0700
mkdir_owned "$(d /etc/accessgateway/app/tls)" 0755
mkdir_owned "$(d /var/lib/accessgateway-deploy)" 0700
mkdir_owned "$(d /var/backups/accessgateway-db)" 0700

install_file "$HERE/release-signing-public.pem" "$(d /etc/accessgateway/deploy/release-signing-public.pem)" 0644
install_file "$HERE/compose.accessgateway-app.yml" "$(d /etc/accessgateway/deploy/compose.yml)" 0644
if [ -f "$(d /etc/accessgateway/deploy/deploy.conf)" ]; then ok "deploy.conf já existe: preservado"; else install_file "$HERE/deploy.conf.template" "$(d /etc/accessgateway/deploy/deploy.conf)" 0644; fi
install_file "$HERE/deploy-accessgateway" "$(d /usr/local/sbin/deploy-accessgateway)" 0755

if [ -z "$ROOT" ]; then
  tmp=$(mktemp); cp "$HERE/sudoers-deploy-accessgateway" "$tmp"
  visudo -cf "$tmp" > /dev/null || { rm -f "$tmp"; echo "sudoers inválido; nada instalado" >&2; exit 1; }
  install -m 0440 -o root -g root "$tmp" /etc/sudoers.d/deploy-accessgateway; rm -f "$tmp"
  # Valida SOMENTE o arquivo instalado (visudo -cf). O `visudo -c` global também reprova arquivos de OUTROS projetos (ex.: modo 0640 em
  # homeautomation-deploy); isso é registrado como aviso e nunca é corrigido aqui.
  visudo -cf /etc/sudoers.d/deploy-accessgateway > /dev/null || { rm -f /etc/sudoers.d/deploy-accessgateway; echo "sudoers instalado inválido; arquivo removido" >&2; exit 1; }
  ok "sudoers instalado e validado: /etc/sudoers.d/deploy-accessgateway (0440)"
  if ! glob=$(visudo -c 2>&1); then say "AVISO (preexistente, não alterado): visudo -c global reporta: $(printf '%s' "$glob" | grep -v 'deploy-accessgateway' | head -n 3 | tr '\n' ' ')"; fi
else
  install_file "$HERE/sudoers-deploy-accessgateway" "$(d /etc/sudoers.d/deploy-accessgateway)" 0440
fi
say "Pendências (não criadas por este script): banco/papéis do PostgreSQL do AccessGateway, DB_HOST/DB_NAME no deploy.conf, db-owner.pw, api.env/bff.env, CA do LLDAP em app/tls."
