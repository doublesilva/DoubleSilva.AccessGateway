#!/usr/bin/env bash
# T09.3.9b.8 — Monta o pacote reproduzível do cutover a partir de um commit (padrão: o commit homologado 4628a0c).
#   bash docs/T09.3.9b.8/build-package.sh [commit] [saida.tar.gz]
# Conteúdo: p9b8/{run.sh, MANIFEST.sha256, authelia-backend.sh, common.sh, lldap-migrate.sh, configuration.ldap.yml, compose_check.py}
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
C=${1:-4628a0c}; OUT=${2:-.tmp/pkg98/p9b8.tar.gz}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/p9b8" "$(dirname "$OUT")"
get() { git -c core.autocrlf=false show "$C:$1" > "$W/p9b8/$2"; }
get scripts/authelia-backend.sh authelia-backend.sh
get scripts/lib/common.sh common.sh
get scripts/lldap-migrate.sh lldap-migrate.sh
get authelia/configuration.ldap.yml configuration.ldap.yml
get tests/tools/compose_check.py compose_check.py
tr -d '\r' < docs/T09.3.9b.8/run.sh > "$W/p9b8/run.sh"
( cd "$W/p9b8" && sha256sum --text authelia-backend.sh common.sh lldap-migrate.sh configuration.ldap.yml compose_check.py > MANIFEST.sha256 )
# determinismo entre plataformas: modos explícitos (755 no diretório, 644 nos arquivos — o instalador roda com `bash run.sh`),
# ordem fixa (LC_ALL=C), dono 0/0, data fixa, gzip sem nome/data. O manifesto usa `sha256sum --text` (duas barras de espaço;
# o sha256sum do Git Bash/Windows emitiria " *nome").
T="$W/p9b8.tar"; TAROPT=(--owner=0 --group=0 --numeric-owner --mtime='2026-10-17 00:00:00Z' -C "$W")
tar "${TAROPT[@]}" --mode=755 --no-recursion -cf "$T" p9b8
mapfile -t LIST < <(cd "$W" && find p9b8 -type f | LC_ALL=C sort)
tar "${TAROPT[@]}" --mode=644 -rf "$T" "${LIST[@]}"
gzip -n < "$T" > "$OUT"
sha256sum --text "$OUT"
