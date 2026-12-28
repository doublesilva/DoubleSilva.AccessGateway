#!/usr/bin/env bash
# Pacote SELETIVO e reprodutível da instalação do esquema LLDAP (T09.5.13), a partir de um COMMIT.
# Uso: scripts/build-lldap-schema-package.sh [commit=HEAD] [saída=.tmp/lldap-schema-pkg]
# Conteúdo (layout do repositório): scripts/lldap-identity-schema.sh (--check), scripts/lldap-identity-schema-install.sh (inspect/install/verify),
# scripts/lldap-restore-isolated.sh, scripts/lib/images.sh, scripts/snapshot/lldap_verify.py, PACKAGE.txt, SHA256SUMS.
# O instalador SE RECUSA a rodar se o SHA256SUMS não conferir. Mesmo commit => mesmo tar.gz (ordem, datas, donos e gzip -n fixos).
set -Eeuo pipefail
cd "$(dirname "$0")/.."
# "WORKTREE" (somente laboratório/testes) empacota os arquivos do diretório de trabalho em vez de um commit.
if [ "${1:-HEAD}" = WORKTREE ]; then COMMIT=WORKTREE; EPOCH=0; SHORT=worktree; else COMMIT=$(git rev-parse --verify "${1:-HEAD}^{commit}"); EPOCH=$(git show -s --format=%ct "$COMMIT"); SHORT=${COMMIT:0:12}; fi
OUT=${2:-.tmp/lldap-schema-pkg}
FILES=(scripts/lldap-identity-schema.sh scripts/lldap-identity-schema-install.sh scripts/lldap-restore-isolated.sh scripts/lib/images.sh scripts/snapshot/lldap_verify.py)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/pkg" "$OUT"
for f in "${FILES[@]}"; do
  mkdir -p "$W/pkg/$(dirname "$f")"
  if [ "$COMMIT" = WORKTREE ]; then tr -d '\r' < "$f" > "$W/pkg/$f"; else git -c core.autocrlf=false -c core.eol=lf show "$COMMIT:$f" > "$W/pkg/$f"; fi
  [ "$(tr -cd '\r' < "$W/pkg/$f" | wc -c)" -eq 0 ] || { echo "ERRO: CRLF em $f" >&2; exit 1; }
  case "$f" in *.sh) bash -n "$W/pkg/$f"; chmod 755 "$W/pkg/$f" ;; *) chmod 644 "$W/pkg/$f" ;; esac
done
printf 'commit %s\narquivos %s\nuso: scripts/lldap-identity-schema-install.sh inspect|install|verify (ver docs/T09.5.13)\n' "$COMMIT" "${FILES[*]}" > "$W/pkg/PACKAGE.txt"
(cd "$W/pkg" && sha256sum --text PACKAGE.txt "${FILES[@]}" > SHA256SUMS)
TB="$OUT/accessgateway-lldap-schema-$SHORT.tar.gz"
tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' -C "$W/pkg" -cf - . | gzip -n -9 > "$TB"
(cd "$OUT" && sha256sum "$(basename "$TB")" > "$(basename "$TB").sha256")
echo "pacote: $TB"; cat "$TB.sha256"
