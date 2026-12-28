#!/usr/bin/env bash
# Pacote SELETIVO e reprodutível da atualização de scripts/lldap-service-group.sh (T09.4.5), a partir de um COMMIT.
# Uso: scripts/build-service-group-package.sh [commit=HEAD] [saída=.tmp/service-group-pkg]
# Variáveis: OLD_REFS (padrão "3be5cef^": versões ANTERIORES aceitas pela trava de hash, separadas por espaço).
# Conteúdo: files/scripts/lldap-service-group.sh (do COMMIT), install-service-group.sh (do COMMIT), MANIFEST, PACKAGE.txt, SHA256SUMS.
# Mesmo commit => mesmo tar.gz (ordem, datas, donos e gzip -n fixos).
set -Eeuo pipefail
cd "$(dirname "$0")/.."
COMMIT=$(git rev-parse --verify "${1:-HEAD}^{commit}"); OUT=${2:-.tmp/service-group-pkg}; SHORT=${COMMIT:0:12}
OLD_REFS=${OLD_REFS:-3be5cef^}
EPOCH=$(git show -s --format=%ct "$COMMIT")
REL=scripts/lldap-service-group.sh
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/pkg/files/scripts" "$OUT"
get() { git -c core.autocrlf=false -c core.eol=lf show "$1:$2"; }
get "$COMMIT" "$REL" > "$W/pkg/files/$REL"
get "$COMMIT" scripts/install-service-group.sh > "$W/pkg/install-service-group.sh"
for f in "$W/pkg/files/$REL" "$W/pkg/install-service-group.sh"; do
  [ "$(tr -cd '\r' < "$f" | wc -c)" -eq 0 ] || { echo "ERRO: CRLF em $f" >&2; exit 1; }
  bash -n "$f"
done
chmod 755 "$W/pkg/install-service-group.sh" "$W/pkg/files/$REL"
OLD=""; for r in $OLD_REFS; do OLD="$OLD $(get "$r" "$REL" | sha256sum | cut -d' ' -f1)"; done
NEW=$(sha256sum < "$W/pkg/files/$REL" | cut -d' ' -f1)
case " $OLD " in *" $NEW "*) echo "ERRO: a versão nova é igual a uma anterior" >&2; exit 1 ;; esac
printf 'NEW_SHA256=%s\nKNOWN_OLD_SHA256=%s\nTARGET=%s\nMODE=755\n' "$NEW" "${OLD# }" "$REL" > "$W/pkg/MANIFEST"
printf 'commit %s\nold_refs %s\narquivo %s\n' "$COMMIT" "$OLD_REFS" "$REL" > "$W/pkg/PACKAGE.txt"
(cd "$W/pkg" && sha256sum --text MANIFEST PACKAGE.txt install-service-group.sh "files/$REL" > SHA256SUMS)
TB="$OUT/accessgateway-service-group-$SHORT.tar.gz"
tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' -C "$W/pkg" -cf - . | gzip -n -9 > "$TB"
(cd "$OUT" && sha256sum "$(basename "$TB")" > "$(basename "$TB").sha256")
echo "pacote: $TB"; cat "$TB.sha256"; echo "novo $NEW"; echo "anteriores aceitos:$OLD"
