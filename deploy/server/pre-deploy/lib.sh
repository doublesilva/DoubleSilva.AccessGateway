# shellcheck shell=bash
# T09.10.6 — funções comuns dos passos de homologação pré-Deploy (root no servidor). Nenhuma função imprime segredos.
# shellcheck disable=SC2034  # variáveis usadas por quem faz source
set -Eeuo pipefail
umask 077
[ "$(id -u)" != 0 ] || export PATH=/usr/sbin:/usr/bin:/sbin:/bin
FAIL=0
ok() { printf '[ OK ] %s\n' "$1"; }
bad() { printf '[FALHA] %s\n' "$1"; FAIL=$((FAIL + 1)); }
say() { printf '       %s\n' "$1"; }
need_root() { [ "$(id -u)" = 0 ] || [ "${AGW_TEST_NONROOT:-}" = 1 ] || { echo "execute com sudo" >&2; exit 1; }; }   # AGW_TEST_NONROOT: só laboratórios
sha() { sha256sum "$1" | cut -d' ' -f1; }
finish() { # <rotulo>
  if [ "$FAIL" = 0 ]; then echo "RESULTADO ($1): OK"; else echo "RESULTADO ($1): $FAIL FALHA(S)"; exit 1; fi
}
# imagens fixadas por digest (as mesmas do restante do repositório; já presentes no servidor)
PYTHON_IMAGE='python@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1'
PG_IMAGE='postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24'
AUTHELIA_IMAGE='authelia/authelia@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54'
