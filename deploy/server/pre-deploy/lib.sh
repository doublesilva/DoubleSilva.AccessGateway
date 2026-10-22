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
# finish é TERMINAL: encerra o processo com o código do resultado (0 = sem falhas, 1 = com falhas). Todos os roteiros o usam para encerrar um modo
# ("--check", "--verify", "--baseline" etc.); se ele apenas retornasse em caso de sucesso, a execução CONTINUARIA para as operações do modo seguinte (bug da T09.10.7).
finish() { # <rotulo>
  if [ "$FAIL" = 0 ]; then echo "RESULTADO ($1): OK"; exit 0; else echo "RESULTADO ($1): $FAIL FALHA(S)"; exit 1; fi
}
# imagens fixadas por digest (as mesmas do restante do repositório; já presentes no servidor)
PYTHON_IMAGE='python@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1'
PG_IMAGE='postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24'
AUTHELIA_IMAGE='authelia/authelia@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54'

# ---- verificações compartilhadas (T09.10.6, correções após a primeira execução no servidor) ----
# O Authelia 4.39 exige state com NO MÍNIMO 8 caracteres; um state curto faz TODOS os clientes válidos serem redirecionados com error=invalid_state.
OIDC_STATE=t091006check
# Hash do BLOCO de um cliente OIDC (do "- client_id: '<cliente>'" até o próximo cliente OU o fim do arquivo), sem comentários, linhas em branco e linhas "- client_id:".
# O hash não depende do que vem DEPOIS do bloco (outro cliente acrescentado, comentário, fim de arquivo).
client_block_hash() { # <arquivo> <cliente>
  sed -n "/^      - client_id: '$2'\$/,/^      - client_id: /p" "$1" | grep -vE '^[[:space:]]*(#|$)' | grep -v '^      - client_id: ' | sha256sum | cut -d' ' -f1
}
# Tamanho (bytes) de UM arquivo dentro de um snapshot do restic, ou vazio se o caminho EXATO não está no snapshot. Exige a função R (restic) do chamador.
# restic >= 0.16: "ls <snapshot> <diretório>" lista só os filhos imediatos; subpastas exigem --recursive. Sem ele, um dump em .../daily/ "não existe".
snap_file_size() { # <snapshot> <caminho-exato-do-arquivo>
  local flag=()
  R ls --help 2>&1 | grep -q -- '--recursive' && flag=(--recursive)
  R ls -l "${flag[@]}" "$1" "$(dirname "$2")" 2> /dev/null | awk -v p="$2" '$NF == p {print $4; exit}'
}
