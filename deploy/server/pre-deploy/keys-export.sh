#!/usr/bin/env bash
# T09.10.6 — Cópia OFFLINE das chaves do CPF/HMAC/idempotência. Perder essas chaves torna os CPFs cadastrados IRRECUPERÁVEIS; o restic já guarda uma cópia, mas a
# cópia offline protege contra perda do servidor E do repositório de backup. O arquivo gerado é CRIPTOGRAFADO (AES-256-CBC, PBKDF2 600000 iterações, sal aleatório) com
# uma frase-senha digitada duas vezes no terminal; a frase nunca vai a argv, ambiente, arquivo ou log. O conteúdo das chaves nunca é impresso.
#   keys-export.sh --export <arquivo.enc>   gera o pacote criptografado (0600 root) e imprime só nomes, tamanho e sha256 do pacote
#   keys-export.sh --verify <arquivo.enc>   pede a frase, decifra em memória e confere nomes e hashes contra as chaves vivas (não grava nada)
# Guarda: (1) o arquivo .enc, (2) a frase-senha em local DIFERENTE (gerenciador de senhas / papel no cofre), (3) NUNCA em mídia no hub USB do servidor (ver docs).
set -Eeuo pipefail
umask 077
[ "$(id -u)" != 0 ] || export PATH=/usr/sbin:/usr/bin:/sbin:/bin
MODE=${1:-}; OUT=${2:-}
case "$MODE" in --export | --verify) ;; *) echo "uso: keys-export.sh --export <arquivo.enc> | --verify <arquivo.enc>" >&2; exit 2 ;; esac
[ -n "$OUT" ] || { echo "informe o arquivo" >&2; exit 2; }
SEC=${AGW_KEYS_DIR:-/etc/accessgateway/app/secrets/api}
if [ "$(id -u)" != 0 ] && [ -z "${AGW_KEYS_DIR:-}" ]; then echo "execute com sudo" >&2; exit 1; fi
passphrase() { # lê a frase do terminal (ou de AGW_KEYS_PASSFILE, só em testes por processo não root)
  local p1 p2
  if [ "$(id -u)" != 0 ] && [ -n "${AGW_KEYS_PASSFILE:-}" ]; then tr -d '\r\n' < "$AGW_KEYS_PASSFILE"; return; fi
  [ -t 0 ] || { echo "é preciso um terminal para digitar a frase-senha" >&2; return 1; }
  read -r -s -p "Frase-senha: " p1 < /dev/tty >&2; echo >&2
  if [ "$MODE" = --export ]; then read -r -s -p "Repita a frase-senha: " p2 < /dev/tty >&2; echo >&2; [ "$p1" = "$p2" ] || { echo "frases diferentes" >&2; return 1; }; fi
  [ "${#p1}" -ge 16 ] || { echo "use ao menos 16 caracteres" >&2; return 1; }
  printf '%s' "$p1"
}
files() { ( cd "$SEC" && ls cpf-encryption/*.key cpf-hmac.key idempotency-hmac.key 2> /dev/null ); }
[ -n "$(files)" ] || { echo "nenhuma chave encontrada em $SEC" >&2; exit 1; }

if [ "$MODE" = --export ]; then
  [ ! -e "$OUT" ] || { echo "recuso sobrescrever $OUT" >&2; exit 1; }
  PASS=$(passphrase)
  ( cd "$SEC" && mapfile -t F < <(files) && tar -cf - --owner=0 --group=0 --numeric-owner --mtime=@0 "${F[@]}" ) \
    | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass fd:3 -out "$OUT" 3<<< "$PASS"
  chmod 0600 "$OUT"
  echo "[ OK ] pacote criptografado: $OUT ($(stat -c %s "$OUT") bytes)"
  echo "       sha256 do pacote: $(sha256sum "$OUT" | cut -d' ' -f1)"
  echo "       conteúdo (nomes): $(files | tr '\n' ' ')"
  echo "       Próximo passo: rode --verify, copie o .enc para o cofre e guarde a frase SEPARADAMENTE."
  exit 0
fi
[ -f "$OUT" ] || { echo "arquivo inexistente" >&2; exit 1; }
PASS=$(passphrase)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass fd:3 -in "$OUT" 3<<< "$PASS" | tar -xf - -C "$TMP" || { echo "[FALHA] frase incorreta ou pacote corrompido" >&2; exit 1; }
bad=0
for f in $(files); do
  if [ -f "$TMP/$f" ] && [ "$(sha256sum < "$TMP/$f")" = "$(sha256sum < "$SEC/$f")" ]; then echo "[ OK ] $f: idêntica à chave viva"; else echo "[FALHA] $f: ausente ou diferente"; bad=1; fi
done
extra=$(cd "$TMP" && find . -type f | sed 's#^\./##' | sort | comm -23 - <(files | sort) || true)
[ -z "$extra" ] || { echo "[FALHA] arquivos extras no pacote: $extra"; bad=1; }
[ "$bad" = 0 ] && echo "RESULTADO (verify): pacote íntegro e igual às chaves vivas" || { echo "RESULTADO (verify): FALHA"; exit 1; }
