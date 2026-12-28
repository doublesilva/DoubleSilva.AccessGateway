#!/usr/bin/env bash
# T09.10.6 — Executa, em ordem segura, os passos de homologação pré-Deploy no servidor. Para no primeiro passo que falhar. NÃO executa o Deploy, migrations nem inicia API/BFF/worker.
#   sudo bash homologate.sh --check            diagnóstico de TODOS os passos (nada é alterado)
#   sudo bash homologate.sh --apply [passos]   aplica (padrão: backup firewall authelia); passos: backup | firewall | authelia
#   passos somente leitura sempre ao final: lldap-group
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
MODE=${1:---check}
case "$MODE" in --check | --apply) ;; *) echo "uso: homologate.sh --check | --apply [backup] [firewall] [authelia]" >&2; exit 2 ;; esac
shift || true
STEPS=("$@"); [ "${#STEPS[@]}" -gt 0 ] || STEPS=(backup firewall authelia)
for s in "${STEPS[@]}"; do case "$s" in backup | firewall | authelia) ;; *) echo "passo inválido: $s" >&2; exit 2 ;; esac; done
[ "$(id -u)" = 0 ] || { echo "execute com sudo" >&2; exit 1; }
[ "$MODE" != --apply ] || echo "ATENÇÃO: o passo 'authelia' recria o Authelia e encerra as sessões ativas (todos entram de novo)."
for s in "${STEPS[@]}"; do
  echo; echo "################ passo: $s ($MODE)"
  case "$s" in
    backup) bash "$HERE/backup.sh" "$MODE" ;;
    firewall) bash "$HERE/firewall.sh" "$MODE" ;;
    authelia) bash "$HERE/authelia-client.sh" "$MODE" ;;
  esac
done
echo; echo "################ passo: lldap-group (somente leitura)"
bash "$HERE/lldap-group.sh"
echo; echo "Homologação ($MODE) concluída. Nenhum Deploy, migration ou serviço de aplicação foi executado."
