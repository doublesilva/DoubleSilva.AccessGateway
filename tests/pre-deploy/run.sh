#!/usr/bin/env bash
# T09.10.6 — Laboratório da cópia offline das chaves (deploy/server/pre-deploy/keys-export.sh): contêiner Linux descartável, usuário não root, chaves FICTÍCIAS.
# Prova: exportação criptografada, verificação contra as chaves vivas, frase errada, pacote adulterado, arquivo extra, recusa de sobrescrever, e que nem a frase nem as chaves aparecem
# na saída. Não toca no servidor.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
HOST_REPO=$(pwd -W 2> /dev/null || pwd)
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
OUT=.tmp/t09.10.6-keys; rm -rf "$OUT"; mkdir -p "$OUT"
cat > "$OUT/inner.sh" << 'EOS'
set -u
PASS=0; FAIL=0
ok() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf '[FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
W=/tmp/k; rm -rf "$W"; mkdir -p "$W/keys/cpf-encryption"
for f in cpf-encryption/k2026a.key cpf-encryption/k2025a.key cpf-hmac.key idempotency-hmac.key; do openssl rand -base64 32 > "$W/keys/$f"; done
PASSPHRASE='frase-de-laboratorio-0123456789'; printf '%s' "$PASSPHRASE" > "$W/pass"; printf 'outra-frase-de-laboratorio-9999' > "$W/pass2"
export AGW_KEYS_DIR="$W/keys" AGW_KEYS_PASSFILE="$W/pass"
K=/repo/deploy/server/pre-deploy/keys-export.sh
bash "$K" --export "$W/out.enc" > "$W/export.log" 2>&1 && ok "exportação criptografada concluída" || { bad "exportação: $(tail -n 3 "$W/export.log")"; cat "$W/export.log"; }
[ "$(stat -c %a "$W/out.enc")" = 600 ] && ok "pacote 0600" || bad "modo do pacote"
head -c 8 "$W/out.enc" | grep -q '^Salted__' && ok "formato OpenSSL com sal aleatório (Salted__)" || bad "sem sal"
grep -q "cpf-hmac.key" "$W/export.log" && ok "a saída lista os NOMES dos arquivos incluídos" || bad "nomes ausentes"
! grep -rqF "$PASSPHRASE" "$W/export.log" && ok "a frase-senha não aparece na saída" || bad "frase vazou"
leak=0; for f in "$W"/keys/cpf-encryption/*.key "$W"/keys/*.key; do grep -qF "$(cat "$f")" "$W/export.log" && leak=1; done; [ "$leak" = 0 ] && ok "nenhuma chave aparece na saída" || bad "chave vazou"
! grep -qF "$(cat "$W/keys/cpf-hmac.key")" "$W/out.enc" && ok "o pacote não contém as chaves em texto claro" || bad "texto claro no pacote"
bash "$K" --verify "$W/out.enc" > "$W/verify.log" 2>&1 && grep -q "RESULTADO (verify): pacote íntegro" "$W/verify.log" && ok "verificação: pacote íntegro e igual às chaves vivas ($(grep -c '^\[ OK \]' "$W/verify.log") arquivos)" || bad "verify: $(tail -n 3 "$W/verify.log")"
AGW_KEYS_PASSFILE="$W/pass2" bash "$K" --verify "$W/out.enc" > "$W/vwrong.log" 2>&1 && bad "frase errada aceita" || ok "frase errada é recusada"
bash "$K" --export "$W/out.enc" > "$W/again.log" 2>&1 && bad "sobrescreveu o pacote existente" || ok "recusa sobrescrever pacote existente"
cp "$W/out.enc" "$W/tampered.enc"; printf 'X' | dd of="$W/tampered.enc" bs=1 seek=100 conv=notrunc 2> /dev/null
bash "$K" --verify "$W/tampered.enc" > "$W/vt.log" 2>&1 && bad "pacote adulterado aceito" || ok "pacote adulterado é recusado"
openssl rand -base64 32 > "$W/keys/cpf-encryption/k2027a.key"
bash "$K" --verify "$W/out.enc" > "$W/vnew.log" 2>&1 && bad "chave nova viva não detectada" || ok "chave viva criada depois do pacote é detectada como ausente do pacote (reexporte)"
rm "$W/keys/cpf-encryption/k2027a.key"; echo x > "$W/keys/cpf-hmac.key"
bash "$K" --verify "$W/out.enc" > "$W/vchg.log" 2>&1 && bad "chave viva alterada não detectada" || ok "chave viva alterada é detectada (hash diferente)"
AGW_KEYS_DIR="$W/empty" bash "$K" --export "$W/e.enc" > /dev/null 2>&1 && bad "exportou sem chaves" || ok "recusa exportar quando não há chaves"
printf '\nRESULTADO keys-export: %s PASS, %s FAIL\n' "$PASS" "$FAIL"; [ "$FAIL" = 0 ]
EOS
docker run --rm -v "$HOST_REPO:/repo:ro" -v "$HOST_REPO/$OUT:/o" --entrypoint bash mcr.microsoft.com/dotnet/sdk:10.0 -c 'setpriv --reuid=1000 --regid=1000 --clear-groups bash /o/inner.sh' 2>&1 | tee "$OUT/run.log" | tail -n 20
grep -q "RESULTADO keys-export: .* 0 FAIL" "$OUT/run.log"

# ---- parte 2: lldap-group.sh contra um LLDAP descartável (mesma imagem de produção) ----
ID="agwlldap$$"
# shellcheck disable=SC2317
cleanup2() { docker rm -f "$ID" > /dev/null 2>&1 || true; docker volume rm "$ID-sec" > /dev/null 2>&1 || true; }
trap cleanup2 EXIT
docker volume create "$ID-sec" > /dev/null
docker run --rm -v "$ID-sec:/s" --entrypoint sh "$LLDAP_IMAGE" -c 'od -An -tx1 -N24 /dev/urandom | tr -d " \n" > /s/JWT_SECRET; od -An -tx1 -N24 /dev/urandom | tr -d " \n" > /s/KEY_SEED; printf "senha-lab-lldap-0123456789" > /s/ADMIN_PASSWORD; chown -R 1000:1000 /s; chmod 400 /s/*' > /dev/null
docker run -d --name "$ID" -v "$ID-sec:/secrets" -v "$HOST_REPO/lldap/lldap_config.toml:/config/lldap_config.toml:ro" -e LLDAP_KEY_SEED_FILE=/secrets/KEY_SEED -e LLDAP_JWT_SECRET_FILE=/secrets/JWT_SECRET -e LLDAP_LDAP_USER_PASS_FILE=/secrets/ADMIN_PASSWORD "$LLDAP_IMAGE" run --config-file /config/lldap_config.toml > /dev/null
for _ in $(seq 1 40); do docker exec "$ID" sh -c 'curl -sf http://localhost:17170/health >/dev/null 2>&1 || wget -qO- http://localhost:17170/health >/dev/null 2>&1' 2> /dev/null && break; sleep 1; done
sleep 3
gq() { printf '%s' "$1" | docker exec -i "$ID" sh -c 'Q=$(cat); T=$(jq -n --rawfile p /secrets/ADMIN_PASSWORD "{username:\"admin\",password:(\$p|rtrimstr(\"\n\"))}" | curl -sf -X POST -H "Content-Type: application/json" --data-binary @- http://localhost:17170/auth/simple/login | jq -r .token); printf %s "$Q" | curl -sf -H "Authorization: Bearer $T" -H "Content-Type: application/json" --data-binary @- http://localhost:17170/api/graphql'; }
gq '{"query":"mutation{createUser(user:{id:\"diego\",email:\"diego@lab.test\"}){id}}"}' > /dev/null && echo "[PASS] usuário humano de laboratório criado (apenas no LLDAP descartável)" || echo "[FAIL] createUser de laboratório"
export AGW_TEST_NONROOT=1 AGW_LLDAP_CONTAINER="$ID"
G=deploy/server/pre-deploy/lldap-group.sh
run_g() { bash "$G" "$@" 2>&1; }
g_has() { local o; o=$(run_g "${@:2}" || true); grep -q "$1" <<< "$o"; }
res=0
g_has "grupo gateway-admin NÃO existe" && echo "[PASS] --check informa que o grupo não existe (sem criar nada)" || { echo "[FAIL] check inicial"; res=1; }
! g_has "grupo gateway-admin EXISTE" && echo "[PASS] o --check não criou o grupo" || { echo "[FAIL] check criou"; res=1; }
for bad in admin authelia gateway-api; do g_has "RESULTADO (lldap-group): 1 FALHA" --create-group --member "$bad" && echo "[PASS] --create-group recusa conta técnica: $bad" || { echo "[FAIL] aceitou $bad"; res=1; }; done
g_has "não existe no LLDAP (esta ação não cria contas)" --create-group --member inexistente && echo "[PASS] --create-group recusa usuário inexistente (não cria contas)" || { echo "[FAIL] usuário inexistente"; res=1; }
! run_g --create-group > /dev/null && echo "[PASS] --create-group exige --member explícito" || { echo "[FAIL] sem --member"; res=1; }
run_g --create-group --member diego > "$OUT/lg.log" || true; grep -q "grupo gateway-admin criado" "$OUT/lg.log" && grep -q "diego adicionado a gateway-admin" "$OUT/lg.log" && grep -q "RESULTADO (lldap-group): OK" "$OUT/lg.log" && echo "[PASS] --create-group cria o grupo e adiciona SÓ o usuário informado" || { echo "[FAIL] criação"; cat "$OUT/lg.log"; res=1; }
g_has "já existia" --create-group --member diego && echo "[PASS] idempotente (grupo e membro já existentes)" || { echo "[FAIL] idempotência"; res=1; }
g_has "gateway-admin tem 1 membro(s): diego" && echo "[PASS] --check mostra o membro para conferência" || { echo "[FAIL] membros"; res=1; }
[ "$(gq '{"query":"{ groups { displayName } }"}' | grep -o '"displayName"' | wc -l)" = 4 ] && echo "[PASS] nenhum outro grupo foi criado ou alterado (3 nativos do LLDAP + gateway-admin)" || { echo "[FAIL] contagem de grupos"; res=1; }

# ---- parte 3: correções da primeira execução no servidor (T09.10.6) ----
echo "== verificador do backup contra o restic REAL (0.16.4, a mesma versão do servidor)"
. deploy/server/pre-deploy/lib.sh
RID="agwrestic$$"
# shellcheck disable=SC2317
cleanup3() { docker volume rm "$RID-repo" "$RID-dumps" "$RID-keys" > /dev/null 2>&1 || true; }
trap 'cleanup3; cleanup2' EXIT
RESTIC=restic/restic:0.16.4
for v in repo dumps keys; do docker volume create "$RID-$v" > /dev/null; done
docker run --rm -v "$RID-dumps:/var/backups/accessgateway-db" -v "$RID-keys:/etc/accessgateway/app/secrets/api" --entrypoint sh "$RESTIC" -c '
  mkdir -p /var/backups/accessgateway-db/daily /etc/accessgateway/app/secrets/api/cpf-encryption
  head -c 4321 /dev/urandom > /var/backups/accessgateway-db/daily/accessgateway-20261022T171348Z.dump
  head -c 44 /dev/urandom | base64 -w0 > /etc/accessgateway/app/secrets/api/cpf-encryption/k2026a.key
  head -c 44 /dev/urandom | base64 -w0 > /etc/accessgateway/app/secrets/api/cpf-hmac.key
  head -c 44 /dev/urandom | base64 -w0 > /etc/accessgateway/app/secrets/api/idempotency-hmac.key'
echo "restic-senha-de-laboratorio" | docker run --rm -i -v "$RID-repo:/repo" --entrypoint sh "$RESTIC" -c 'cat > /repo/.pw'
R() { docker run --rm -e RESTIC_PASSWORD_FILE=/repo/.pw -e RESTIC_REPOSITORY=/repo/r -v "$RID-repo:/repo" -v "$RID-dumps:/var/backups/accessgateway-db:ro" -v "$RID-keys:/etc/accessgateway/app/secrets/api:ro" "$RESTIC" "$@"; }
R init > /dev/null 2>&1 && R backup --tag lab /var/backups/accessgateway-db /etc/accessgateway/app/secrets/api > /dev/null 2>&1 && echo "[PASS] repositório restic real criado e snapshot de laboratório feito" || { echo "[FAIL] restic de laboratório"; res=1; }
SNAP=$(R snapshots --tag lab --compact | grep -E '^[0-9a-f]{8} ' | tail -n 1 | cut -d' ' -f1)
DUMPF=/var/backups/accessgateway-db/daily/accessgateway-20261022T171348Z.dump
old=$(R ls "$SNAP" /var/backups/accessgateway-db 2> /dev/null | grep -c '\.dump$' || true)
[ "$old" = 0 ] && echo "[PASS] CAUSA REPRODUZIDA: 'restic ls <snap> <dir>' SEM --recursive não vê o dump em daily/ (contagem antiga = $old)" || { echo "[FAIL] não reproduziu a causa (contagem=$old)"; res=1; }
[ "$(R ls --recursive "$SNAP" /var/backups/accessgateway-db 2> /dev/null | grep -c '\.dump$')" = 1 ] && echo "[PASS] com --recursive o dump aparece (1)" || { echo "[FAIL] --recursive"; res=1; }
sz=$(snap_file_size "$SNAP" "$DUMPF")
[ "$sz" = 4321 ] && echo "[PASS] snap_file_size devolve o tamanho exato do dump no snapshot ($sz bytes)" || { echo "[FAIL] snap_file_size: '$sz'"; res=1; }
[ -z "$(snap_file_size "$SNAP" /var/backups/accessgateway-db/daily/accessgateway-inexistente.dump)" ] && echo "[PASS] dump que NÃO pertence ao snapshot não é aceito (caminho exato)" || { echo "[FAIL] aceitou dump inexistente"; res=1; }
[ -z "$(snap_file_size "$SNAP" /var/backups/accessgateway-db/accessgateway-20261022T171348Z.dump)" ] && echo "[PASS] caminho parecido, mas errado (fora de daily/), não é aceito" || { echo "[FAIL] aceitou caminho errado"; res=1; }
[ "$(snap_file_size "$SNAP" /etc/accessgateway/app/secrets/api/cpf-encryption/k2026a.key)" = 60 ] && [ "$(snap_file_size "$SNAP" /etc/accessgateway/app/secrets/api/cpf-hmac.key)" = 60 ] && echo "[PASS] as chaves também são conferidas por caminho exato e tamanho" || { echo "[FAIL] chaves"; res=1; }
# novo dump DEPOIS do snapshot (tamanho/arquivo diferente do snapshot) deve ser reprovado
docker run --rm -v "$RID-dumps:/var/backups/accessgateway-db" --entrypoint sh "$RESTIC" -c 'head -c 999 /dev/urandom > /var/backups/accessgateway-db/daily/accessgateway-20261023T000000Z.dump'
[ -z "$(snap_file_size "$SNAP" /var/backups/accessgateway-db/daily/accessgateway-20261023T000000Z.dump)" ] && echo "[PASS] dump criado depois do snapshot NÃO consta nele (prova de pertinência)" || { echo "[FAIL] dump posterior aceito"; res=1; }

echo "== Authelia: causa dos clientes 'rejeitados' e da divergência de saldo360"
. deploy/server/pre-deploy/lib.sh
git show 06a4efd~1:authelia/configuration.ldap.yml > "$OUT/instalado.yml" 2> /dev/null || git show HEAD:authelia/configuration.ldap.yml > "$OUT/instalado.yml"
git show 06a4efd:authelia/configuration.ldap.yml > "$OUT/novo.yml" # a versão da T09.10.6 (a T09.10.8 altera deliberadamente os blocos do saldo360 e do BFF, com roteiro próprio)
ok_blocks=1; for cl in homeautomation-panel homeautomation-outhome jarvis-home saldo360; do [ "$(client_block_hash "$OUT/instalado.yml" "$cl")" = "$(client_block_hash "$OUT/novo.yml" "$cl")" ] || ok_blocks=0; done
[ "$ok_blocks" = 1 ] && echo "[PASS] os 4 clientes existentes (inclusive saldo360, o último do arquivo) têm bloco idêntico entre o instalado e o novo" || { echo "[FAIL] bloco divergente"; res=1; }
[ "$(client_block_hash "$OUT/novo.yml" gateway-admin-bff)" != "$(client_block_hash "$OUT/instalado.yml" gateway-admin-bff)" ] && echo "[PASS] o cliente novo só existe no arquivo novo" || { echo "[FAIL] cliente novo"; res=1; }
sed "/client_id: 'saldo360'/,/^      - client_id: 'gateway-admin-bff'/ s#'https://saldo360.home.doublesilva.com/signin-oidc'#'https://outro.invalid/signin-oidc'#" "$OUT/novo.yml" > "$OUT/mut.yml"
[ "$(client_block_hash "$OUT/mut.yml" saldo360)" != "$(client_block_hash "$OUT/instalado.yml" saldo360)" ] && echo "[PASS] (mutação) alterar o redirect do saldo360 é DETECTADO" || { echo "[FAIL] mutação não detectada"; res=1; }
# a lógica ANTIGA (sed '$d' com intervalo até o próximo cliente) divergia só no saldo360: documentado e reproduzido
oldlogic() { sed -n "/client_id: '$2'/,/^      - client_id:/p" "$1" | sed '$d' | sha256sum; }
[ "$(oldlogic "$OUT/instalado.yml" saldo360)" != "$(oldlogic "$OUT/novo.yml" saldo360)" ] && [ "$(oldlogic "$OUT/instalado.yml" saldo360 | cut -c1-4)" != "" ] && echo "[PASS] CAUSA REPRODUZIDA: a comparação antiga acusava divergência no saldo360 (o último cliente corria até o fim do arquivo e perdia a última linha)" || { echo "[FAIL] causa não reproduzida"; res=1; }
# state do OIDC: o Authelia exige >= 8 caracteres; toda sonda do roteiro deve usar um state válido
bad_state=0; for st in $(grep -o 'state=[A-Za-z0-9]*' deploy/server/pre-deploy/authelia-client.sh | cut -d= -f2) "$OIDC_STATE"; do [ "${#st}" -ge 8 ] || bad_state=1; done
[ "$bad_state" = 0 ] && echo "[PASS] todos os 'state' das sondas OIDC têm >= 8 caracteres (Authelia 4.39 recusa menos com error=invalid_state)" || { echo "[FAIL] state curto"; res=1; }
git diff --quiet HEAD -- authelia 2> /dev/null || true
echo "== modos dos roteiros: finish é terminal; --check/--verify/--baseline nunca executam operações de outro modo (contêiner root descartável, stubs)"
docker run --rm -v "$HOST_REPO:/repo:ro" --entrypoint bash mcr.microsoft.com/dotnet/sdk:10.0 /repo/tests/pre-deploy/modes-inner.sh > "$OUT/modes.log" 2>&1 && echo "[PASS] modos dos roteiros: $(grep -c '^\[PASS\]' "$OUT/modes.log") verificações aprovadas ($(tail -n 1 "$OUT/modes.log"))" || { echo "[FAIL] modos dos roteiros"; grep -E '^\[FAIL\]' "$OUT/modes.log"; tail -n 5 "$OUT/modes.log"; res=1; }
echo "== ativação do perfil (T09.10.8): activate-profile.sh --check/--apply/--rollback e reversão automática (contêiner root descartável, stubs)"
docker run --rm -v "$HOST_REPO:/repo:ro" --entrypoint bash mcr.microsoft.com/dotnet/sdk:10.0 -c 'git config --global --add safe.directory /repo && bash /repo/tests/pre-deploy/profile-inner.sh' > "$OUT/profile.log" 2>&1 && echo "[PASS] ativação do perfil: $(grep -c '^\[PASS\]' "$OUT/profile.log") verificações aprovadas ($(tail -n 1 "$OUT/profile.log"))" || { echo "[FAIL] ativação do perfil"; grep -E '^[FAIL]' "$OUT/profile.log"; tail -n 5 "$OUT/profile.log"; res=1; }
echo "RESULTADO correções: $([ "${res:-0}" = 0 ] && echo OK || echo FALHAS)"
exit "${res:-0}"
