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
exit $res
