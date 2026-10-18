#!/usr/bin/env bash
# T09.4.5 — Ensaio da instalação seletiva do lldap-service-group.sh num contêiner systemd descartável (ver rehearsal.sh).
# Constrói o pacote do commit HEAD (duas vezes, para provar a reprodutibilidade), sobe o ag-systemd, carrega a imagem do LLDAP,
# instala o repositório em /srv/accessgateway/app como "servidor" e executa o ensaio. Nada acessa o servidor real.
#   docker build -t ag-systemd tests/lldap-monitor/systemd-lab     (uma vez)       ~8 min, KEEP_LAB=1 mantém o contêiner agsys
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
# shellcheck source=../../scripts/lib/images.sh
. scripts/lib/images.sh
OUT=.tmp/t09.4.5; mkdir -p "$OUT"; rm -rf "$OUT"/*.log "$OUT"/pkg1 "$OUT"/pkg2
OLD_REF=${OLD_REF:-3be5cef^}
# shellcheck disable=SC2317  # chamada indiretamente pelo trap
cleanup() { [ -z "${KEEP_LAB:-}" ] || return 0; docker rm -f agsys > /dev/null 2>&1 || true; docker volume rm agsys-docker agsys-containerd > /dev/null 2>&1 || true; }
trap cleanup EXIT

echo "== pacote reprodutível"
bash scripts/build-service-group-package.sh HEAD "$OUT/pkg1" | tee "$OUT/build1.log"
bash scripts/build-service-group-package.sh HEAD "$OUT/pkg2" > "$OUT/build2.log"
TB=$(ls "$OUT"/pkg1/*.tar.gz); TB2=$(ls "$OUT"/pkg2/*.tar.gz)
[ "$(sha256sum < "$TB")" = "$(sha256sum < "$TB2")" ] && echo "[PASS] mesmo commit => mesmo tar.gz ($(sha256sum < "$TB" | cut -c1-16)…)" || { echo "[FAIL] pacote não reprodutível"; exit 1; }
tar -tzf "$TB" | LC_ALL=C sort | tr '\n' ' '; echo
[ "$(tar -tzf "$TB" | grep -c '^\./files/.*[^/]$')" = 1 ] && echo "[PASS] o pacote contém UM único arquivo instalável (scripts/lldap-service-group.sh)" || { echo "[FAIL] arquivos demais no pacote"; exit 1; }
git -c core.autocrlf=false -c core.eol=lf show "$OLD_REF:scripts/lldap-service-group.sh" > "$OUT/old.sh"

echo "== contêiner systemd descartável"
docker rm -f agsys > /dev/null 2>&1 || true; docker volume rm agsys-docker agsys-containerd > /dev/null 2>&1 || true
docker run -d --privileged --name agsys --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
  -v agsys-docker:/var/lib/docker -v agsys-containerd:/var/lib/containerd ag-systemd > /dev/null
for _ in $(seq 1 30); do docker exec agsys docker info > /dev/null 2>&1 && break; sleep 2; done
git archive HEAD | docker exec -i agsys sh -c 'mkdir -p /srv/accessgateway/app && tar xf - -C /srv/accessgateway/app'
docker exec agsys sh -c 'cd /srv/accessgateway/app && find . -type f \( -name "*.sh" -o -name "*.yml" -o -name "*.toml" -o -name "*.service" -o -name "*.timer" -o -name "*.py" -o -name lldap-health-push \) | xargs sed -i "s/\r$//"'
docker save "$LLDAP_IMAGE" | docker exec -i agsys docker load > /dev/null
docker exec agsys docker pull -q "$LLDAP_IMAGE" > /dev/null
docker cp "$TB" agsys:/tmp/pkg.tar.gz
docker exec agsys sh -c 'mkdir -p /tmp/pkg && tar xzf /tmp/pkg.tar.gz -C /tmp/pkg'
docker cp "$OUT/old.sh" agsys:/tmp/old.sh
docker cp tests/service-group-install/rehearsal.sh agsys:/tmp/rehearsal.sh
docker exec agsys sed -i 's/\r$//' /tmp/rehearsal.sh /tmp/old.sh

echo "== ensaio"
rc=0; timeout 1500 docker exec agsys bash /tmp/rehearsal.sh 2>&1 | tee "$OUT/rehearsal.log" || rc=$?
grep -E '^\[FAIL\]|RESULTADO' "$OUT/rehearsal.log" || true
[ "${PIPESTATUS[0]}" = 0 ] && ! grep -q '^\[FAIL\]' "$OUT/rehearsal.log"
