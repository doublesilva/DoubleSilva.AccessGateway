#!/bin/sh
# T09.4.3 — Material TLS do laboratório (descartável): uma CA e três certificados do servidor LDAPS/HTTPS, assinados por ela.
#   valid     SAN lldap, lldap-gql                (válido)
#   expired   SAN lldap                           (validade em 2020)
#   wrongname CN e SAN other.invalid              (nome que o cliente não usa)
#   cnfallback CN lldap, SAN other.invalid        (SAN não confere, CN confere: mede se o cliente recai no CN)
#   sanonly   SAN lldap, lldap-gql; CN diferente   (SAN confere, CN não: deve ser ACEITO)
#   ip        SAN IP:$LAB_IP; CN diferente         (só se LAB_IP estiver definido)
#   valid2    SAN lldap, lldap-gql                (renovação: chave nova, mesma CA)
#   rogue     SAN lldap, lldap-gql                (nomes certos, mas assinado por OUTRA CA, rogue-ca.pem)
# Saída em $1 (padrão /certs): ca.pem + <caso>/cert.pem + <caso>/key.pem. Só chaves de laboratório.
set -eu
OUT=${1:-/certs}
W=$(mktemp -d)
cd "$W"
touch index.txt; echo 01 > serial
cat > ca.cnf <<'EOF'
[ca]
default_ca = CA_default
[CA_default]
dir = .
database = index.txt
new_certs_dir = .
serial = serial
default_md = sha256
policy = pol
copy_extensions = copy
unique_subject = no
[pol]
commonName = supplied
EOF
openssl ecparam -genkey -name prime256v1 -noout -out ca.key 2> /dev/null
openssl req -x509 -new -key ca.key -sha256 -days $((${CERT_DAYS:-1} + 1)) -subj "/CN=AccessGateway Lab CA" -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2> /dev/null
mkdir -p "$OUT"; cp ca.pem "$OUT/ca.pem"
issue() { # caso SAN início fim [CN]
  mkdir -p "$OUT/$1"
  openssl ecparam -genkey -name prime256v1 -noout -out "$1.key" 2> /dev/null
  openssl req -new -key "$1.key" -subj "/CN=${5:-lldap}" -addext "subjectAltName=$2" -addext "extendedKeyUsage=serverAuth" -out "$1.csr" 2> /dev/null
  openssl ca -config ca.cnf -batch -cert "${CA:-ca}.pem" -keyfile "${CA:-ca}.key" -in "$1.csr" -out "$1.crt" -startdate "$3" -enddate "$4" -notext 2> /dev/null
  cp "$1.crt" "$OUT/$1/cert.pem"; cp "$1.key" "$OUT/$1/key.pem"
}
now=$(date -u +%Y%m%d%H%M%SZ)
end=$(date -u -d "+${CERT_DAYS:-1} day" +%Y%m%d%H%M%SZ)
issue valid "DNS:lldap,DNS:lldap-gql" "$now" "$end"
issue expired "DNS:lldap" 20200101000000Z 20200102000000Z
issue wrongname "DNS:other.invalid" "$now" "$end" other.invalid
issue cnfallback "DNS:other.invalid" "$now" "$end" lldap
openssl ecparam -genkey -name prime256v1 -noout -out rogue-ca.key 2> /dev/null
openssl req -x509 -new -key rogue-ca.key -sha256 -days $((${CERT_DAYS:-1} + 1)) -subj "/CN=Rogue CA" -out rogue-ca.pem   -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2> /dev/null
issue valid2 "DNS:lldap,DNS:lldap-gql" "$now" "$end"
issue sanonly "DNS:lldap,DNS:lldap-gql" "$now" "$end" cn-diferente
[ -z "${LAB_IP:-}" ] || issue ip "IP:$LAB_IP" "$now" "$end" cn-do-ip
CA=rogue-ca issue rogue "DNS:lldap,DNS:lldap-gql" "$now" "$end"
cp rogue-ca.pem "$OUT/rogue-ca.pem"
chmod -R a+rX "$OUT"
for c in valid expired wrongname cnfallback valid2 rogue sanonly $([ -z "${LAB_IP:-}" ] || echo ip); do chmod 644 "$OUT/$c/key.pem"; done
