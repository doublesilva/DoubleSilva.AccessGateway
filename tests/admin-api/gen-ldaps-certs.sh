#!/bin/sh
# T09.7.3 — Material TLS do laboratório (descartável) para o LDAPS da definição de senha: uma CA e quatro certificados de servidor.
#   valid      SAN lldap                  assinado pela CA de laboratório (válido)
#   expired    SAN lldap-expired          assinado pela CA, validade em 2020
#   wrongname  SAN other.invalid          assinado pela CA, mas o nome que o cliente usa (lldap-wrong) não consta
#   rogue      SAN lldap-rogue            nome certo, mas assinado por OUTRA CA (rogue-ca.pem), que o cliente não conhece
# Saída em $1: ca.pem + <caso>/cert.pem + <caso>/key.pem. Só chaves de laboratório.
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
openssl req -x509 -new -key ca.key -sha256 -days 2 -subj "/CN=AccessGateway Lab CA" -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2> /dev/null
openssl ecparam -genkey -name prime256v1 -noout -out rogue-ca.key 2> /dev/null
openssl req -x509 -new -key rogue-ca.key -sha256 -days 2 -subj "/CN=Rogue CA" -out rogue-ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2> /dev/null
mkdir -p "$OUT"; cp ca.pem "$OUT/ca.pem"
issue() { # caso SAN início fim CN [CA]
  mkdir -p "$OUT/$1"
  openssl ecparam -genkey -name prime256v1 -noout -out "$1.key" 2> /dev/null
  openssl req -new -key "$1.key" -subj "/CN=$5" -addext "subjectAltName=$2" -addext "extendedKeyUsage=serverAuth" -out "$1.csr" 2> /dev/null
  openssl ca -config ca.cnf -batch -cert "${6:-ca}.pem" -keyfile "${6:-ca}.key" -in "$1.csr" -out "$1.crt" -startdate "$3" -enddate "$4" -notext 2> /dev/null
  cp "$1.crt" "$OUT/$1/cert.pem"; cp "$1.key" "$OUT/$1/key.pem"
}
now=$(date -u -d "-1 hour" +%Y%m%d%H%M%SZ)
end=$(date -u -d "+1 day" +%Y%m%d%H%M%SZ)
issue valid "DNS:lldap" "$now" "$end" lldap
issue expired "DNS:lldap-expired" 20200101000000Z 20200102000000Z lldap-expired
issue wrongname "DNS:other.invalid" "$now" "$end" other.invalid
issue rogue "DNS:lldap-rogue" "$now" "$end" lldap-rogue rogue-ca
chmod -R a+rX "$OUT"
for c in valid expired wrongname rogue; do chmod 644 "$OUT/$c/key.pem"; done
