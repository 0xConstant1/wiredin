#!/bin/sh
# The lab CA, the RSA server certificate, and the odd certificates the
# certificate probes serve.
set -e
cd /certs
if [ ! -f server.pem ]; then
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab-ca" -keyout ca.key -out ca.pem \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
printf "subjectAltName=DNS:tlsprobe,DNS:h2probe,DNS:pyprobe,DNS:fakedhe\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl req -newkey rsa:2048 -nodes -subj "/CN=tlsprobe" -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext.cnf -out server.pem

# Leaf certificates on key types the impersonated clients advertise and Go
# can't use. Public CAs don't issue these today, so these are lab-only.
leaf() { # name, genpkey args...
  name=$1; shift
  openssl genpkey "$@" -out leaf-$name.key
  openssl req -new -key leaf-$name.key -subj "/CN=tlsprobe" -out leaf-$name.csr
  openssl x509 -req -in leaf-$name.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext.cnf -out leaf-$name.pem
}
leaf rsapss   -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048
leaf ed448    -algorithm ED448
leaf brainpool -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP256r1 -pkeyopt ec_param_enc:named_curve
leaf mldsa    -algorithm ML-DSA-65

# Unrelated extra certificates appended to the normal chain. Real clients build
# the chain from the certificates they need; Go parses every certificate sent
# and fails on these. Any server can send these with a public certificate.
openssl req -x509 -newkey rsa:2048 -nodes -keyout extra.key -subj "/CN=extra-negative-serial" -days 30 \
  -set_serial -4660 -out extra-negserial.pem
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:brainpoolP256r1 -nodes -keyout extra.key \
  -subj "/CN=extra-brainpool" -days 30 -out extra-brainpool.pem
cat server.pem extra-negserial.pem > chain-negserial.pem
cat server.pem extra-brainpool.pem > chain-brainpool.pem
chmod 644 *.pem *.key
fi
# DH parameters for the TLS 1.2 DHE probes: the named ffdhe2048 group, and a
# DSA-style group (random prime, generator != 2) like `openssl dhparam -dsaparam`.
[ -f dh-ffdhe2048.pem ] || openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out dh-ffdhe2048.pem
[ -f dh-dsa2048.pem ] || openssl dhparam -dsaparam -out dh-dsa2048.pem 2048 2>/dev/null
chmod 644 dh-*.pem
# System roots plus the lab CA, for clients that read SSL_CERT_FILE.
cat /etc/ssl/certs/ca-certificates.crt ca.pem > bundle.pem
