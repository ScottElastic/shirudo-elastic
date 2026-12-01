#!/usr/bin/env bash
# Make a throwaway CA and a server certificate for the collector's TLS listener (pki/, git-ignored).
#
# Shirudo pushes OTLP over TLS 1.3 and trusts only its configured CA, so the collector needs a certificate the target trusts.
# This is for labs and tests. In production, use your own CA and put its certificate on the target (see docs/connect-target.md).
#
#   ./gen_pki.sh                                   CA + server cert for 127.0.0.1, localhost, 10.0.2.2 (the QEMU host alias)
#   ./gen_pki.sh --san IP:192.0.2.10 --san DNS:collector.example.net     your own subject alternative names
#   PKI_DIR=/some/dir DAYS=90 ./gen_pki.sh         write elsewhere (default: <repo>/pki), validity in days (default 365)
#
# Output: ca.pem (give this to the target), server.crt + server.key (collector.py start --tls <dir>). Never overwrites an existing CA.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKI_DIR="${PKI_DIR:-$HERE/../pki}"
sans=()
while [ $# -gt 0 ]; do
  case "$1" in --san) sans+=("$2"); shift 2 ;; *) echo "usage: $0 [--san IP:x|DNS:y]..." >&2; exit 2 ;; esac
done
[ ${#sans[@]} -gt 0 ] || sans=(IP:10.0.2.2 IP:127.0.0.1 DNS:localhost)

mkdir -p "$PKI_DIR"; cd "$PKI_DIR"
if [ -e ca.key ]; then echo "$PKI_DIR/ca.key exists; refusing to overwrite. Remove pki/ yourself to start over." >&2; exit 1; fi
umask 077

san_list="$(IFS=,; echo "${sans[*]}")"
cat > san.cnf <<EOF
[req]
distinguished_name=dn
req_extensions=v3
prompt=no
[dn]
CN=shirudo-collector
[v3]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$san_list
EOF

days="${DAYS:-365}"
# RSA-3072: the key type verified against a real Shirudo target (the post-quantum key exchange is separate from the certificate)
openssl genrsa -out ca.key 3072 2>/dev/null
openssl req -x509 -new -key ca.key -sha256 -days "$days" -subj "/CN=Shirudo lab CA" -out ca.pem
openssl genrsa -out server.key 3072 2>/dev/null
openssl req -new -key server.key -config san.cnf -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days "$days" -sha256 -extfile san.cnf -extensions v3 -out server.crt 2>/dev/null
openssl verify -CAfile ca.pem server.crt

echo "wrote $PKI_DIR: ca.pem server.crt server.key (SAN: $san_list)"
