#!/usr/bin/env bash
# Generates a test CA and a server certificate for the SQL Server container.
#
# TDS 8.0 strict encryption needs a certificate whose name matches the server host name (`mssql` in
# docker-compose.yml); clients validate it against `ca.crt`.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$dir"
cd "$dir"

# MSYS_NO_PATHCONV keeps Git Bash on Windows from rewriting "/CN=..." as a path.
export MSYS_NO_PATHCONV=1

openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=ironsql test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca.key -out ca.crt

openssl req -newkey rsa:2048 -nodes -subj "/CN=mssql" -keyout server.key -out server.csr

cat > server.ext <<'EXT'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:mssql,DNS:localhost,IP:127.0.0.1
EXT

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
  -extfile server.ext -out server.crt

rm -f server.csr server.ext ca.srl
chmod 644 ./*.crt ./*.key
echo "certificates written to $dir"
