#!/usr/bin/env bash
# Generates a throwaway CA and a server certificate for naive.example.com. Never committed.
set -euo pipefail
out="${1:?usage: gen-cert.sh <out dir>}"
mkdir -p "$out"
cd "$out"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7 -subj "/CN=spike CA" \
  -keyout ca.key -out ca.pem -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=naive.example.com" \
  -keyout server.key -out server.csr
printf 'subjectAltName=DNS:naive.example.com\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile ext.cnf -out server.pem
ls -l
