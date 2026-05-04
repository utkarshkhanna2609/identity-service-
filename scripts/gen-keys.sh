#!/usr/bin/env bash
# Generates a dev RSA keypair for JWT signing.
# In production, keys come from a KMS or a secret store.
set -euo pipefail
mkdir -p keys
if [[ -f keys/jwt.key ]]; then
  echo "keys/jwt.key already exists; refusing to overwrite"
  exit 1
fi
openssl genpkey -algorithm RSA -out keys/jwt.key -pkeyopt rsa_keygen_bits:2048
openssl rsa -in keys/jwt.key -pubout -out keys/jwt.pub
chmod 600 keys/jwt.key
echo "wrote keys/jwt.key (private) and keys/jwt.pub (public)"
