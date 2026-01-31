#!/bin/sh
set -e

KEY_DIR="${1:-rulepacks/dev-pubkey}"
mkdir -p "$KEY_DIR"

PRIVATE_KEY="$KEY_DIR/private.key"
PUBLIC_KEY="$KEY_DIR/public.pem"

if [ -f "$PRIVATE_KEY" ]; then
  echo "Private key already exists at $PRIVATE_KEY"
  exit 0
fi

openssl genpkey -algorithm ED25519 -out "$PRIVATE_KEY"
openssl pkey -in "$PRIVATE_KEY" -pubout -out "$PUBLIC_KEY"

echo "Generated:"
echo "  private: $PRIVATE_KEY"
echo "  public : $PUBLIC_KEY"
