#!/bin/sh
set -e

RULEPACK_DIR="${1:-rulepacks/default}"
PRIVATE_KEY="${2:-rulepacks/dev-pubkey/private.key}"

METADATA="$RULEPACK_DIR/metadata.json"
POLICY="$RULEPACK_DIR/policy.yaml"
SIGNATURE="$RULEPACK_DIR/signature"

if [ ! -f "$PRIVATE_KEY" ]; then
  echo "Private key not found at $PRIVATE_KEY"
  exit 1
fi

if [ ! -f "$METADATA" ] || [ ! -f "$POLICY" ]; then
  echo "Missing metadata.json or policy.yaml in $RULEPACK_DIR"
  exit 1
fi

TMP_HASH="$(mktemp)"
TMP_SIG="$(mktemp)"

cat "$METADATA" "$POLICY" | openssl dgst -sha256 -binary > "$TMP_HASH"
openssl pkeyutl -sign -inkey "$PRIVATE_KEY" -rawin -in "$TMP_HASH" -out "$TMP_SIG"
base64 < "$TMP_SIG" | tr -d '\n' > "$SIGNATURE"

rm -f "$TMP_HASH" "$TMP_SIG"
echo "Wrote signature to $SIGNATURE"
