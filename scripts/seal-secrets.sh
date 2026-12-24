#!/usr/bin/env bash
# Produce a Bitnami SealedSecret for AEGIS by encrypting a freshly generated
# admin token and DB password against your cluster's sealed-secrets controller.
#
# The resulting YAML is encrypted and safe to commit. It can only be decrypted by
# the controller in the cluster it was sealed against.
#
# Usage:  scripts/seal-secrets.sh [namespace] > deploy/k8s/examples/sealed-secret.yaml
# Requires: kubectl, kubeseal, and a running sealed-secrets controller.
set -euo pipefail

NS="${1:-aegis}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "error: '$1' not found on PATH" >&2; exit 1; }; }
need kubectl
need kubeseal
need openssl

ADMIN_TOKEN="$(openssl rand -hex 32)"
DB_PASSWORD="$(openssl rand -base64 24 | tr -d '/+=' | head -c 32)"
DB_URL="postgresql+asyncpg://aegis:${DB_PASSWORD}@aegis-postgres:5432/aegis"

# Build a plaintext Secret only in memory, pipe straight into kubeseal; the
# cleartext never touches disk.
kubectl create secret generic aegis-secrets \
  --namespace "$NS" \
  --from-literal=AEGIS_ADMIN_TOKEN="$ADMIN_TOKEN" \
  --from-literal=AEGIS_DB_PASSWORD="$DB_PASSWORD" \
  --from-literal=AEGIS_DB_URL="$DB_URL" \
  --dry-run=client -o yaml \
| kubeseal --format yaml

echo "# Sealed for namespace '$NS'. Deploy the chart with:" >&2
echo "#   helm upgrade --install aegis deploy/helm/aegis --set secrets.create=false --set secrets.secretName=aegis-secrets" >&2
