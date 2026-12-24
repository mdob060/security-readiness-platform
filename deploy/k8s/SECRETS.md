# Secrets management

AEGIS needs three secret values at runtime:

| Key | Purpose |
|-----|---------|
| `AEGIS_ADMIN_TOKEN` | bearer token for `/metrics` and machine-to-machine admin calls |
| `AEGIS_DB_PASSWORD` | PostgreSQL password |
| `AEGIS_DB_URL` | full async database URL (contains the password) |

Never commit real values. Three supported options, from simplest to most secure:

## 1. Chart-managed Secret (default, for dev / demo)

The Helm chart renders a `Secret` from values you pass at install time:

```bash
helm upgrade --install aegis deploy/helm/aegis \
  --set secrets.adminToken="$(openssl rand -hex 32)" \
  --set secrets.dbPassword="$(openssl rand -base64 24)"
```

The values live in the release's stored manifest, so this is fine for a lab but
not for production Git-ops.

## 2. Sealed-Secrets (encrypted secret, safe to commit)

Encrypt the secret against your cluster's [sealed-secrets](https://github.com/bitnami-labs/sealed-secrets)
controller. The ciphertext is safe to commit; only the in-cluster controller can
decrypt it.

```bash
scripts/seal-secrets.sh aegis > deploy/k8s/examples/sealed-secret.yaml
kubectl apply -f deploy/k8s/examples/sealed-secret.yaml
helm upgrade --install aegis deploy/helm/aegis \
  --set secrets.create=false --set secrets.secretName=aegis-secrets
```

`secrets.create=false` tells the chart *not* to render its own plaintext Secret;
it references the externally-managed one named by `secrets.secretName`.

> A SealedSecret can only be produced against the public key of *your* cluster's
> controller, so the checked-in `examples/sealed-secret.yaml` is a non-functional
> placeholder - regenerate it with the script above.

## 3. External-Secrets Operator (values stay in a vault)

Pull the values at runtime from HashiCorp Vault, AWS/GCP/Azure secret managers,
etc. with the [External Secrets Operator](https://external-secrets.io). Nothing
sensitive is ever stored in Git or in the chart.

```bash
kubectl apply -f deploy/k8s/examples/external-secret.yaml
helm upgrade --install aegis deploy/helm/aegis \
  --set secrets.create=false --set secrets.secretName=aegis-secrets
```

## File-mounted secrets (CSI driver, Docker secrets)

Any option can additionally hand the gateway its secrets as files rather than
environment variables. AEGIS reads `AEGIS_ADMIN_TOKEN_FILE` and `AEGIS_DB_URL_FILE`
when set, so a Secrets Store CSI mount or a Docker/Swarm secret works without the
cleartext ever appearing in an env var.
