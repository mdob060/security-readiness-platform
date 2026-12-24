# AEGIS on Kubernetes

Cloud-native deployment of the AEGIS Sentinel platform. Two equivalent options are
provided: **plain manifests** (`deploy/k8s/`) and a **Helm chart** (`deploy/helm/aegis/`).

## Topology

| Component | Kind | Notes |
|-----------|------|-------|
| `aegis-gateway` | StatefulSet ×3 | The Zero-Trust gateway cluster. Stable pod identities (`aegis-gateway-0/1/2`) so the DB-lease **leader election & failover** work exactly as on bare metal. |
| `aegis-gateway-lb` | Service (ClusterIP) | Cloud-native load balancer in front of the gateways; readiness probes give the health-based failover HAProxy does on bare metal. |
| `aegis-postgres` | StatefulSet + PVC | Shared state (lease, events, tenants). |
| `aegis-origin` / `edge-a` / `edge-b` / `monitor` | Deployments | Zero-Trust CDN tier (Ed25519 signing origin, two edges, Byzantine-fault monitor). |
| `aegis-vulnapp` | Deployment | Intentionally-vulnerable demo target (lab only). |
| `Ingress` | networking.k8s.io/v1 | TLS entry point → gateway LB. |
| `NetworkPolicy` | ×3 | Default-deny ingress + least-privilege allows (micro-segmentation). |
| `HorizontalPodAutoscaler` | autoscaling/v2 | Scales the gateway cluster 3→6 on CPU under attack load. |

Pods run **non-root, read-only root filesystem, all capabilities dropped,
`seccompProfile: RuntimeDefault`**, under the namespace's `restricted` Pod
Security Standard — mirroring the compose hardening.

## Build & push the image

The manifests reference `aegis:4.0.0`. Build it and make it reachable by the cluster:

```bash
docker build -t <registry>/aegis:4.0.0 -f docker/Dockerfile .
docker push <registry>/aegis:4.0.0
# for a local kind/minikube cluster instead:  kind load docker-image aegis:4.0.0
```

Update the image repository (plain: edit the `image:` fields; Helm: `--set image.repository=<registry>/aegis`).

## Option A — plain manifests

```bash
# 1) set real secrets first (never commit them)
kubectl apply -f deploy/k8s/00-namespace.yaml
kubectl -n aegis create secret generic aegis-secrets \
  --from-literal=AEGIS_ADMIN_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=AEGIS_DB_PASSWORD="$(openssl rand -hex 24)" \
  --from-literal=AEGIS_DB_URL="postgresql+asyncpg://aegis:<same-password>@aegis-postgres:5432/aegis"
# 2) apply the rest (skip 10-config-secret.yaml's Secret since you created it above)
kubectl apply -f deploy/k8s/
```

## Option B — Helm

```bash
helm install aegis deploy/helm/aegis \
  --namespace aegis --create-namespace \
  --set image.repository=<registry>/aegis \
  --set secrets.adminToken="$(openssl rand -hex 32)" \
  --set secrets.dbPassword="$(openssl rand -hex 24)"
```

Useful toggles: `--set cdn.enabled=false`, `--set lab.enabled=false`,
`--set ingress.host=aegis.yourco.com`, `--set autoscaling.enabled=false`,
`--set gateways.replicas=5`.

## Monitoring

Each gateway exposes Prometheus metrics at `/metrics` (CDN gateway counters, per-node
request/block counters, and platform security KPIs: `aegis_security_posture`,
`aegis_open_incidents`, `aegis_findings{severity=...}`, `aegis_ip_blocks_active`,
`aegis_gateway_up`, ...). The endpoint is token-gated when `AEGIS_ADMIN_TOKEN` is set,
so scrapers send `Authorization: Bearer <token>` (or set `AEGIS_METRICS_OPEN=true`).

- **Kubernetes:** apply `90-servicemonitor.yaml` (or `--set serviceMonitor.enabled=true`)
  if the Prometheus Operator CRDs are installed; it scrapes the gateway Service with the
  token from `aegis-secrets`.
- **docker-compose:** `monitoring/` ships a ready Prometheus + Grafana stack with two
  dashboards — *AEGIS Gateway* (latency/failover/breakers) and *AEGIS Security Posture*
  (posture score, incidents, findings by severity, WAF blocks, gateway health).

## Notes

- **CDN tier keys.** For real cross-pod Ed25519 verification, mount a shared
  `aegis-keys` Secret at `/keys` on the origin/edge/monitor pods (the signing
  private key and the public trust store). The core gateway/WAF/console tier does
  not depend on this.
- **Validation.** Every manifest here, and the chart rendered with default values,
  validates against the Kubernetes API schema (`kubernetes-validate`, strict).
  Run `helm lint deploy/helm/aegis` and `helm template` in your own environment
  as a further check.
