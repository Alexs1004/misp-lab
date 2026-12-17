# Security Architecture & Controls (DevSecOps)

This document details the hardening controls applied to the **MISP on Red Hat OpenShift** deployment and the target path for production in a regulated banking environment.

## 1. Threat-to-Control Matrix (OpenShift)

| Threat | Implemented Control (PoC) | Evidence / File |
| :--- | :--- | :--- |
| Privilege escalation / Container escape | `restricted-v2` SCC on all application pods (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, random UID `> 1000000000`) | `scripts/verify-security.sh` |
| Lateral movement to DB / Redis | *Default Deny All* `NetworkPolicy` (Ingress + Egress) + strict allowlist (`allow-dns-egress` to `openshift-dns`, `allow-misp-traffic` from OpenShift router, `app: misp` only to `mariadb:3306` and `redis:6379`) | `security/networkpolicies.yaml` |
| Secret leakage & config sprawl | *Zero-Secret* model: strict split between `ConfigMap` (`config/misp-config.env` via `configMapGenerator`) and `Secret` (`.env` excluded from Git via `secretGenerator` from `.env.example`) | `.gitignore`, `kustomization.yaml` |
| Unnecessary service exposure & env collision | `enableServiceLinks: false` on the MISP pod + explicit `REDIS_PORT=6379` and `MYSQL_PORT=3306` declarations | `misp/misp.yaml` |
| Version drift (Supply Chain) | Images pinned by immutable `@sha256:...` digest in Kustomize (no active `:latest` tag in deployment) | `kustomization.yaml` |
| Startup downtime / false `502` errors | TCP `startupProbe`, `readinessProbe`, and `livenessProbe` on `mariadb`, `redis`, `misp` (PHP-FPM `:9002`), and `misp-nginx` (`:8080`) | `db/mariadb.yaml`, `redis/redis.yaml`, `misp/misp.yaml` |
| Resource exhaustion (internal DoS) | Per-container `LimitRange` + namespace `ResourceQuota` on `misp-lab` (CPU, RAM, PVC) | `security/quotas.yaml` |
| Traffic interception (MitM) | OpenShift `Route` with `edge` TLS termination and forced HTTP → HTTPS redirection (`insecureEdgeTerminationPolicy: Redirect`) | `misp/misp.yaml` |
| Over-privileged cluster API access | Dedicated `misp-sa` `ServiceAccount` with no `cluster-admin` role and no `anyuid` exception | `security/serviceaccount.yaml` |

## 2. Key Architecture Decision Records (ADR)

### `restricted-v2` Sidecar Pattern (NGINX + PHP-FPM)
- **Separation of concerns:** `misp-core` runs PHP-FPM only on port `9002`; `misp-nginx` serves as the HTTP frontend on unprivileged port `8080`.
- **Reduced attack surface:** PHP-FPM is never exposed via a Kubernetes `Service`; FastCGI traffic remains confined to the pod loopback interface (`127.0.0.1:9002`, resolved via `hostAliases`).
- **Zero SCC exceptions:** Unlike traditional monolithic deployments requiring `anyuid`, all application pods (MariaDB, Redis, MISP Core, NGINX) run under `restricted-v2`.
- **Lifecycle probes:** A `startupProbe` gives PHP-FPM time to initialize before enabling `readinessProbe` and `livenessProbe`, preventing `502 Bad Gateway` responses and premature restarts.

### `enableServiceLinks: false` Fix
- By default, Kubernetes injects `REDIS_PORT=tcp://<ClusterIP>:6379` when a service named `redis` exists in the namespace.
- This collision broke the PHP-FPM `session.save_path` directive (`tcp://redis:tcp://...`), causing HTTP `403` errors on the API.
- Disabling `enableServiceLinks` and explicitly declaring `REDIS_PORT=6379` and `MYSQL_PORT=3306` resolves the issue declaratively while limiting exposure of internal network metadata.

### Supply Chain Traceability (`@sha256` Digests)
- Initial use of `:latest` on `misp-docker` triggered an unplanned jump from MISP 2.5 to 3.0 during a redeployment, forcing an irreversible SQL schema migration.
- Pinning images by `@sha256:...` digest in `kustomization.yaml` ensures reproducible deployments and prevents unexpected major version upgrades.

## 3. Automated Validation

```bash
# Verify SCC, non-root UID, and NetworkPolicy enforcement
./scripts/verify-security.sh

# Run Trivy directly against the pinned digests resolved by Kustomize
oc kustomize . | awk '/image:/{print $2}' | sort -u | xargs -I{} trivy image --severity HIGH,CRITICAL {}
```

## 4. Production Path (Enterprise / Banking Target)

To promote this PoC to a production OpenShift cluster:
1. **OLM Operators (OperatorHub):** Replace static MariaDB and Redis manifests with certified Operators (MariaDB Operator / Redis Enterprise or equivalent) to automate multi-AZ high availability, encrypted backups, and minor upgrades.
2. **External Secret Management:** Replace `secretGenerator` + `.env` with **External Secrets Operator (ESO)** integrated with HashiCorp Vault or CyberArk (automated rotation of DB passwords and API keys).
3. **End-to-End Encryption (`reencrypt`):** Upgrade the OpenShift Route from `edge` to `reencrypt` using certificates signed by the internal PKI (`cert-manager`) down to `misp-nginx`.
4. **Authentication & Application RBAC:** Enable enterprise SSO (OIDC/SAML). Since *advanced authkeys* are mandatory in MISP 3.0, restrict every SOAR/SIEM API key by IP address (`allowed_ips`) and favor read-only keys (`read_only`) for enrichment.
5. **Supply Chain & Runtime Security:** Use a private mirror of signed images (Cosign), blocking Trivy scans in CI/CD, and runtime behavioral detection via **Red Hat Advanced Cluster Security (RHACS)**.
