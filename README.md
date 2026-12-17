# MISP on Red Hat OpenShift — DevSecOps Lab & SOC Integration

Architecture and integration lab deploying **MISP** (*Malware Information Sharing Platform*) on **Red Hat OpenShift (CRC)** using Kustomize. This repository serves as a technical scoping reference between a **SOC** team and an **OpenShift Platform Team**: 100% `restricted-v2` execution, Zero-Trust micro-segmentation, image traceability via `sha256` digests, and CTI automation via `PyMISP`.

## Lab Architecture

```mermaid
flowchart LR
  Client["Browser / PyMISP"] -->|HTTPS| Route["OpenShift Route (TLS edge)"]
  Route -->|HTTP :8080| Nginx["misp-nginx :8080"]
  subgraph PodMISP["MISP Pod (restricted-v2)"]
    Nginx -->|FastCGI 127.0.0.1:9002| Core["misp-core (PHP-FPM)"]
  end
  Core -->|NetworkPolicy :3306| DB[("MariaDB + PVC")]
  Core -->|NetworkPolicy :6379| Redis[("Redis")]
```

## Key Architecture Highlights

- **100% Non-Root (`restricted-v2`):** Sidecar pattern with `misp-core` (PHP-FPM `:9002`) + `misp-nginx` (`:8080`), zero `anyuid` exceptions, `capabilities.drop: ["ALL"]`, and `seccompProfile: RuntimeDefault`.
- **Zero-Trust Isolation:** *Default Deny All* `NetworkPolicies` + strict allowlist (DNS `openshift-dns`, `misp` → `mariadb:3306` and `redis:6379`, OpenShift Router Ingress → `misp:8080`) and `enableServiceLinks: false`.
- **Supply Chain & GitOps Hygiene:** Images pinned by immutable `@sha256:...` digest in `kustomization.yaml`, strict separation between `ConfigMap` (`config/misp-config.env`) and `Secret` (`.env` excluded from Git).
- **Application Resilience:** Persistence via `PersistentVolumeClaim` (`mariadb-pvc`, `misp-files-pvc`), plus `startupProbe`, `readinessProbe`, and `livenessProbe` on all containers.

## Repository Structure

```text
misp-lab/
├── kustomization.yaml       # Kustomize assembly, @sha256 digests, ConfigMap/Secret
├── .env.example             # Secret template (copy to .env outside Git)
├── config/misp-config.env   # Non-sensitive application configuration (ConfigMap)
├── misp/misp.yaml           # Sidecar Deployment (misp-core + misp-nginx), Service, Route, PVC
├── db/mariadb.yaml          # Non-root MariaDB, probes, and PVC
├── redis/redis.yaml         # Non-root Redis and probes
├── security/                # NetworkPolicies, ServiceAccount, ResourceQuota / LimitRange
├── scripts/                 # verify-security.sh (audit) and push-ioc.py (PyMISP)
└── docs/                    # SECURITY.md and SOC-INTEGRATION.md
```

## Prerequisites & OpenShift Local (CRC) Setup

- **Tools:** `crc` (Red Hat OpenShift Local), `oc`, `python3`, and a Red Hat *pull secret*.
- **Host Resources:** **4 vCPU**, **12 GB RAM** recommended (10.5 GB min. for CRC), and **35 GB** free disk space.

```bash
# Run without an active VPN to avoid network issues
crc setup
crc start
eval $(crc oc-env)
oc login -u developer [https://api.crc.testing:6443](https://api.crc.testing:6443)
```

## Demo Scenario (3 Minutes)

### 1. Prepare local secrets and deploy
```bash
oc new-project misp-lab
cp .env.example .env
# Set passwords (avoid ! and single quotes) and a 40-char API key (openssl rand -hex 20)
oc apply -k .
oc rollout status deploy/misp -n misp-lab
oc get pods -n misp-lab
```

### 2. Verify security posture (`restricted-v2` & `NetworkPolicy`)
```bash
./scripts/verify-security.sh
```
*Proves that all application pods run under `restricted-v2` (random UID) and that an unauthorized pod cannot reach `mariadb:3306`.*

### 3. Simulate IoC ingestion from a SOAR (`PyMISP`)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a && source config/misp-config.env && source .env && set +a
python3 scripts/push-ioc.py
```

### 4. View the event in the MISP UI
Open `https://misp-misp-lab.apps-crc.testing`, sign in with `ADMIN_EMAIL` / `ADMIN_PASSWORD`, and verify the creation of the event `PoC OpenShift - Automated SOC Alert Enrichment` along with its `198.51.100.42` attribute.

### 5. Cleanup
```bash
oc delete project misp-lab
```

## Lab Simulation vs. Banking Production Target

This repository is a **scoping lab**; in banking production, infrastructure follows the internal OpenShift Platform Team standards:

| Dimension | Lab Implementation (CRC) | Banking Production Target |
| :--- | :--- | :--- |
| **Images & Supply Chain** | Official images pinned by `sha256` digest in Kustomize | Internal private mirror/registry, signed (**Cosign**) and scanned (**Trivy** / **RHACS**) images |
| **Exposure & TLS** | CRC route `*.apps-crc.testing` with `edge` TLS | Internal URL only, **`reencrypt`** TLS Route with internal PKI (`cert-manager`) |
| **Authentication** | Local admin account + API key | **Enterprise SSO** (OIDC / SAML), dedicated API keys per integration (`allowed_ips`, `read_only`) |
| **Outbound Traffic (Feeds)** | Direct access (no external feeds enabled) | Mandatory **filtered outbound proxy / DMZ relay** for OSINT, ISAC, VirusTotal, or X-Force feeds |
| **Secret Management** | Kustomize `secretGenerator` from local `.env` | **External Secrets Operator (ESO)** connected to HashiCorp Vault or CyberArk (auto-rotation) |
| **Database & HA** | Single MariaDB `Deployment` + `PVC` (`Recreate`) | **Certified OLM Operator** (multi-AZ high availability, encrypted backups, and restore testing) |

## Additional Documentation

- [Security Controls, ADRs, and Threat Matrix](docs/SECURITY.md)
- [SOC Integration: QRadar, Cortex XSOAR & IoC Governance](docs/SOC-INTEGRATION.md)
