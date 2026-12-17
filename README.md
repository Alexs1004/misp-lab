# MISP on Red Hat OpenShift — Lab DevSecOps & Intégration SOC

Lab d'architecture et d'intégration déployant **MISP** (*Malware Information Sharing Platform*) sur **Red Hat OpenShift (CRC)** avec Kustomize. Ce dépôt sert de support de cadrage technique entre une équipe **SOC** et une **Platform Team OpenShift** : exécution 100 % `restricted-v2`, micro-segmentation Zero-Trust, traçabilité des images par digest `sha256` et automatisation CTI via `PyMISP`.

## Architecture du Lab

```mermaid
flowchart LR
  Client["Navigateur / PyMISP"] -->|HTTPS| Route["Route OpenShift (TLS edge)"]
  Route -->|HTTP :8080| Nginx["misp-nginx :8080"]
  subgraph PodMISP["Pod MISP (restricted-v2)"]
    Nginx -->|FastCGI 127.0.0.1:9002| Core["misp-core (PHP-FPM)"]
  end
  Core -->|NetworkPolicy :3306| DB[("MariaDB + PVC")]
  Core -->|NetworkPolicy :6379| Redis[("Redis")]
```

## Points clés d'architecture

- **100 % non-root (`restricted-v2`) :** Pattern sidecar `misp-core` (PHP-FPM `:9002`) + `misp-nginx` (`:8080`), zéro dérogation `anyuid`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.
- **Isolation Zero-Trust :** `NetworkPolicies` *Default Deny All* + liste blanche stricte (DNS `openshift-dns`, `misp` → `mariadb:3306` et `redis:6379`, Ingress Routeur → `misp:8080`) et `enableServiceLinks: false`.
- **Supply Chain & Hygiène GitOps :** Images figées par digest immuable `@sha256:...` dans `kustomization.yaml`, séparation stricte `ConfigMap` (`config/misp-config.env`) / `Secret` (`.env` hors Git).
- **Résilience applicative :** Persistance sur `PersistentVolumeClaim` (`mariadb-pvc`, `misp-files-pvc`), `startupProbe`, `readinessProbe` et `livenessProbe` sur tous les conteneurs.

## Structure du dépôt

```text
misp-lab/
├── kustomization.yaml       # Assemblage Kustomize, digests @sha256, ConfigMap/Secret
├── .env.example             # Modèle de secrets (copier vers .env hors Git)
├── config/misp-config.env   # Configuration applicative non sensible (ConfigMap)
├── misp/misp.yaml           # Deployment sidecar (misp-core + misp-nginx), Service, Route, PVC
├── db/mariadb.yaml          # MariaDB non-root, probes et PVC
├── redis/redis.yaml         # Redis non-root et probes
├── security/                # NetworkPolicies, ServiceAccount, ResourceQuota / LimitRange
├── scripts/                 # verify-security.sh (audit) et push-ioc.py (PyMISP)
└── docs/                    # SECURITY.md et SOC-INTEGRATION.md
```

## Prérequis & Setup OpenShift Local (CRC)

- **Outils :** `crc` (Red Hat OpenShift Local), `oc`, `python3` et un *pull secret* Red Hat.
- **Ressources machine :** **4 vCPU**, **12 Go RAM** recommandés (10,5 Go min. pour CRC) et **35 Go** d'espace disque.

```bash
# Lancer hors VPN pour éviter les blocages réseau
crc setup
crc start
eval $(crc oc-env)
oc login -u developer [https://api.crc.testing:6443](https://api.crc.testing:6443)
```

## Scénario de démo (3 minutes)

### 1. Préparer les secrets locaux et déployer
```bash
oc new-project misp-lab
cp .env.example .env
# Renseigner les mots de passe (éviter ! et apostrophe) et une clé API de 40 caractères (openssl rand -hex 20)
oc apply -k .
oc rollout status deploy/misp -n misp-lab
oc get pods -n misp-lab
```

### 2. Vérifier la posture de sécurité (`restricted-v2` & `NetworkPolicy`)
```bash
./scripts/verify-security.sh
```
*Prouve que tous les pods applicatifs tournent sous `restricted-v2` (UID aléatoire) et qu'un pod non autorisé ne peut pas joindre `mariadb:3306`.*

### 3. Simuler l'ingestion d'un IoC depuis un SOAR (`PyMISP`)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a && source config/misp-config.env && source .env && set +a
python3 scripts/push-ioc.py
```

### 4. Consulter l'événement dans l'interface MISP
Ouvrir `https://misp-misp-lab.apps-crc.testing`, se connecter avec `ADMIN_EMAIL` / `ADMIN_PASSWORD` et vérifier la création de l'événement `PoC OpenShift - Automated SOC Alert Enrichment` et son attribut `198.51.100.42`.

### 5. Nettoyage
```bash
oc delete project misp-lab
```

## Simulé en Lab vs Cible Production Bancaire

Ce dépôt est un **lab de cadrage** ; en production bancaire, l'infrastructure suit les standards de la Platform Team OpenShift interne :

| Dimension | Implémentation Lab (CRC) | Cible Production Bancaire |
| :--- | :--- | :--- |
| **Images & Supply Chain** | Images officielles figées par digest `sha256` dans Kustomize | Miroir / registre privé interne, images signées (**Cosign**) et scannées (**Trivy** / **RHACS**) |
| **Exposition & TLS** | Route publique CRC `*.apps-crc.testing` en TLS `edge` | URL interne uniquement, Route TLS **`reencrypt`** avec PKI interne (`cert-manager`) |
| **Authentification** | Compte admin local + clé API | **SSO entreprise** (OIDC / SAML), clés API dédiées par intégration (`allowed_ips`, `read_only`) |
| **Flux sortants (Feeds)** | Accès direct (pas de feeds externes activés) | **Proxy sortant filtré / relais DMZ** obligatoire pour feeds OSINT, ISAC, VirusTotal ou X-Force |
| **Gestion des secrets** | `secretGenerator` Kustomize depuis `.env` local | **External Secrets Operator (ESO)** connecté à HashiCorp Vault ou CyberArk (rotation auto) |
| **Base de données & HA** | `Deployment` MariaDB + `PVC` unique (`Recreate`) | **Opérateur OLM certifié** (haute disponibilité multi-AZ, sauvegardes chiffrées et tests de restauration) |

## Documentation complémentaire

- [Contrôles de sécurité, ADR et matrice menaces](docs/SECURITY.md)
- [Intégration SOC : QRadar, Cortex XSOAR & gouvernance des IoC](docs/SOC-INTEGRATION.md)
