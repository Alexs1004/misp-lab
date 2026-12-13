# MISP on Red Hat OpenShift — Lab DevSecOps & Intégration SOC

Lab d'architecture et d'intégration déployant **MISP** (*Malware Information Sharing Platform*) sur **Red Hat OpenShift (CRC)** avec Kustomize. Ce dépôt sert de support de cadrage technique entre une équipe **SOC** et une **Platform Team OpenShift** : exécution 100 % `restricted-v2`, micro-segmentation Zero-Trust, traçabilité des images par digest `sha256` et automatisation CTI via `PyMISP`.

## Points clés d'architecture

- **100 % non-root (`restricted-v2`) :** Pattern sidecar `misp-core` (PHP-FPM `:9002`) + `misp-nginx` (`:8080`), zéro dérogation `anyuid`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.
- **Isolation Zero-Trust :** `NetworkPolicies` *Default Deny All* + liste blanche stricte (DNS `openshift-dns`, `misp` → `mariadb:3306` et `redis:6379`, Ingress Routeur → `misp:8080`) et `enableServiceLinks: false`.
- **Supply Chain & Hygiène GitOps :** Images figées par digest immuable `@sha256:...` dans `kustomization.yaml`, séparation stricte `ConfigMap` (`config/misp-config.env`) / `Secret` (`.env` hors Git).
- **Résilience applicative :** Persistance sur `PersistentVolumeClaim` (`mariadb-pvc`, `misp-files-pvc`), `startupProbe`, `readinessProbe` et `livenessProbe` sur tous les conteneurs.

## Scénario de démo (3 minutes)

### 1. Préparer les secrets locaux et déployer
```bash
oc new-project misp-lab
cp .env.example .env
# Renseigner les mots de passe et une clé API de 40 caractères alphanumériques (openssl rand -hex 20)
oc apply -k .
oc get pods -n misp-lab
```

### 2. Vérifier la posture de sécurité (`restricted-v2` & `NetworkPolicy`)
```bash
./scripts/verify-security.sh
```
*Prouve que 100 % des pods tournent sous `restricted-v2` (UID aléatoire) et qu'un pod non autorisé ne peut pas joindre `mariadb:3306`.*

### 3. Simuler l'ingestion d'un IoC depuis un SOAR (`PyMISP`)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a && source config/misp-config.env && source .env && set +a
python3 scripts/push-ioc.py
```

### 4. Consulter l'événement dans l'interface MISP
Ouvrir `https://misp-misp-lab.apps-crc.testing`, se connecter avec `ADMIN_EMAIL` / `ADMIN_PASSWORD` et vérifier la création de l'événement `PoC OpenShift - Automated SOC Alert Enrichment` et son attribut `198.51.100.42`.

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
