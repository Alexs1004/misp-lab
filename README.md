# MISP Threat Intelligence Platform on Red Hat OpenShift

PoC DevSecOps déployant **MISP** (MariaDB, Redis, MISP Core) sur **Red Hat OpenShift** avec isolation Zero-Trust, exécution non-root (`restricted-v2`), chiffrement TLS et automatisation SOC via PyMISP.

## Architecture

```mermaid
flowchart LR
  User[Analyste / SOAR PyMISP] -->|HTTPS TLS Edge| Route[OpenShift Route]
  Route --> MISP[MISP Core Pod]
  MISP -->|TCP 3306 - NetPol| DB[(MariaDB - restricted-v2)]
  MISP -->|TCP 6379 - NetPol| Redis[(Redis - restricted-v2)]
```

## Déploiement rapide

```bash
cp .env.example .env
oc new-project misp-lab --display-name="MISP Threat Intel PoC"
oc apply -k .
```

## Sécurité & Intégration SOC
- Contrôles de sécurité détaillés : `docs/SECURITY.md`
- Tests automatisés (SCC, NetworkPolicies, Trivy) : `scripts/verify-security.sh`
- Ingestion d'IoC via API : `scripts/push-ioc.py`
