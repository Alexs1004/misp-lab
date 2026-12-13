# Architecture & Contrôles de Sécurité (DevSecOps)

Ce document détaille les choix de durcissement appliqués au déploiement **MISP sur Red Hat OpenShift** et la trajectoire cible pour une mise en production en environnement bancaire/régulé.

## 1. Matrice Menaces → Contrôles OpenShift

| Menace | Contrôle implémenté (PoC) | Preuve / Fichier |
| :--- | :--- | :--- |
| Élévation de privilèges / Évasion de conteneur | SCC `restricted-v2` sur tous les pods applicatifs (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, UID aléatoire `> 1000000000`) | `scripts/verify-security.sh` |
| Mouvement latéral vers la BDD / Redis | `NetworkPolicy` *Default Deny All* (Ingress + Egress) + liste blanche stricte (`allow-dns-egress` vers `openshift-dns`, `allow-misp-traffic` depuis le routeur OpenShift, `app: misp` uniquement vers `mariadb:3306` et `redis:6379`) | `security/networkpolicies.yaml` |
| Fuite de secrets & mélange de config | Modèle *Zero-Secret* : séparation stricte `ConfigMap` (`config/misp-config.env` via `configMapGenerator`) / `Secret` (`.env` hors Git via `secretGenerator` à partir de `.env.example`) | `.gitignore`, `kustomization.yaml` |
| Exposition inutile des services & collision d'env | `enableServiceLinks: false` sur le pod MISP + déclaration explicite de `REDIS_PORT=6379` et `MYSQL_PORT=3306` | `misp/misp.yaml` |
| Dérive de version (Supply Chain) | Images figées par digest immuable `@sha256:...` dans Kustomize (aucun tag `:latest` actif en déploiement) | `kustomization.yaml` |
| Indisponibilité au démarrage / faux `502` | `startupProbe`, `readinessProbe` et `livenessProbe` TCP sur `mariadb`, `redis`, `misp` (PHP-FPM `:9002`) et `misp-nginx` (`:8080`) | `db/mariadb.yaml`, `redis/redis.yaml`, `misp/misp.yaml` |
| Épuisement des ressources (DoS interne) | `LimitRange` par conteneur + `ResourceQuota` sur le namespace `misp-lab` (CPU, RAM, PVC) | `security/quotas.yaml` |
| Interception du trafic (MitM) | `Route` OpenShift avec terminaison TLS `edge` et redirection forcée HTTP → HTTPS (`insecureEdgeTerminationPolicy: Redirect`) | `misp/misp.yaml` |
| Accès sur-privilégié à l'API cluster | `ServiceAccount` dédié `misp-sa` sans aucun rôle `cluster-admin` ni dérogation `anyuid` | `security/serviceaccount.yaml` |

## 2. Décisions d'architecture clés (ADR)

### Pattern Sidecar `restricted-v2` (NGINX + PHP-FPM)
- **Séparation des responsabilités :** `misp-core` exécute uniquement PHP-FPM sur le port `9002` ; `misp-nginx` assure le frontal HTTP sur le port non privilégié `8080`.
- **Surface d'attaque réduite :** PHP-FPM n'est jamais exposé par un `Service` Kubernetes ; le trafic FastCGI reste confiné sur la boucle locale du pod (`127.0.0.1:9002`, résolu via `hostAliases`).
- **Zéro dérogation SCC :** Contrairement aux déploiements monolithiques classiques nécessitant `anyuid`, tous les pods applicatifs (MariaDB, Redis, MISP Core, NGINX) tournent sous `restricted-v2`.
- **Sondes de cycle de vie :** Une `startupProbe` laisse le temps d'initialisation à PHP-FPM avant d'activer les `readinessProbe` et `livenessProbe`, évitant les `502 Bad Gateway` et les redémarrages prématurés.

### Correction `enableServiceLinks: false`
- Par défaut, Kubernetes injecte `REDIS_PORT=tcp://<ClusterIP>:6379` lorsqu'un service nommé `redis` existe dans le namespace.
- Cette collision cassait la directive PHP-FPM `session.save_path` (`tcp://redis:tcp://...`), provoquant des rejets `403` sur l'API.
- Désactiver `enableServiceLinks` et déclarer explicitement `REDIS_PORT=6379` et `MYSQL_PORT=3306` résout le bug de manière déclarative tout en réduisant l'exposition des métadonnées réseau internes.

### Traçabilité Supply Chain (digests `@sha256`)
- L'utilisation initiale de `:latest` sur `misp-docker` a déclenché une bascule non planifiée de MISP 2.5 vers 3.0 lors d'un redéploiement, imposant une migration irréversible du schéma SQL.
- Figer les images par digest `@sha256:...` dans `kustomization.yaml` garantit des déploiements reproductibles et évite toute montée de version majeure imprévue.

## 3. Validation automatisée

```bash
# Vérification SCC, UID non-root et blocage NetworkPolicy
./scripts/verify-security.sh

# Scan Trivy directement sur les digests figés résolus par Kustomize
oc kustomize . | awk '/image:/{print $2}' | sort -u | xargs -I{} trivy image --severity HIGH,CRITICAL {}
```

## 4. Trajectoire Production (Cible Entreprise / Bancaire)

Pour transposer ce PoC sur un cluster OpenShift de production :
1. **Opérateurs OLM (OperatorHub) :** Remplacer les manifestes statiques MariaDB et Redis par des Opérateurs certifiés (MariaDB Operator / Redis Enterprise ou équivalent) pour automatiser la haute disponibilité multi-AZ, les sauvegardes chiffrées et les mises à jour mineures.
2. **Gestion externe des secrets :** Remplacer `secretGenerator` + `.env` par **External Secrets Operator (ESO)** connecté à HashiCorp Vault ou CyberArk (rotation automatique des mots de passe BDD et clés API).
3. **Chiffrement bout en bout (`reencrypt`) :** Passer la Route OpenShift de `edge` à `reencrypt` avec certificats signés par la PKI interne (cert-manager) jusque dans `misp-nginx`.
4. **Authentification & RBAC applicatif :** Activer le SSO d'entreprise (OIDC/SAML). Les *advanced authkeys* étant obligatoires dans MISP 3.0, restreindre chaque clé API SOAR/SIEM par adresse IP (`allowed_ips`) et privilégier des clés en lecture seule (`read_only`) pour l'enrichissement.
5. **Sécurité Supply Chain & Runtime :** Miroir privé d'images signées (Cosign), scan Trivy bloquant en CI/CD et détection comportementale runtime via **Red Hat Advanced Cluster Security (RHACS)**.
