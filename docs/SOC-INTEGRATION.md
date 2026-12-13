# Intégration SOC : IBM QRadar, Cortex XSOAR & PyMISP

Une instance MISP isolée n'apporte de valeur opérationnelle que lorsqu'elle est interconnectée de façon bidirectionnelle avec la stack de détection et de réponse du SOC.

## 1. Architecture cible des flux CTI

```mermaid
flowchart LR
  Feeds[Feeds OSINT & ISAC Sectoriels] -->|Import filtré| MISP[MISP sur OpenShift]
  MISP <-->|API REST / PyMISP| XSOAR[Palo Alto Cortex XSOAR]
  MISP -->|Export IoC to_ids=true| QRadar[IBM QRadar Reference Sets]
  XSOAR -->|Enrichissement & Playbooks| QRadar
  XSOAR -->|Hashes: Block List| XDR[Palo Alto Cortex XDR]
  XSOAR -->|IP / Domaines: EDL| FW[Pare-feu / Proxy]
```

## 2. Cas d'usage SOC

| Flux | Outils | Mécanisme & Valeur métier |
| :--- | :--- | :--- |
| **Enrichissement d'alertes** | Cortex XSOAR → MISP | À la réception d'une alerte, le playbook interroge MISP (IP, domaine, hash, URL) et remonte immédiatement le contexte : campagne, groupe APT (Galaxies), tactiques MITRE ATT&CK et classification TLP. |
| **Détection proactive (SIEM)** | MISP → IBM QRadar | Synchronisation des attributs qualifiés (`to_ids=true`) via le module *QRadar Reference Set Publish* (API 20.0) vers les **Reference Sets** QRadar (max 100 valeurs uniques par appel) pour alimenter les règles de corrélation. |
| **Blocage & détection (EDR / Réseau)** | MISP → XSOAR → Cortex XDR / FW | **Hashes** poussés en *Block List* (*Response Actions*) pour bloquer l'exécution ; **IP / domaines C2** envoyés en listes dynamiques (**EDL**) vers pare-feu/proxy. Dans Cortex XDR, les règles **IOC** servent à la détection/alerte uniquement, et les **BIOC** aux comportements (processus, fichiers, registre, réseau). |
| **Capitalisation post-incident** | XSOAR / PyMISP → MISP | À la clôture d'une investigation L1/L2, création automatisée d'un événement MISP tagué pour protéger immédiatement le reste du SI et partager avec les cercles de confiance. |

## 3. Gouvernance des IoC & maîtrise des faux positifs

En environnement bancaire, l'enjeu majeur est d'éviter d'injecter des flux publics bruyants en détection automatique :
- **Filtrage strict avant export SIEM/EDR :** Exporter uniquement les attributs non supprimés portant `to_ids=true`, issus d'événements publiés (`published=1`) et validés par des sources de confiance. Le connecteur *QRadar Reference Set Publish* (`misp-modules`, API 20.0) maintient la vérification TLS active (`QRADAR_CA_BUNDLE` possible pour une CA interne) et accepte au plus **100 valeurs uniques par invocation**.
- **Warninglists actives :** Filtrage systématique contre les listes d'exclusion MISP (plages Google, Microsoft, Cloudflare, DNS publics) pour prévenir tout blocage de service légitime.
- **TTL & expiration côté QRadar :** Les *Decaying Models* MISP ne suffisent pas seuls à éviter la saturation du SIEM, car *QRadar Reference Set Publish* ajoute/met à jour les entrées sans TTL par indicateur ni suppression/purge lors d'un retrait côté MISP. Configurer la politique d'expiration (`FIRST_SEEN` ou `LAST_SEEN`) directement sur le *Reference Set* QRadar (et prévoir une procédure de retrait si nécessaire).
- **Cloisonnement TLP 2.0 & `distribution` :** Un tag `tlp:*` exprime un cadre de partage mais **n'applique aucun contrôle d'accès** dans MISP ; le champ `distribution` doit être aligné séparément (`distribution=0` *Your organisation only* pour `TLP:RED` / `TLP:AMBER+STRICT` ou un usage strictement interne, `distribution=4` *Sharing group* pour `TLP:AMBER` partagé avec des partenaires désignés).

## 4. Démonstration locale (PyMISP)

Le script `scripts/push-ioc.py` reproduit le comportement d'un playbook Cortex XSOAR créant un événement enrichi via l'API HTTPS de MISP :

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a && source config/misp-config.env && source .env && set +a
python3 scripts/push-ioc.py
```
