# Intégration SOC : IBM QRadar, Cortex XSOAR & PyMISP

Une instance MISP isolée n'apporte de valeur opérationnelle que lorsqu'elle est interconnectée de façon bidirectionnelle avec la stack de détection et de réponse du SOC.

## 1. Architecture cible des flux CTI

```mermaid
flowchart LR
  Feeds[Feeds OSINT & ISAC Sectoriels] -->|Import filtré| MISP[MISP sur OpenShift]
  MISP <-->|API REST / PyMISP| XSOAR[Palo Alto Cortex XSOAR]
  MISP -->|Export IoC to_ids=true| QRadar[IBM QRadar Reference Sets]
  XSOAR -->|Enrichissement & Playbooks| QRadar
  XSOAR -->|Blocage proactif hashes/domaines| XDR[Palo Alto Cortex XDR]
```

## 2. Cas d'usage SOC

| Flux | Outils | Mécanisme & Valeur métier |
| :--- | :--- | :--- |
| **Enrichissement d'alertes** | Cortex XSOAR → MISP | À la réception d'une alerte, le playbook interroge MISP (IP, domaine, hash, URL) et remonte immédiatement le contexte : campagne, groupe APT (Galaxies), tactiques MITRE ATT&CK et classification TLP. |
| **Détection proactive** | MISP → IBM QRadar | Synchronisation planifiée des attributs qualifiés (`to_ids: true`) vers les **Reference Sets** QRadar pour déclencher automatiquement les règles de corrélation SIEM. |
| **Blocage EDR** | MISP → XSOAR → Cortex XDR | Poussée automatisée (après validation analyste ou seuil de confiance) des empreintes malveillantes et domaines C2 vers les listes de blocage / BIOC. |
| **Capitalisation post-incident** | XSOAR / PyMISP → MISP | À la clôture d'une investigation L1/L2, création automatisée d'un événement MISP tagué pour protéger immédiatement le reste du SI et partager avec les cercles de confiance. |

## 3. Gouvernance des IoC & maîtrise des faux positifs

En environnement bancaire, l'enjeu majeur est d'éviter d'injecter des flux publics bruyants en détection automatique :
- **Filtrage strict avant export SIEM/EDR :** Exporter uniquement les attributs portant `to_ids=1`, issus d'événements publiés (`published=1`) et validés par des sources de confiance.
- **Warninglists actives :** Filtrage systématique contre les listes d'exclusion MISP (plages Google, Microsoft, Cloudflare, DNS publics) pour prévenir tout blocage de service légitime.
- **Modèles de décroissance (*Decaying Models*) :** Expiration automatique des indicateurs volatils (adresses IP, URLs éphémères) afin de ne pas saturer les Reference Sets QRadar.
- **Cloisonnement TLP :** Distinction stricte entre les événements internes (`TLP:RED` / `TLP:AMBER`, `distribution=0`) et les partages communautaires ou ISAC.

## 4. Démonstration locale (PyMISP)

Le script `scripts/push-ioc.py` reproduit le comportement d'un playbook Cortex XSOAR créant un événement enrichi via l'API HTTPS de MISP :

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a && source .env && set +a
python3 scripts/push-ioc.py
```
