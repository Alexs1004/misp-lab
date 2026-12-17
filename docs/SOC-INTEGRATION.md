# SOC Integration: IBM QRadar, Cortex XSOAR & PyMISP

A standalone MISP instance only delivers operational value when integrated bidirectionally with the SOC detection and response stack.

## 1. Target CTI Dataflow Architecture

```mermaid
flowchart LR
  Feeds[OSINT & Sector ISAC Feeds] -->|Filtered Import| MISP[MISP on OpenShift]
  MISP <-->|REST API / PyMISP| XSOAR[Palo Alto Cortex XSOAR]
  MISP -->|Export IoCs to_ids=true| QRadar[IBM QRadar Reference Sets]
  XSOAR -->|Enrichment & Playbooks| QRadar
  XSOAR -->|Hashes: Block List| XDR[Palo Alto Cortex XDR]
  XSOAR -->|IPs / Domains: EDL| FW[Firewall / Proxy]
```

## 2. SOC Use Cases

| Flow | Tools | Mechanism & Business Value |
| :--- | :--- | :--- |
| **Alert Enrichment** | Cortex XSOAR → MISP | Upon receiving an alert, the playbook queries MISP (IP, domain, hash, URL) and immediately surfaces context: campaign, APT group (Galaxies), MITRE ATT&CK techniques, and TLP classification. |
| **Proactive Detection (SIEM)** | MISP → IBM QRadar | Synchronizes qualified attributes (`to_ids=true`) via the *QRadar Reference Set Publish* module (API 20.0) into QRadar **Reference Sets** (max 100 unique values per call) to feed correlation rules. |
| **Blocking & Detection (EDR / Network)** | MISP → XSOAR → Cortex XDR / FW | **Hashes** pushed to the *Block List* (*Response Actions*) to block execution; **C2 IPs / domains** published to External Dynamic Lists (**EDL**) for firewalls/proxies. In Cortex XDR, **IOC** rules are for detection/alerting only, while **BIOC** rules cover behavioral patterns (processes, files, registry, network). |
| **Post-Incident Capitalization** | XSOAR / PyMISP → MISP | Upon closing an L1/L2 investigation, automatically creates a tagged MISP event to protect the rest of the infrastructure immediately and share with trusted circles. |

## 3. IoC Governance & False-Positive Control

In a banking environment, the primary challenge is preventing noisy public feeds from entering automated detection:
- **Strict filtering before SIEM/EDR export:** Export only non-deleted attributes with `to_ids=true`, from published events (`published=1`), validated by trusted sources. The *QRadar Reference Set Publish* connector (`misp-modules`, API 20.0) keeps TLS verification enabled (`QRADAR_CA_BUNDLE` supported for internal CAs) and accepts at most **100 unique values per invocation**.
- **Active Warninglists:** Systematically filter against MISP exclusion lists (Google, Microsoft, Cloudflare ranges, public DNS) to prevent blocking legitimate services.
- **QRadar-side TTL & expiration:** MISP *Decaying Models* alone are not enough to prevent SIEM saturation, because *QRadar Reference Set Publish* adds/updates entries without per-indicator TTL or deletion/purge when removed from MISP. Configure the expiration policy (`FIRST_SEEN` or `LAST_SEEN`) directly on the QRadar *Reference Set* (and define a removal procedure if needed).
- **TLP 2.0 & `distribution` isolation:** A `tlp:*` tag defines sharing rules but **does not enforce access control** in MISP; the `distribution` field must be aligned separately (`distribution=0` *Your organisation only* for `TLP:RED` / `TLP:AMBER+STRICT` or strictly internal use; `distribution=4` *Sharing group* for `TLP:AMBER` shared with designated partners).

## 4. Local Demo (PyMISP)

The `scripts/push-ioc.py` script replicates a Cortex XSOAR playbook creating an enriched event through the MISP HTTPS API:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a && source config/misp-config.env && source .env && set +a
python3 scripts/push-ioc.py
```
