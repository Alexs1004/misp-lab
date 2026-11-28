#!/usr/bin/env python3
"""Simule l'ingestion automatisée d'un IoC depuis un SOAR (ex. Cortex XSOAR) vers MISP."""
import os
import urllib3
from pymisp import PyMISP, MISPEvent

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

MISP_URL = os.environ["BASE_URL"].replace("http://", "https://", 1)
MISP_KEY = os.environ["ADMIN_KEY"]

misp = PyMISP(MISP_URL, MISP_KEY, ssl=False)
event = MISPEvent()
event.info = "PoC OpenShift - Automated SOC Alert Enrichment"
event.distribution = 0
event.threat_level_id = 2
event.add_attribute("ip-dst", "198.51.100.42", comment="C2 test indicator from SOAR")

created = misp.add_event(event, pythonify=True)
print(f"Event créé avec succès : ID={created.id} | UUID={created.uuid}")
