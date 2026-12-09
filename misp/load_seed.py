"""Load the DEMO-SPIDER training event into a real MISP instance.

usage:  MISP_URL=https://misp.lab MISP_KEY=... python misp/load_seed.py
(The CI pipeline does not need MISP: it uses soar.misp.FileMisp on the same JSON.)
"""
import json
import os
import pathlib

from pymisp import MISPEvent, PyMISP  # pip install pymisp

misp = PyMISP(os.environ["MISP_URL"], os.environ["MISP_KEY"],
              ssl=os.environ.get("MISP_VERIFY_TLS", "true") == "true")
event = MISPEvent()
event.load(json.loads((pathlib.Path(__file__).parent / "demo-spider-event.json").read_text()))
result = misp.add_event(event, pythonify=True)
print(f"created MISP event {result.id}: {result.info}")
