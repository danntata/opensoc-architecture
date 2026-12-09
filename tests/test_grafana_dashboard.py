"""Dashboard-as-code checks: required panels exist and use the provisioned datasource."""
import json
import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
DASH = json.loads((ROOT / "grafana/dashboards/opensoc-overview.json").read_text(encoding="utf-8"))
DS = yaml.safe_load((ROOT / "grafana/provisioning/datasources/wazuh-indexer.yml").read_text())


def test_required_panels_present():
    titles = " | ".join(p["title"] for p in DASH["panels"])
    for needed in ("Top 10 talkers", "Failed logins", "Malicious IP hits"):
        assert needed in titles


def test_every_query_uses_provisioned_datasource():
    uid = DS["datasources"][0]["uid"]
    for p in DASH["panels"]:
        for t in p["targets"]:
            assert t["datasource"]["uid"] == uid, p["title"]


def test_panels_do_not_overlap():
    cells = set()
    for p in DASH["panels"]:
        g = p["gridPos"]
        for x in range(g["x"], g["x"] + g["w"]):
            for y in range(g["y"], g["y"] + g["h"]):
                assert (x, y) not in cells, p["title"]
                cells.add((x, y))


def test_datasource_has_no_inline_secret():
    pw = DS["datasources"][0]["secureJsonData"]["basicAuthPassword"]
    assert pw.startswith("${"), "password must come from the environment"
