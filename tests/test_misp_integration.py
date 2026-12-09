"""Unit tests for the Wazuh -> MISP custom integration (network and socket mocked)."""
import json
from unittest import mock

from conftest import load_misp_integration

misp = load_misp_integration()

ALERT = {"id": "1765274400.123", "rule": {"id": "100120"}, "agent": {"name": "bastion"},
         "data": {"srcip": "203.0.113.66", "dstip": "10.10.20.15", "dstuser": "alice"}}
ATTR = {"type": "ip-dst", "category": "Network activity", "event_id": "42", "comment": "C2",
        "Event": {"info": "DEMO-SPIDER C2", "threat_level_id": "1"}}


def test_extract_iocs_skips_private_addresses():
    assert misp.extract_iocs(ALERT) == ["203.0.113.66"]


def test_build_event_shape_matches_rule_100200():
    ev = misp.build_event(ALERT, "203.0.113.66", ATTR)
    assert ev["integration"] == "misp" and ev["misp"]["found"] == "true"
    assert ev["misp"]["event_info"] == "DEMO-SPIDER C2" and ev["source"]["rule"] == "100120"


def test_query_misp_sends_authenticated_restsearch():
    with mock.patch.object(misp.requests, "post") as post:
        post.return_value.json.return_value = {"response": {"Attribute": [ATTR]}}
        assert misp.query_misp("https://misp.lab/", "KEY", "203.0.113.66") == [ATTR]
    url = post.call_args.args[0]
    kwargs = post.call_args.kwargs
    assert url == "https://misp.lab/attributes/restSearch"
    assert kwargs["headers"]["Authorization"] == "KEY" and kwargs["json"]["to_ids"] is True
    assert kwargs["timeout"] == misp.TIMEOUT


def test_main_writes_enrichment_to_wazuh_queue(tmp_path):
    f = tmp_path / "alert.json"
    f.write_text(json.dumps(ALERT))
    with mock.patch.object(misp, "query_misp", return_value=[ATTR]), \
         mock.patch.object(misp, "send_event") as send:
        assert misp.main(["x", str(f), "KEY", "https://misp.lab"]) == 0
    assert send.call_args.args[0]["misp"]["value"] == "203.0.113.66"
