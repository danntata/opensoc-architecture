"""Unit tests for the SOAR playbook decisions."""
import pathlib

from soar import playbook
from soar.actions import DryRunCaseManager, DryRunFirewall
from soar.misp import FileMisp

ROOT = pathlib.Path(__file__).resolve().parents[1]
MISP = FileMisp(ROOT / "misp" / "demo-spider-event.json")


def alert(rule_id, level, **data):
    return {"rule": {"id": str(rule_id), "level": str(level), "description": f"rule {rule_id}"},
            "data": data}


def run(alerts):
    fw, cm = DryRunFirewall(), DryRunCaseManager()
    return playbook.run(alerts, MISP, fw, cm), fw, cm


def test_below_threshold_is_ignored():
    res, fw, cm = run([alert(100106, 8, srcip="203.0.113.66")])
    assert res.ignored_below_threshold == 1 and not fw.requests and not cm.cases


def test_malicious_ip_is_blocked_and_case_opened():
    res, fw, cm = run([alert(100120, 13, srcip="203.0.113.66", dstuser="alice")])
    assert [r["ip"] for r in fw.requests] == ["203.0.113.66"]
    assert len(cm.cases) == 1
    case = cm.cases[0]
    assert "DEMO-SPIDER" in case["case_name"] and case["severity_id"] == 4


def test_alerts_from_same_actor_are_correlated_into_one_case():
    res, fw, cm = run([alert(100105, 10, **{"id.orig_h": "203.0.113.66"}),
                       alert(100110, 10, src_ip="203.0.113.66", dest_ip="10.10.20.15"),
                       alert(100101, 10, **{"id.orig_h": "10.10.30.22", "id.resp_h": "203.0.113.66"})])
    assert len(cm.cases) == 1 and len(fw.requests) == 1
    assert "Correlated alerts (3)" in cm.cases[0]["case_description"]


def test_unknown_external_ip_is_not_blocked():
    res, fw, cm = run([alert(100110, 10, src_ip="192.0.2.200", dest_ip="10.10.20.15")])
    assert res.no_intel_match == 1 and not fw.requests and not cm.cases


def test_internal_ips_are_never_looked_up_or_blocked():
    obs = playbook.observables(alert(1, 10, srcip="10.10.0.10", dest_ip="192.168.1.5"))
    assert obs["ip"] == set()


def test_c2_domain_attached_to_actor_case_as_ioc():
    res, fw, cm = run([
        alert(100120, 13, srcip="203.0.113.66"),
        alert(100103, 12, query="update.evil-c2.example", **{"id.orig_h": "10.10.30.22"}),
    ])
    iocs = {i["ioc_value"] for i in cm.cases[0]["iocs"]}
    assert iocs == {"203.0.113.66", "update.evil-c2.example"}


def test_suricata_dns_array_formats_are_parsed():
    as_json = playbook.observables(alert(1, 10, **{"dns.queries": '[{"rrname": "a.example"}]'}))
    as_literal = playbook.observables(alert(1, 10, **{"dns.queries": "[{'rrname': 'b.example'}]"}))
    junk = playbook.observables(alert(1, 10, **{"dns.queries": "__import__('os')"}))
    assert as_json["domain"] == {"a.example"} and as_literal["domain"] == {"b.example"}
    assert junk["domain"] == set()
