"""Playbook: Wazuh level-10+ alert -> MISP enrichment -> block -> IRIS case.

This is the reference implementation of the Shuffle workflow described in
soar/SHUFFLE-WORKFLOW.md: the same decisions, expressed as testable code.

    Trigger : Wazuh alert, rule.level >= 10 (sent by the Wazuh "shuffle" integration)
    Step 1  : extract external IPs/domains from the alert
    Step 2  : query MISP for each observable
    Step 3  : if MISP says malicious (to_ids, threat level High/Medium) -> block IP at firewall
    Step 4  : open ONE DFIR-IRIS case per attacker, with all correlated alerts and IoCs
"""
from __future__ import annotations

import ast
import ipaddress
import json
from collections import defaultdict
from dataclasses import dataclass, field

from soar.actions import CaseManager, Firewall
from soar.misp import MispHit, MispLookup

TRIGGER_LEVEL = 10
BLOCK_TTL_HOURS = 24
IP_FIELDS = ("srcip", "src_ip", "id.orig_h", "dstip", "dest_ip", "id.resp_h")
DOMAIN_FIELDS = ("query", "dns.query.rrname", "url.domain")
MALICIOUS_THREAT_LEVELS = {"1", "2"}  # MISP: 1 = High, 2 = Medium


def is_external(ip: str) -> bool:
    """True for publicly routable addresses (documentation ranges count as external here)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    test_nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    return any(addr in n for n in test_nets) or addr.is_global


def observables(alert: dict) -> dict[str, set[str]]:
    """Pull candidate IoCs out of a Wazuh alert's decoded data."""
    data = alert.get("data", {})
    ips = {data[f] for f in IP_FIELDS if f in data and is_external(data[f])}
    domains = {data[f] for f in DOMAIN_FIELDS if data.get(f)}
    # Suricata 8 (eve DNS v3) logs queries as an array, flattened by Wazuh to a JSON string.
    # (real alerts carry a JSON array; wazuh-logtest prints a Python-style literal)
    raw = data.get("dns.queries")
    if raw:
        queries = raw
        if isinstance(raw, str):
            try:
                queries = json.loads(raw)
            except ValueError:
                try:
                    queries = ast.literal_eval(raw)  # safe: literals only, no code execution
                except (ValueError, SyntaxError):
                    queries = []
        domains |= {q["rrname"] for q in queries if isinstance(q, dict) and q.get("rrname")}
    return {"ip": ips, "domain": domains}


@dataclass
class Incident:
    """All alerts and intel correlated to one malicious actor IP."""

    actor_ip: str
    hits: list[MispHit] = field(default_factory=list)
    alerts: list[dict] = field(default_factory=list)
    related_iocs: set[tuple[str, str]] = field(default_factory=set)

    @property
    def max_level(self) -> int:
        return max(int(a["rule"]["level"]) for a in self.alerts)


@dataclass
class PlaybookResult:
    """What the playbook did, for audit and reporting."""

    triaged: int = 0
    ignored_below_threshold: int = 0
    no_intel_match: int = 0
    blocked: list[dict] = field(default_factory=list)
    cases: list[dict] = field(default_factory=list)


def run(alerts: list[dict], misp: MispLookup, firewall: Firewall, cases: CaseManager) -> PlaybookResult:
    """Execute the playbook over a batch of alerts (correlating by actor IP)."""
    result = PlaybookResult()
    incidents: dict[str, Incident] = {}
    pending_domains: dict[str, list[dict]] = defaultdict(list)

    for alert in alerts:
        if int(alert["rule"]["level"]) < TRIGGER_LEVEL:
            result.ignored_below_threshold += 1
            continue
        result.triaged += 1
        obs = observables(alert)
        matched = False
        for ip in obs["ip"]:
            hits = [h for h in misp.search(ip) if h.threat_level in MALICIOUS_THREAT_LEVELS]
            if hits:
                inc = incidents.setdefault(ip, Incident(ip))
                inc.hits.extend(h for h in hits if h not in inc.hits)
                inc.alerts.append(alert)
                matched = True
        for domain in obs["domain"]:
            hits = misp.search(domain)
            if hits:
                pending_domains[domain].append(alert)
                matched = True
        if not matched:
            result.no_intel_match += 1

    # Domain hits are attached to the incident of the IP they resolve to (same MISP event).
    for domain, d_alerts in pending_domains.items():
        info = misp.search(domain)[0].event_info
        for inc in incidents.values():
            if any(h.event_info == info for h in inc.hits):
                inc.alerts.extend(a for a in d_alerts if a not in inc.alerts)
                inc.related_iocs.add(("domain", domain))

    for ip, inc in incidents.items():
        actors = sorted({a for h in inc.hits for a in h.threat_actors}) or ["unattributed"]
        reason = f"MISP: {inc.hits[0].event_info}"
        result.blocked.append(firewall.block(ip, reason, BLOCK_TTL_HOURS))

        rules = sorted({f"{a['rule']['id']} (L{a['rule']['level']}): {a['rule']['description']}"
                        for a in inc.alerts})
        severity = 4 if inc.max_level >= 12 else 3  # IRIS: 4 = critical, 3 = high
        iocs = [{"ioc_value": ip, "ioc_type_id": 79, "ioc_tlp_id": 2,
                 "ioc_description": reason, "ioc_tags": ",".join(actors)}]
        iocs += [{"ioc_value": v, "ioc_type_id": 20, "ioc_tlp_id": 2,
                  "ioc_description": "Related C2 domain", "ioc_tags": ",".join(actors)}
                 for _, v in sorted(inc.related_iocs)]
        description = "\n".join([
            f"Automated case from OpenSOC playbook. Actor IP {ip} matched MISP intel.",
            f"Threat actor(s): {', '.join(actors)}",
            f"Containment: {ip} blocked at perimeter for {BLOCK_TTL_HOURS}h.",
            f"Correlated alerts ({len(inc.alerts)}):", *[f"  - {r}" for r in rules],
        ])
        result.cases.append(cases.create_case(
            title=f"[{', '.join(actors)}] Malicious activity from {ip}",
            description=description, severity=severity, iocs=iocs,
            tags=["opensoc", "auto", *actors]))
    return result
