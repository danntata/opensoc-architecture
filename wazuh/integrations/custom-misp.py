#!/var/ossec/framework/python/bin/python3
"""Wazuh custom integration: enrich alerts with MISP threat intelligence.

Wazuh runs this for every alert matching the <integration> block in ossec.conf:
    custom-misp.py <alert_file> <api_key> <hook_url(MISP base URL)>
For each external IP/domain in the alert it queries MISP /attributes/restSearch
and, on a hit, writes an enrichment event back into Wazuh's analysis queue,
where rule 100200 raises a level-12 "MISP: IoC matched" alert.
"""
import ipaddress
import json
import socket
import sys

import requests

QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
IP_FIELDS = ("srcip", "src_ip", "id.orig_h", "dstip", "dest_ip", "id.resp_h")
DOMAIN_FIELDS = ("query", "url.domain")
TIMEOUT = 10
# RFC 5737 documentation ranges are used by the lab scenario; Python flags them as
# "private", so treat them as external explicitly.
LAB_EXTERNAL = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def is_external(value: str) -> bool:
    """True for globally routable IPs (and the lab's documentation ranges)."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_global or any(addr in n for n in LAB_EXTERNAL)


def extract_iocs(alert: dict) -> list[str]:
    """Return external IPs and domains from the alert's decoded data."""
    data = alert.get("data", {})
    iocs = [data[f] for f in IP_FIELDS if data.get(f) and is_external(data[f])]
    iocs += [data[f] for f in DOMAIN_FIELDS if data.get(f)]
    return list(dict.fromkeys(iocs))  # de-duplicate, keep order


def query_misp(base_url: str, api_key: str, value: str, verify: bool = True) -> list[dict]:
    """Return MISP attributes (with event info) for an IDS-flagged value."""
    resp = requests.post(
        f"{base_url.rstrip('/')}/attributes/restSearch",
        headers={"Authorization": api_key, "Accept": "application/json", "Content-Type": "application/json"},
        json={"value": value, "to_ids": True, "includeEventTags": True},
        timeout=TIMEOUT, verify=verify,
    )
    resp.raise_for_status()
    return resp.json().get("response", {}).get("Attribute", [])


def build_event(alert: dict, value: str, attribute: dict) -> dict:
    """Enrichment event consumed by rule 100200."""
    event = attribute.get("Event", {})
    return {
        "integration": "misp",
        "misp": {
            "found": "true",
            "value": value,
            "type": attribute.get("type"),
            "category": attribute.get("category"),
            "event_id": attribute.get("event_id"),
            "event_info": event.get("info"),
            "threat_level": event.get("threat_level_id"),
            "comment": attribute.get("comment"),
        },
        "source": {"alert_id": alert.get("id"), "rule": alert.get("rule", {}).get("id"),
                   "agent": alert.get("agent", {}).get("name")},
    }


def send_event(event: dict, socket_path: str = QUEUE_SOCKET) -> None:
    """Write an event to the Wazuh analysisd queue (location 'misp')."""
    msg = f"1:misp:{json.dumps(event)}".encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.connect(socket_path)
        sock.send(msg)


def main(argv: list[str]) -> int:
    alert_file, api_key, base_url = argv[1], argv[2], argv[3]
    with open(alert_file, encoding="utf-8") as f:
        alert = json.load(f)
    sent = 0
    for value in extract_iocs(alert):
        for attribute in query_misp(base_url, api_key, value):
            send_event(build_event(alert, value, attribute))
            sent += 1
            break  # one enrichment per IoC is enough
    return 0 if sent >= 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
