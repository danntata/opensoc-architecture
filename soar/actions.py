"""Response actions: firewall blocking and DFIR-IRIS case management.

Each has a live HTTP implementation and a dry-run implementation that records
exactly what *would* be sent. Dry-run is the default so the playbook can be
demonstrated and tested without touching real infrastructure.
"""
from __future__ import annotations

import json
import pathlib
from typing import Protocol

import requests


class Firewall(Protocol):
    def block(self, ip: str, reason: str, ttl_hours: int) -> dict: ...


class HttpFirewall:
    """Hypothetical perimeter firewall REST API: POST /api/v1/blocklist."""

    def __init__(self, url: str, token: str, timeout: int = 10):
        self.url, self.timeout = url.rstrip("/"), timeout
        self.headers = {"Authorization": f"Bearer {token}"}

    def block(self, ip: str, reason: str, ttl_hours: int) -> dict:
        resp = requests.post(f"{self.url}/api/v1/blocklist", headers=self.headers, timeout=self.timeout,
                             json={"ip": ip, "reason": reason, "ttl_hours": ttl_hours})
        resp.raise_for_status()
        return resp.json()


class DryRunFirewall:
    """Records block requests (and appends to a blocklist file if given)."""

    def __init__(self, blocklist_file: str | pathlib.Path | None = None):
        self.requests: list[dict] = []
        self.blocklist_file = pathlib.Path(blocklist_file) if blocklist_file else None

    def block(self, ip: str, reason: str, ttl_hours: int) -> dict:
        req = {"ip": ip, "reason": reason, "ttl_hours": ttl_hours, "status": "dry-run"}
        self.requests.append(req)
        if self.blocklist_file:
            with self.blocklist_file.open("a", encoding="utf-8") as f:
                f.write(f"{ip}  # {reason} (ttl {ttl_hours}h)\n")
        return req


class CaseManager(Protocol):
    def create_case(self, title: str, description: str, severity: int, iocs: list[dict],
                    tags: list[str]) -> dict: ...


class IrisClient:
    """DFIR-IRIS REST API (v2.x): /manage/cases/add then /case/ioc/add."""

    def __init__(self, url: str, api_key: str, customer_id: int = 1, verify_tls: bool = True,
                 timeout: int = 15):
        self.url, self.customer, self.verify, self.timeout = url.rstrip("/"), customer_id, verify_tls, timeout
        self.headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    def _post(self, path: str, payload: dict) -> dict:
        resp = requests.post(f"{self.url}{path}", headers=self.headers, json=payload,
                             verify=self.verify, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()["data"]

    def create_case(self, title, description, severity, iocs, tags):
        case = self._post("/manage/cases/add", {
            "case_soc_id": "OpenSOC", "case_customer": self.customer, "case_name": title,
            "case_description": description, "severity_id": severity, "case_tags": ",".join(tags)})
        for ioc in iocs:
            self._post(f"/case/ioc/add?cid={case['case_id']}", ioc)
        return case


class DryRunCaseManager:
    """Records the exact IRIS payloads that would be sent."""

    def __init__(self):
        self.cases: list[dict] = []

    def create_case(self, title, description, severity, iocs, tags):
        case = {"case_id": len(self.cases) + 1, "case_name": title, "case_description": description,
                "severity_id": severity, "case_tags": ",".join(tags), "iocs": iocs, "status": "dry-run"}
        self.cases.append(case)
        return case

    def dump(self, path: str | pathlib.Path) -> None:
        pathlib.Path(path).write_text(json.dumps(self.cases, indent=2), encoding="utf-8")
