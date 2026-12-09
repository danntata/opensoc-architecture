"""MISP lookups: a REST client for a live MISP and a file-backed client for offline runs."""
from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field
from typing import Protocol

import requests


@dataclass(frozen=True)
class MispHit:
    """One MISP attribute matching an observable."""

    value: str
    type: str
    event_info: str
    threat_level: str  # 1=High 2=Medium 3=Low 4=Undefined
    to_ids: bool
    tags: list[str] = field(default_factory=list)

    @property
    def threat_actors(self) -> list[str]:
        """Threat-actor galaxy names attached to the event."""
        prefix = 'misp-galaxy:threat-actor="'
        return [t[len(prefix):-1] for t in self.tags if t.startswith(prefix)]


class MispLookup(Protocol):
    """Anything that can answer 'is this value a known IoC?'."""

    def search(self, value: str) -> list[MispHit]: ...


class MispClient:
    """Live MISP via REST API (/attributes/restSearch)."""

    def __init__(self, url: str, api_key: str, verify_tls: bool = True, timeout: int = 10):
        self.url, self.verify, self.timeout = url.rstrip("/"), verify_tls, timeout
        self.headers = {"Authorization": api_key, "Accept": "application/json",
                        "Content-Type": "application/json"}

    def search(self, value: str) -> list[MispHit]:
        resp = requests.post(f"{self.url}/attributes/restSearch", headers=self.headers,
                             json={"value": value, "includeEventTags": True, "to_ids": True},
                             verify=self.verify, timeout=self.timeout)
        resp.raise_for_status()
        hits = []
        for a in resp.json().get("response", {}).get("Attribute", []):
            ev = a.get("Event", {})
            tags = [t["name"] for t in a.get("Tag", []) + ev.get("Tag", [])]
            hits.append(MispHit(a["value"], a["type"], ev.get("info", ""),
                                str(ev.get("threat_level_id", "4")), bool(a.get("to_ids")), tags))
        return hits


class FileMisp:
    """Offline lookup against MISP event exports (same JSON that load_seed.py imports)."""

    def __init__(self, *event_files: str | pathlib.Path):
        self.events = [json.loads(pathlib.Path(f).read_text(encoding="utf-8"))["Event"]
                       for f in event_files]

    def search(self, value: str) -> list[MispHit]:
        hits = []
        for ev in self.events:
            tags = [t["name"] for t in ev.get("Tag", [])]
            for a in ev.get("Attribute", []):
                if a["value"] == value and a.get("to_ids", False):
                    hits.append(MispHit(a["value"], a["type"], ev["info"], ev["threat_level_id"],
                                        True, tags))
        return hits
