"""Generate grafana/dashboards/opensoc-overview.json (dashboard-as-code).

Run after editing:  python grafana/build_dashboard.py
"""
import json
import pathlib

DS = {"type": "grafana-opensearch-datasource", "uid": "wazuh-alerts"}


def target(query, metrics, bucket_aggs, ref="A"):
    return {"refId": ref, "datasource": DS, "query": query, "queryType": "lucene",
            "metrics": metrics, "bucketAggs": bucket_aggs, "timeField": "timestamp"}


def terms(field, size=10, order_by="_count", agg_id="2"):
    return {"id": agg_id, "type": "terms", "field": field,
            "settings": {"size": str(size), "order": "desc", "orderBy": order_by, "min_doc_count": "1"}}


def histogram(agg_id="3"):
    return {"id": agg_id, "type": "date_histogram", "field": "timestamp",
            "settings": {"interval": "auto", "min_doc_count": "0"}}


COUNT = [{"id": "1", "type": "count"}]
panels = [
    {"id": 1, "type": "stat", "title": "Critical alerts (level ≥ 12)", "gridPos": {"x": 0, "y": 0, "w": 6, "h": 4},
     "targets": [target("rule.level:>=12", COUNT, [histogram()])],
     "options": {"reduceOptions": {"calcs": ["sum"]}, "colorMode": "background"},
     "fieldConfig": {"defaults": {"thresholds": {"mode": "absolute", "steps": [
         {"color": "green", "value": None}, {"color": "red", "value": 1}]}}, "overrides": []}},
    {"id": 2, "type": "stat", "title": "Malicious IP hits (threat intel)", "gridPos": {"x": 6, "y": 0, "w": 6, "h": 4},
     "targets": [target("rule.groups:threat_intel", COUNT, [histogram()])],
     "options": {"reduceOptions": {"calcs": ["sum"]}, "colorMode": "background"},
     "fieldConfig": {"defaults": {"thresholds": {"mode": "absolute", "steps": [
         {"color": "green", "value": None}, {"color": "orange", "value": 1}]}}, "overrides": []}},
    {"id": 3, "type": "stat", "title": "Failed logins", "gridPos": {"x": 12, "y": 0, "w": 6, "h": 4},
     "targets": [target("rule.groups:authentication_failed", COUNT, [histogram()])],
     "options": {"reduceOptions": {"calcs": ["sum"]}}},
    {"id": 4, "type": "stat", "title": "SOAR cases opened (MISP hits)", "gridPos": {"x": 18, "y": 0, "w": 6, "h": 4},
     "targets": [target("rule.id:100200", COUNT, [histogram()])],
     "options": {"reduceOptions": {"calcs": ["sum"]}}},
    {"id": 5, "type": "bargauge", "title": "Top 10 talkers (Zeek bytes by source)",
     "gridPos": {"x": 0, "y": 4, "w": 12, "h": 9},
     "targets": [target("rule.groups:zeek AND data.orig_bytes:*",
                        [{"id": "1", "type": "sum", "field": "data.orig_bytes"}],
                        [terms("data.id.orig_h", 10, "1")])],
     "options": {"orientation": "horizontal", "displayMode": "gradient"},
     "fieldConfig": {"defaults": {"unit": "decbytes"}, "overrides": []}},
    {"id": 6, "type": "timeseries", "title": "Failed logins over time (by source IP)",
     "gridPos": {"x": 12, "y": 4, "w": 12, "h": 9},
     "targets": [target("rule.groups:authentication_failed", COUNT,
                        [terms("data.srcip", 5, "_count", "2"), histogram("3")])]},
    {"id": 7, "type": "table", "title": "Malicious IP hits (threat-intel list + MISP)",
     "gridPos": {"x": 0, "y": 13, "w": 12, "h": 9},
     "targets": [target("rule.groups:threat_intel OR rule.groups:misp_hit", COUNT,
                        [terms("data.srcip", 20, "_count", "2"), terms("rule.description", 5, "_count", "3")])]},
    {"id": 8, "type": "piechart", "title": "Alerts by MITRE ATT&CK technique",
     "gridPos": {"x": 12, "y": 13, "w": 6, "h": 9},
     "targets": [target("rule.level:>=8", COUNT, [terms("rule.mitre.id", 10)])]},
    {"id": 9, "type": "barchart", "title": "Alerts by severity level",
     "gridPos": {"x": 18, "y": 13, "w": 6, "h": 9},
     "targets": [target("*", COUNT, [terms("rule.level", 16, "_term")])]},
]

dashboard = {
    "uid": "opensoc-overview", "title": "OpenSOC · SOC Overview", "tags": ["opensoc", "wazuh", "zeek", "suricata"],
    "timezone": "utc", "schemaVersion": 39, "version": 1, "refresh": "30s",
    "time": {"from": "now-24h", "to": "now"}, "panels": panels,
    "templating": {"list": []}, "annotations": {"list": []},
}

out = pathlib.Path(__file__).parent / "dashboards" / "opensoc-overview.json"
out.write_text(json.dumps(dashboard, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"wrote {out} ({len(panels)} panels)")
