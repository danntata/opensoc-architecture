"""Replay events through wazuh-logtest (one session) and assert expected detections.

usage: python wazuh_ruletest.py CONTAINER EVENTS_FILE EXPECTED_YML OUT_DIR
Writes OUT_DIR/wazuh-alerts.json and OUT_DIR/detection-report.md.
"""
import json
import pathlib
import re
import subprocess
import sys

import yaml

FIELD = re.compile(r"^\s+([\w.@-]+): '(.*)'$")


def run_logtest(container: str, events: list[str]) -> str:
    """Send all events through one logtest session (needed for frequency rules)."""
    proc = subprocess.run(
        ["docker", "exec", "-i", container, "/var/ossec/bin/wazuh-logtest"],
        input="\n".join(events) + "\n", capture_output=True, text=True, encoding="utf-8", timeout=300, check=True,
    )
    return proc.stderr + proc.stdout  # wazuh-logtest writes its results to stderr


def parse(output: str, events: list[str]) -> list[dict]:
    """Split logtest output into one result per event."""
    blocks = output.split("**Phase 1: Completed pre-decoding.")[1:]
    if len(blocks) != len(events):
        raise RuntimeError(f"{len(events)} events but {len(blocks)} results")
    results = []
    for event, block in zip(events, blocks, strict=True):
        phase = None
        res = {"event": event, "decoder": None, "fields": {}, "rule": None}
        for line in block.splitlines():
            if "**Phase 2" in line:
                phase = 2
            elif "**Phase 3" in line:
                phase, res["rule"] = 3, {}
            m = FIELD.match(line)
            if not m:
                continue
            key, val = m.groups()
            if phase == 2:
                if key == "name" and res["decoder"] is None:
                    res["decoder"] = val
                else:
                    res["fields"][key] = val
            elif phase == 3 and key in ("id", "level", "description", "mitre.id", "groups"):
                res["rule"][key] = val
        results.append(res)
    return results


def check(results: list[dict], expected: list[dict]) -> list[tuple[str, bool, str]]:
    """Evaluate expectations; returns (what, passed, detail)."""
    fired = [r for r in results if r["rule"]]
    report = []
    for exp in expected:
        hits = [r for r in fired if r["rule"]["id"] == str(exp["rule"])]
        if "absent_for_srcip" in exp:
            bad = [h for h in hits if h["fields"].get("srcip") == exp["absent_for_srcip"]]
            report.append((exp["what"], not bad, f"rule {exp['rule']} on {exp['absent_for_srcip']}: {len(bad)}"))
            continue
        ok = any(int(h["rule"]["level"]) >= exp["min_level"] for h in hits)
        detail = f"rule {exp['rule']} fired {len(hits)}x" + (f", level {hits[0]['rule']['level']}" if hits else "")
        report.append((exp["what"], ok, detail))
    return report


def main(container: str, events_file: str, expected_file: str, out_dir: str) -> int:
    events = [e for e in pathlib.Path(events_file).read_text(encoding="utf-8").splitlines() if e.strip()]
    results = parse(run_logtest(container, events), events)
    report = check(results, yaml.safe_load(pathlib.Path(expected_file).read_text(encoding="utf-8")))

    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    alerts = [
        {"rule": r["rule"], "decoder": r["decoder"], "data": r["fields"], "full_log": r["event"]}
        for r in results if r["rule"] and int(r["rule"]["level"]) >= 3
    ]
    (out / "wazuh-alerts.json").write_text(json.dumps(alerts, indent=2), encoding="utf-8")

    lines = ["# Detection report", "", f"Events replayed: **{len(events)}** · alerts (level ≥ 3): **{len(alerts)}**", "",
             "| Expected detection | Result | Detail |", "|---|---|---|"]
    lines += [f"| {w} | {'✅ PASS' if ok else '❌ FAIL'} | {d} |" for w, ok, d in report]
    lines += ["", "## Alerts by rule", "", "| Rule | Level | Count | Description (first) |", "|---|---|---|---|"]
    by_rule: dict[str, list] = {}
    for a in alerts:
        by_rule.setdefault(a["rule"]["id"], []).append(a)
    for rid, items in sorted(by_rule.items(), key=lambda kv: -int(kv[1][0]["rule"]["level"])):
        desc = items[0]["rule"]["description"].replace("|", "\\|")
        lines.append(f"| {rid} | {items[0]['rule']['level']} | {len(items)} | {desc} |")
    (out / "detection-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if all(ok for _, ok, _ in report) else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:5]))
