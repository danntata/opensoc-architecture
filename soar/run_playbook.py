"""Run the playbook over alerts produced by the pipeline (dry-run by default).

usage: python -m soar.run_playbook ALERTS_JSON OUT_DIR
Live mode: set MISP_URL/MISP_KEY, FIREWALL_URL/FIREWALL_TOKEN, IRIS_URL/IRIS_KEY.
"""
import json
import os
import pathlib
import sys

from soar import playbook
from soar.actions import DryRunCaseManager, DryRunFirewall, HttpFirewall, IrisClient
from soar.misp import FileMisp, MispClient

ROOT = pathlib.Path(__file__).resolve().parents[1]


def main(alerts_file: str, out_dir: str) -> int:
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    alerts = json.loads(pathlib.Path(alerts_file).read_text(encoding="utf-8"))

    misp = (MispClient(os.environ["MISP_URL"], os.environ["MISP_KEY"]) if os.environ.get("MISP_URL")
            else FileMisp(ROOT / "misp" / "demo-spider-event.json"))
    blocklist = out / "firewall-blocklist.txt"
    blocklist.unlink(missing_ok=True)
    fw = (HttpFirewall(os.environ["FIREWALL_URL"], os.environ["FIREWALL_TOKEN"])
          if os.environ.get("FIREWALL_URL") else DryRunFirewall(blocklist))
    cm = (IrisClient(os.environ["IRIS_URL"], os.environ["IRIS_KEY"]) if os.environ.get("IRIS_URL")
          else DryRunCaseManager())

    res = playbook.run(alerts, misp, fw, cm)
    if isinstance(cm, DryRunCaseManager):
        cm.dump(out / "iris-cases.json")
    summary = {"alerts_in": len(alerts), "triaged_level_10_plus": res.triaged,
               "below_threshold": res.ignored_below_threshold, "no_intel_match": res.no_intel_match,
               "ips_blocked": [b["ip"] for b in res.blocked], "cases_opened": len(res.cases)}
    (out / "soar-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    for c in res.cases:
        print(f"\n=== IRIS case #{c['case_id']}: {c['case_name']}\n{c['case_description']}")
    return 0 if res.cases else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
