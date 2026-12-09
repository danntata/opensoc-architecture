#!/usr/bin/env bash
# OpenSOC end-to-end detection-to-response pipeline (needs Docker + Python 3.11+).
#
#   attack.pcap -> Suricata (custom rules) + Zeek (JSON) -> syslog shipper
#               -> Wazuh manager (custom decoders/rules/CDB lists, via wazuh-logtest)
#               -> SOAR playbook (MISP lookup -> firewall block -> DFIR-IRIS case)
#
# Every stage asserts its output; the script fails if any expected detection is missing.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd -W 2>/dev/null || pwd)"  # pwd -W: native path on Git Bash/Windows
OUT="${OUT:-$ROOT/evidence/pipeline-run}"
WAZUH_IMAGE="wazuh/wazuh-manager:4.14.11"
SURICATA_IMAGE="jasonish/suricata:8.0.8"
ZEEK_IMAGE="zeek/zeek:8.0.12"
C=opensoc-wazuh
PY="${PYTHON:-python3}"

rm -rf "$OUT" && mkdir -p "$OUT"/{suricata,zeek}
chmod 777 "$OUT" "$OUT"/suricata "$OUT"/zeek

echo "== [0/6] starting Wazuh manager ($WAZUH_IMAGE) in the background"
docker rm -f "$C" >/dev/null 2>&1 || true
docker run -d --name "$C" "$WAZUH_IMAGE" >/dev/null

echo "== [1/6] generating attack scenario PCAP"
"$PY" pipeline/generate_pcap.py "$OUT/attack.pcap"

echo "== [2/6] Suricata with OpenSOC rules"
docker run --rm -v "$ROOT:/work" -v "$OUT:/out" "$SURICATA_IMAGE" \
  -r /out/attack.pcap -S /work/sensors/suricata/local.rules -k none -l /out/suricata >/dev/null 2>&1
"$PY" - "$OUT" <<'PY'
import json, sys, pathlib
out = pathlib.Path(sys.argv[1])
alerts = [json.loads(l) for l in (out / "suricata/eve.json").read_text().splitlines()]
alerts = [a for a in alerts if a.get("event_type") == "alert"]
(out / "suricata-alerts.jsonl").write_text("".join(json.dumps(a, separators=(",", ":")) + "\n" for a in alerts))
sids = sorted({a["alert"]["signature_id"] for a in alerts})
print(f"   {len(alerts)} alerts, SIDs {sids}")
missing = {9000001, 9000002, 9000003, 9000004, 9000005} - set(sids)
sys.exit(f"missing Suricata SIDs {missing}" if missing else 0)
PY

echo "== [3/6] Zeek protocol logs (JSON) -> syslog"
docker run --rm -v "$ROOT:/work" -v "$OUT:/out" -w /out/zeek "$ZEEK_IMAGE" \
  zeek -C -r /out/attack.pcap /work/sensors/zeek/local.zeek
"$PY" pipeline/zeek_to_syslog.py "$OUT/zeek" > "$OUT/zeek.syslog"
echo "   $(wc -l < "$OUT/zeek.syslog") Zeek records"

echo "== [4/6] loading OpenSOC decoders, rules and threat-intel lists into Wazuh"
bash pipeline/wazuh_setup.sh "$C"

echo "== [5/6] replaying all telemetry through Wazuh and asserting detections"
cat "$OUT/zeek.syslog" "$OUT/suricata-alerts.jsonl" samples/auth.log > "$OUT/events.log"
"$PY" pipeline/wazuh_ruletest.py "$C" "$OUT/events.log" pipeline/expected-detections.yml "$OUT"

echo "== [6/6] SOAR playbook (dry-run: MISP from seed file, firewall + IRIS payloads recorded)"
"$PY" -m soar.run_playbook "$OUT/wazuh-alerts.json" "$OUT"

[ "${KEEP_WAZUH:-0}" = "1" ] || docker rm -f "$C" >/dev/null
rm -rf "$OUT/suricata" "$OUT/zeek"/*.log.gz
echo "Pipeline passed. Evidence in $OUT"
