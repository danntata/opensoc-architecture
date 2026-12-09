#!/usr/bin/env bash
# Load OpenSOC decoders/rules/CDB lists into a running wazuh-manager container and restart it.
set -euo pipefail
C="${1:-opensoc-wazuh}"
cd "$(dirname "$0")/.."
docker cp wazuh/decoders/. "$C":/var/ossec/etc/decoders/
docker cp wazuh/rules/. "$C":/var/ossec/etc/rules/
docker cp wazuh/lists/. "$C":/var/ossec/etc/lists/
docker exec "$C" bash -c '
  chown -R wazuh:wazuh /var/ossec/etc/decoders /var/ossec/etc/rules /var/ossec/etc/lists
  for l in malicious-ips malicious-domains; do
    grep -q "etc/lists/$l<" /var/ossec/etc/ossec.conf || \
      sed -i "0,/<\/ruleset>/s##  <list>etc/lists/$l</list>\n  </ruleset>#" /var/ossec/etc/ossec.conf
  done
  /var/ossec/bin/wazuh-control restart >/dev/null 2>&1'
# wait until analysisd accepts logtest sessions
for _ in $(seq 1 60); do
  echo "test" | docker exec -i "$C" /var/ossec/bin/wazuh-logtest -q >/dev/null 2>&1 && exit 0
  sleep 2
done
echo "wazuh-logtest not ready" >&2; exit 1
