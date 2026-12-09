# Deploying the full OpenSOC stack

The CI pipeline proves the detection content with real Suricata, Zeek and
Wazuh engines. A full interactive lab adds the components below. Each is
deployed from its **official** project; this repository supplies the
configuration that wires them together.

| Component | Version tested | Official deployment | OpenSOC config from this repo |
|---|---|---|---|
| Suricata | 8.0.8 | `jasonish/suricata` container / distro package | `sensors/suricata/local.rules` |
| Zeek | 8.0.12 | `zeek/zeek` container / package | `sensors/zeek/local.zeek` + rsyslog imfile tags `zeek-<log>` |
| Wazuh (manager, indexer, dashboard) | 4.14.x | [wazuh-docker `single-node`](https://github.com/wazuh/wazuh-docker) | `wazuh/decoders`, `wazuh/rules`, `wazuh/lists`, `wazuh/ossec.conf.d/opensoc.xml`, `wazuh/integrations/custom-misp.py` |
| MISP | 2.5.x | [misp-docker](https://github.com/MISP/misp-docker) | `misp/demo-spider-event.json`, `misp/demo-spider-galaxy-cluster.json`, `misp/load_seed.py` |
| Shuffle | 2.x | [Shuffle docker-compose](https://github.com/Shuffle/Shuffle) | `soar/SHUFFLE-WORKFLOW.md` (reference logic in `soar/playbook.py`) |
| DFIR-IRIS | 2.4.x | [iris-web](https://github.com/dfir-iris/iris-web) | case payloads in `soar/actions.py` |
| Velociraptor | 0.77.4 | official binary `velociraptor gui` / server config | `velociraptor/artifacts/*.yaml` |
| Grafana | 11.x | `grafana/grafana` + `grafana-opensearch-datasource` plugin | `grafana/provisioning/**`, `grafana/dashboards/opensoc-overview.json` |

**Sizing:** about 16 GB RAM and 4 vCPU for everything on one host. The Wazuh
indexer and MISP are the heaviest parts.

## Wiring checklist

1. **Sensors → Wazuh:** Suricata writes `eve.json`. rsyslog `imfile` tails each Zeek log with `Tag="zeek-conn:"` and so on, writing to `/var/log/zeek/zeek.syslog`. Both are read by the `<localfile>` blocks in `opensoc.xml`.
2. **Detection content:** copy `wazuh/decoders/*`, `wazuh/rules/*` and `wazuh/lists/*` into `/var/ossec/etc/…`, merge `opensoc.xml` into `ossec.conf`, then run `wazuh-control restart`.
3. **MISP:** run `MISP_URL=… MISP_KEY=… python misp/load_seed.py`, import the galaxy cluster, and copy `custom-misp.py` to `/var/ossec/integrations/` (owner `root:wazuh`, mode `750`).
4. **Shuffle:** create the webhook, put its URL in the `shuffle` integration block, and build the workflow from `soar/SHUFFLE-WORKFLOW.md`.
5. **IRIS:** create an API key for a dedicated `soar-bot` user and store it in Shuffle's app authentication, never in the workflow JSON.
6. **Grafana:** set `WAZUH_INDEXER_READONLY_USER` and `WAZUH_INDEXER_READONLY_PASSWORD`, which should be a **read-only** indexer role, then mount `grafana/provisioning` and `grafana/dashboards`.
7. **Velociraptor:** upload `velociraptor/artifacts/*.yaml` (*View Artifacts → Upload*) and start a hunt.

## Running the verified pipeline

```bash
pip install -r requirements.txt
bash scripts/run-pipeline.sh          # ~2 minutes; evidence in evidence/pipeline-run/
```
