# Design decisions

### DD-01: Prove the detections, not just the deployment
**Decision:** CI replays a crafted attack through the real Suricata, Zeek and Wazuh engines (`wazuh-logtest`) and fails if any expected detection, or the negative control, changes.
**Why:** A SIEM screenshot shows that a stack ran once. A detection test shows the rules work and keep working. This is detection-as-code: rules are reviewed in pull requests and regression-tested like software.
**Trade-off:** `wazuh-logtest` covers decoding and rule logic, not ingestion (agents, indexer). Those are covered by the full lab deployment.

### DD-02: Zeek via syslog, with a custom decoder
**Decision:** rsyslog tags each Zeek log as `zeek-<type>`. A custom parent decoder claims those program names, and a child decoder hands the JSON payload to Wazuh's JSON plugin.
**Why:** The log type comes from the tag, without the `_path` field. Rules can scope by `<program_name>`. It also avoids competing with Wazuh's built-in `json` decoder, which would otherwise claim the events.

### DD-03: Rules are explicit, not order-dependent
**Decision:** Sibling rules carry mutually exclusive conditions. For example, "inbound session from malicious IP" requires an established `conn_state`.
**Why:** During development the scan packets matched the threat-intel rule instead of the scan building block, because Wazuh's sibling evaluation order isn't something to rely on. Explicit conditions make the tree deterministic.

### DD-04: Two layers of threat intel
**Decision:** CDB lists (`malicious-ips`, `malicious-domains`) do fast inline matching in the rules, and a MISP lookup enriches alerts and drives the SOAR decision.
**Why:** CDB lookups are O(1) in-memory and need no network call per event. MISP adds context (actor, campaign, confidence) and is the source of truth. A daily export from MISP refreshes the CDB lists.

### DD-05: Severity model that drives automation
**Decision:** Level 3 = context, 8 = suspicious, 10 = confirmed indicator (SOAR trigger), 12+ = compromise likely (critical case).
**Why:** The automation threshold has to be a deliberate, documented level. Building blocks (level 3) stay searchable without paging anyone.

### DD-06: SOAR logic as tested code, dry-run by default
**Decision:** The playbook is a Python reference implementation with live and dry-run back ends. Shuffle hosts the same steps in production.
**Why:** Visual workflows are hard to unit-test. Here the decisions are pinned by tests: don't block internal IPs, correlate per actor, ignore below threshold, attach the C2 domain. Dry-run records the exact firewall and IRIS payloads as evidence without touching anything.
**Safety:** Blocks have a 24-hour TTL, private ranges are never blocked, and only `to_ids` intel with High/Medium threat level triggers containment.

### DD-07: Fictional, non-routable indicators only
**Decision:** The attacker uses RFC 5737 documentation ranges and the reserved `.example` TLD, and the threat actor "DEMO-SPIDER" is invented.
**Why:** It's safe to publish, can't hit real infrastructure, and avoids implying attribution to a real group.
