# Shuffle workflow: "Wazuh L10+ → MISP → Block → IRIS"

`soar/playbook.py` is the tested reference implementation of this workflow.
In Shuffle, the same logic is built from these nodes:

```mermaid
flowchart LR
    T([Webhook trigger<br/>Wazuh 'shuffle' integration, level ≥ 10]) --> X[Python: extract observables<br/>playbook.observables]
    X --> M[MISP app<br/>attributes/restSearch per IP/domain]
    M --> C{threat_level ∈ High, Medium<br/>and to_ids = true?}
    C -- no --> L[Log + tag alert 'no-intel']
    C -- yes --> F[HTTP app<br/>POST firewall /api/v1/blocklist<br/>ttl 24h]
    F --> I[DFIR-IRIS app<br/>create case + add IoCs]
    I --> N[Email / Teams:<br/>case link to on-call]
```

| Node | Shuffle app / action | Input | Output used next |
|---|---|---|---|
| Trigger | Webhook | Wazuh alert JSON | `$exec` |
| Extract | Shuffle Tools → Execute Python | `$exec.data` | list of external IPs/domains |
| Enrich | MISP → `Search attributes` | each observable | `Event.info`, `threat_level_id`, galaxy tags |
| Decide | Condition | `threat_level_id in [1,2]` | branch |
| Contain | HTTP → POST | IP, reason, TTL | firewall rule ID |
| Case | DFIR-IRIS → `Add case`, `Add IOC` | title, description, IoCs | case ID / URL |
| Notify | Email / Teams | case URL | none |

**Correlation:** Shuffle runs once per alert, so to avoid one case per alert
the IRIS step first searches open cases tagged with the actor IP and appends
to that case if one exists. The reference implementation does the same by
grouping alerts by actor IP.

**Safety rails:**
- Blocks expire after 24 hours, so they can't silently become permanent.
- RFC 1918 addresses are never blocked.
- Only IDS-flagged (`to_ids`) MISP attributes trigger containment.
- Every action is written to the case.
