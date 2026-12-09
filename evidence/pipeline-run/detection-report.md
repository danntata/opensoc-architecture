# Detection report

Events replayed: **46** · alerts (level ≥ 3): **45**

| Expected detection | Result | Detail |
|---|---|---|
| Port scan (Zeek frequency correlation) | ✅ PASS | rule 100105 fired 2x, level 10 |
| Path traversal (Zeek HTTP) | ✅ PASS | rule 100106 fired 1x, level 8 |
| sqlmap user-agent (Zeek HTTP) | ✅ PASS | rule 100107 fired 1x, level 8 |
| C2 domain resolved (Zeek DNS + TI list) | ✅ PASS | rule 100103 fired 1x, level 12 |
| C2 beacon to malicious IP (Zeek conn + TI list) | ✅ PASS | rule 100101 fired 1x, level 10 |
| Curated Suricata signature | ✅ PASS | rule 100110 fired 3x, level 10 |
| Suricata C2 signature escalated | ✅ PASS | rule 100111 fired 2x, level 12 |
| Failed SSH from malicious IP | ✅ PASS | rule 100121 fired 2x, level 8 |
| SUCCESSFUL SSH login from malicious IP | ✅ PASS | rule 100120 fired 1x, level 13 |
| No false positive on internal login | ✅ PASS | rule 100120 on 10.10.0.10: 0 |

## Alerts by rule

| Rule | Level | Count | Description (first) |
|---|---|---|---|
| 100120 | 13 | 1 | SSH: SUCCESSFUL login as alice from known malicious IP 203.0.113.66 |
| 100103 | 12 | 1 | Zeek: 10.10.30.22 resolved known C2 domain update.evil-c2.example |
| 100111 | 12 | 2 | Suricata (OpenSOC): C2 activity - OPENSOC C2 DNS lookup of known DEMO-SPIDER C2 domain [10.10.30.22 -> 10.10.0.53] |
| 100105 | 10 | 2 | Zeek: port scan, 15+ rejected connections from 203.0.113.66 within 60s |
| 100102 | 10 | 2 | Zeek: inbound session from known malicious IP 203.0.113.66 to 10.10.20.15:80 |
| 100101 | 10 | 1 | Zeek: host 10.10.30.22 connected to known malicious IP 203.0.113.66:443 |
| 100110 | 10 | 3 | Suricata (OpenSOC): OPENSOC RECON Possible SYN port scan [203.0.113.66 -> 10.10.20.15] |
| 100106 | 8 | 1 | Zeek: directory traversal in HTTP request from 203.0.113.66: /index.php?page=../../../../etc/passwd |
| 100107 | 8 | 1 | Zeek: offensive tool user-agent from 203.0.113.66: sqlmap/1.8.4#stable (https://sqlmap.org) |
| 100121 | 8 | 2 | SSH: failed login for alice from known malicious IP 203.0.113.66 |
| 100104 | 3 | 28 | Zeek: rejected connection attempt 203.0.113.66 -> 10.10.20.15:21 |
| 5715 | 3 | 1 | sshd: authentication success. |
