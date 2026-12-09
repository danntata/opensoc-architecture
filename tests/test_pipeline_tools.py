"""Tests for the log shipper and the logtest output parser."""
import zeek_to_syslog
from wazuh_ruletest import check, parse

SAMPLE = """Starting wazuh-logtest v4.14.11
Type one log per line

**Phase 1: Completed pre-decoding.
\tfull event: 'x'

**Phase 2: Completed decoding.
\tname: 'zeek'
\tid.orig_h: '203.0.113.66'

**Phase 3: Completed filtering (rules).
\tid: '100105'
\tlevel: '10'
\tdescription: 'port scan'
**Alert to be generated.

**Phase 1: Completed pre-decoding.
\tfull event: 'y'

**Phase 2: Completed decoding.
\tname: 'sshd'
\tsrcip: '10.10.0.10'
"""


def test_zeek_record_becomes_tagged_syslog_line():
    line = zeek_to_syslog.to_syslog("dns", {"ts": "2025-12-09T10:00:01.5Z", "query": "a.example"})
    assert line.startswith("Dec  9 10:00:01 nsm-sensor zeek-dns: {")
    assert line.endswith('"query":"a.example"}')


def test_parse_maps_one_result_per_event():
    res = parse(SAMPLE, ["x", "y"])
    assert res[0]["decoder"] == "zeek" and res[0]["rule"]["id"] == "100105"
    assert res[0]["fields"]["id.orig_h"] == "203.0.113.66"
    assert res[1]["rule"] is None and res[1]["fields"]["srcip"] == "10.10.0.10"


def test_check_supports_negative_expectations():
    res = parse(SAMPLE, ["x", "y"])
    report = check(res, [{"rule": 100105, "min_level": 10, "what": "scan"},
                         {"rule": 100120, "absent_for_srcip": "10.10.0.10", "what": "no FP"},
                         {"rule": 999999, "min_level": 1, "what": "missing"}])
    assert [ok for _, ok, _ in report] == [True, True, False]
