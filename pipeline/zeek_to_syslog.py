"""Turn Zeek JSON logs into the syslog lines the sensor's rsyslog imfile would emit.

    Dec  9 10:00:01 nsm-sensor zeek-conn: {"ts": ..., "id.orig_h": ...}

usage: python zeek_to_syslog.py ZEEK_LOG_DIR > zeek.syslog
"""
import json
import pathlib
import sys
from datetime import datetime

LOG_TYPES = ["conn", "dns", "http", "ssl"]


def to_syslog(log_type: str, record: dict, host: str = "nsm-sensor") -> str:
    """Render one Zeek record as an RFC3164 syslog line tagged zeek-<type>."""
    ts = datetime.strptime(record["ts"][:19], "%Y-%m-%dT%H:%M:%S")  # ISO8601, seconds precision
    stamp = ts.strftime("%b %e %H:%M:%S")
    return f"{stamp} {host} zeek-{log_type}: {json.dumps(record, separators=(',', ':'))}"


def main(log_dir: str) -> None:
    lines = []
    for log_type in LOG_TYPES:
        path = pathlib.Path(log_dir) / f"{log_type}.log"
        if path.exists():
            for raw in path.read_text().splitlines():
                rec = json.loads(raw)
                lines.append((rec["ts"], to_syslog(log_type, rec)))
    for _, line in sorted(lines):  # chronological, like a live feed
        print(line)


if __name__ == "__main__":
    main(sys.argv[1])
