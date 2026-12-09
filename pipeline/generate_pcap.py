"""Generate a reproducible attack-scenario PCAP for the detection pipeline.

All addresses are documentation/private ranges (RFC 5737 / RFC 1918) and the
'malicious' domain uses the reserved .example TLD, so nothing here points
at real infrastructure.

Kill chain (fictional threat actor "DEMO-SPIDER", C2 = 203.0.113.66):
  1. Recon        - SYN port scan of the web server            (T1046)
  2. Exploit      - path traversal + sqlmap against the web app (T1190)
  3. C2 resolve   - workstation resolves update.evil-c2.example (T1071.004)
  4. C2 beacon    - workstation opens HTTPS to 203.0.113.66     (T1071.001)
"""
import sys

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap

ATTACKER = "203.0.113.66"
WEB = "10.10.20.15"
WORKSTATION = "10.10.30.22"
DNS_SERVER = "10.10.0.53"
C2_DOMAIN = "update.evil-c2.example"
MAC_A, MAC_B = "02:00:00:00:00:01", "02:00:00:00:00:02"

packets = []
t = 1765274400.0  # 2025-12-09T10:00:00Z, fixed for reproducibility


def add(pkt, dt=0.01):
    """Append a packet with a monotonically increasing timestamp."""
    global t
    t += dt
    pkt.time = t
    packets.append(pkt)


def eth(ip_pkt):
    return Ether(src=MAC_A, dst=MAC_B) / ip_pkt


def tcp_session(src, dst, sport, dport, client_payload, server_payload):
    """Full TCP handshake, one request/response, and FIN teardown."""
    c_seq, s_seq = 1000, 5000
    add(eth(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=c_seq)))
    add(eth(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1)))
    add(eth(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq + 1, ack=s_seq + 1)))
    add(eth(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq + 1, ack=s_seq + 1) / Raw(client_payload)))
    c_next = c_seq + 1 + len(client_payload)
    add(eth(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq + 1, ack=c_next) / Raw(server_payload)))
    s_next = s_seq + 1 + len(server_payload)
    add(eth(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="FA", seq=c_next, ack=s_next)))
    add(eth(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="FA", seq=s_next, ack=c_next + 1)))
    add(eth(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=c_next + 1, ack=s_next + 1)))


# 1. Recon: SYN scan of 30 ports, closed ports answer RST
for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
                          1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443,
                          9000, 9200, 11211, 27017]):
    sport = 40000 + i
    add(eth(IP(src=ATTACKER, dst=WEB) / TCP(sport=sport, dport=port, flags="S", seq=100)), 0.02)
    add(eth(IP(src=WEB, dst=ATTACKER) / TCP(sport=port, dport=sport, flags="RA", seq=0, ack=101)), 0.001)

# 2. Exploitation attempts against the web app
http_ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok"
tcp_session(ATTACKER, WEB, 41001, 80,
            b"GET /index.php?page=../../../../etc/passwd HTTP/1.1\r\nHost: shop.internal\r\n"
            b"User-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n", http_ok)
tcp_session(ATTACKER, WEB, 41002, 80,
            b"GET /products.php?id=1%27%20AND%201%3D1--%20 HTTP/1.1\r\nHost: shop.internal\r\n"
            b"User-Agent: sqlmap/1.8.4#stable (https://sqlmap.org)\r\nAccept: */*\r\n\r\n", http_ok)

# 3. C2 domain resolution from the compromised workstation
add(eth(IP(src=WORKSTATION, dst=DNS_SERVER) / UDP(sport=53111, dport=53) /
        DNS(id=0x1337, rd=1, qd=DNSQR(qname=C2_DOMAIN))), 1.0)
add(eth(IP(src=DNS_SERVER, dst=WORKSTATION) / UDP(sport=53, dport=53111) /
        DNS(id=0x1337, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=C2_DOMAIN),
            an=DNSRR(rrname=C2_DOMAIN, ttl=60, rdata=ATTACKER))))

# 4. C2 beacon over 443 (opaque payload standing in for TLS)
tcp_session(WORKSTATION, ATTACKER, 49733, 443, b"\x16\x03\x01" + b"B" * 120, b"\x16\x03\x03" + b"S" * 80)

out = sys.argv[1] if len(sys.argv) > 1 else "attack.pcap"
wrpcap(out, packets)
print(f"wrote {len(packets)} packets to {out}")
