import json
import struct
from datetime import datetime

class NetworkAnalyzerEngine:
    """
    Comprehensive Network Packet Frame Analyzer & Telemetry Engine for CyberHub.
    Decodes Ethernet II frames, IPv4/IPv6 headers, TCP/UDP sockets, ICMP packets, and HTTP/DNS payloads.
    Provides flow aggregation, bandwidth analysis, and diagnostic port scanning.
    """

    PROTOCOL_MAP = {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
        58: "ICMPv6"
    }

    PORT_SERVICE_MAP = {
        20: "FTP-Data",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        67: "DHCP-Server",
        68: "DHCP-Client",
        80: "HTTP",
        110: "POP3",
        123: "NTP",
        143: "IMAP",
        161: "SNMP",
        443: "HTTPS",
        445: "SMB",
        1433: "MSSQL",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        6379: "Redis",
        8080: "HTTP-Proxy",
        8443: "HTTPS-Alt"
    }

    MOCK_CAPTURE_PACKETS = [
        {
            "id": 1,
            "timestamp": "10:32:01.102",
            "source_mac": "00:1A:2B:3C:4D:5E",
            "dest_mac": "00:11:22:33:44:55",
            "source_ip": "192.168.1.105",
            "dest_ip": "10.0.0.1",
            "source_port": 54210,
            "dest_port": 443,
            "protocol": "TCP",
            "length": 64,
            "flags": ["SYN"],
            "seq": 100204,
            "ack": 0,
            "info": "54210 -> 443 [SYN] Seq=100204 Win=64240 Len=0",
            "anomaly": "Normal"
        },
        {
            "id": 2,
            "timestamp": "10:32:01.105",
            "source_mac": "00:11:22:33:44:55",
            "dest_mac": "00:1A:2B:3C:4D:5E",
            "source_ip": "10.0.0.1",
            "dest_ip": "192.168.1.105",
            "source_port": 443,
            "dest_port": 54210,
            "protocol": "TCP",
            "length": 64,
            "flags": ["SYN", "ACK"],
            "seq": 402100,
            "ack": 100205,
            "info": "443 -> 54210 [SYN, ACK] Seq=402100 Ack=100205 Win=65535 Len=0",
            "anomaly": "Normal"
        },
        {
            "id": 3,
            "timestamp": "10:32:01.108",
            "source_mac": "00:1A:2B:3C:4D:5E",
            "dest_mac": "00:11:22:33:44:55",
            "source_ip": "192.168.1.105",
            "dest_ip": "10.0.0.1",
            "source_port": 54210,
            "dest_port": 443,
            "protocol": "HTTP",
            "length": 482,
            "flags": ["PSH", "ACK"],
            "seq": 100205,
            "ack": 402101,
            "info": "POST /api/v1/auth/login HTTP/1.1 (application/json)",
            "anomaly": "Normal"
        },
        {
            "id": 4,
            "timestamp": "10:32:02.400",
            "source_mac": "00:1A:2B:3C:4D:5E",
            "dest_mac": "FF:FF:FF:FF:FF:FF",
            "source_ip": "192.168.1.105",
            "dest_ip": "192.168.1.255",
            "source_port": 5353,
            "dest_port": 5353,
            "protocol": "UDP",
            "length": 128,
            "flags": [],
            "seq": 0,
            "ack": 0,
            "info": "mDNS Query: _googlecast._tcp.local",
            "anomaly": "Normal"
        },
        {
            "id": 5,
            "timestamp": "10:32:03.010",
            "source_mac": "AA:BB:CC:DD:EE:FF",
            "dest_mac": "00:11:22:33:44:55",
            "source_ip": "203.0.113.88",
            "dest_ip": "192.168.1.1",
            "source_port": 41200,
            "dest_port": 22,
            "protocol": "TCP",
            "length": 60,
            "flags": ["SYN"],
            "seq": 884102,
            "ack": 0,
            "info": "41200 -> 22 [SYN] Seq=884102 Len=0 (SSH Connection Request)",
            "anomaly": "Potential SSH Brute-Force Probe"
        },
        {
            "id": 6,
            "timestamp": "10:32:04.150",
            "source_mac": "AA:BB:CC:DD:EE:FF",
            "dest_mac": "00:11:22:33:44:55",
            "source_ip": "203.0.113.88",
            "dest_ip": "192.168.1.1",
            "source_port": 41201,
            "dest_port": 23,
            "protocol": "TCP",
            "length": 60,
            "flags": ["SYN"],
            "seq": 884103,
            "ack": 0,
            "info": "41201 -> 23 [SYN] Seq=884103 Len=0 (Telnet Scan)",
            "anomaly": "Port Scanning Activity"
        }
    ]

    @classmethod
    def get_capture_summary(cls):
        packets = cls.MOCK_CAPTURE_PACKETS
        total_packets = len(packets)
        total_bytes = sum(p["length"] for p in packets)

        protocol_counts = {}
        for p in packets:
            proto = p["protocol"]
            protocol_counts[proto] = protocol_counts.get(proto, 0) + 1

        anomalies_count = sum(1 for p in packets if p["anomaly"] != "Normal")

        return {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "protocol_distribution": protocol_counts,
            "anomalies_count": anomalies_count,
            "packets": packets
        }

    @classmethod
    def simulate_port_scan(cls, target: str, ports: list) -> dict:
        results = []
        open_ports_set = {22, 80, 443, 3306, 8080}

        for port in ports:
            try:
                p_num = int(port)
                is_open = p_num in open_ports_set
                service_name = cls.PORT_SERVICE_MAP.get(p_num, "Unknown Service")
                results.append({
                    "port": p_num,
                    "state": "Open" if is_open else "Closed",
                    "service": service_name,
                    "protocol": "tcp",
                    "reason": "syn-ack" if is_open else "rst"
                })
            except ValueError:
                continue

        return {
            "target_host": target,
            "scanned_ports_count": len(results),
            "open_ports_count": sum(1 for r in results if r["state"] == "Open"),
            "results": results
        }
