from flask import Blueprint, request, jsonify
from app.utils.auth_helpers import token_required

network_bp = Blueprint("network", __name__)

MOCK_PACKETS = [
    {"id": 1, "time": "10:32:01", "source": "192.168.1.10", "destination": "10.0.0.5", "protocol": "TCP", "length": 64, "info": "443 -> 52104 [ACK] Seq=1 Ack=1 Win=502"},
    {"id": 2, "time": "10:32:02", "source": "10.0.0.5", "destination": "192.168.1.10", "protocol": "HTTP", "length": 420, "info": "GET /api/v1/auth HTTP/1.1"},
    {"id": 3, "time": "10:32:03", "source": "192.168.1.50", "destination": "192.168.1.255", "protocol": "UDP", "length": 128, "info": "Source port: 5353 Destination port: 5353 (mDNS)"},
    {"id": 4, "time": "10:32:04", "source": "203.0.113.45", "destination": "192.168.1.1", "protocol": "ICMP", "length": 84, "info": "Echo (ping) request id=0x0001 seq=1"},
    {"id": 5, "time": "10:32:05", "source": "192.168.1.1", "destination": "203.0.113.45", "protocol": "ICMP", "length": 84, "info": "Echo (ping) reply id=0x0001 seq=1"}
]

@network_bp.route("/packets", methods=["GET"])
@token_required
def get_packet_logs(current_user):
    return jsonify({
        "status": "success",
        "total_packets": len(MOCK_PACKETS),
        "packets": MOCK_PACKETS
    })

@network_bp.route("/port-scan", methods=["POST"])
@token_required
def port_scan_simulator(current_user):
    data = request.get_json() or {}
    target_host = data.get("target", "127.0.0.1").strip()
    ports_to_scan = data.get("ports", [21, 22, 80, 443, 3306, 8080])

    # Safe simulated port scanner
    results = []
    open_ports = [22, 80, 443]
    for p in ports_to_scan:
        state = "Open" if p in open_ports else "Closed"
        service = {21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 3306: "MySQL", 8080: "HTTP-Alt"}.get(p, "Unknown")
        results.append({"port": p, "state": state, "service": service})

    return jsonify({
        "status": "success",
        "target": target_host,
        "results": results
    })
