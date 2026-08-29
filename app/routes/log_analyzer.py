from flask import Blueprint, request, jsonify
from app.utils.log_parser import LogParserEngine
from app.utils.auth_helpers import token_required

log_bp = Blueprint("log_analyzer", __name__)

SAMPLE_LOGS = [
    '192.168.1.10 - - [29/Aug/2026:10:15:32 +0000] "GET /login?user=admin\' OR \'1\'=\'1 HTTP/1.1" 200 4520',
    '192.168.1.12 - - [29/Aug/2026:10:16:01 +0000] "POST /api/v1/auth HTTP/1.1" 401 230',
    '10.0.0.45 - - [29/Aug/2026:10:17:15 +0000] "GET /etc/passwd HTTP/1.1" 404 180',
    '192.168.1.15 - - [29/Aug/2026:10:18:20 +0000] "GET /index.html HTTP/1.1" 200 12500'
]

@log_bp.route("/parse", methods=["POST"])
@token_required
def parse_log(current_user):
    data = request.get_json() or {}
    raw_logs = data.get("logs", "\n".join(SAMPLE_LOGS))
    log_type = data.get("type", "web")

    lines = raw_logs.strip().splitlines()
    parsed_results = []
    anomalies_found = 0

    for line in lines:
        if not line.strip():
            continue
        if log_type == "syslog":
            parsed = LogParserEngine.parse_syslog_line(line)
        else:
            parsed = LogParserEngine.parse_web_log_line(line)

        if parsed:
            if parsed.get("anomaly") != "Normal":
                anomalies_found += 1
            parsed_results.append(parsed)
        else:
            parsed_results.append({"raw": line, "status": "unparsed", "anomaly": "Unknown"})

    return jsonify({
        "status": "success",
        "total_lines": len(lines),
        "anomalies_found": anomalies_found,
        "parsed_logs": parsed_results
    })
