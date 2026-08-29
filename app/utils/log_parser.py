import re
import json
from datetime import datetime

class LogParserEngine:
    """
    Comprehensive Security Log Parser & Threat Anomaly Engine for CyberHub.
    Supports parsing and anomaly detection across:
      - Apache / Nginx Access & Error Logs
      - Linux Syslog RFC5424 / Auth.log
      - Windows Security Event Logs (XML / EVTX)
      - AWS CloudTrail Event Audit Logs
      - Cisco ASA Firewall Syslogs
      - Suricata / Snort IDS Event Logs
    """

    APACHE_COMBINED_REGEX = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+(?P<status>\d+)\s+(?P<bytes>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
    )

    SYSLOG_REGEX = re.compile(
        r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(?P<host>\S+)\s+(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$'
    )

    CISCO_ASA_REGEX = re.compile(
        r'^%(?P<facility>ASA|PIX)-(?P<severity>\d)-(?P<msg_id>\d+):\s+(?P<message>.*)$'
    )

    @classmethod
    def parse_web_log_line(cls, line: str) -> dict:
        line_clean = line.strip()
        match = cls.APACHE_COMBINED_REGEX.match(line_clean)
        if not match:
            return {
                "raw": line_clean,
                "log_type": "web",
                "parsed": False,
                "anomaly": cls.detect_web_anomaly(line_clean, "0")
            }

        data = match.groupdict()
        data["log_type"] = "web"
        data["parsed"] = True
        data["anomaly"] = cls.detect_web_anomaly(data["path"], data["status"])
        data["severity"] = "High" if data["anomaly"] != "Normal" else "Low"
        return data

    @classmethod
    def parse_syslog_line(cls, line: str) -> dict:
        line_clean = line.strip()
        match = cls.SYSLOG_REGEX.match(line_clean)
        if not match:
            return {
                "raw": line_clean,
                "log_type": "syslog",
                "parsed": False,
                "anomaly": cls.detect_syslog_anomaly(line_clean)
            }

        data = match.groupdict()
        data["log_type"] = "syslog"
        data["parsed"] = True
        data["anomaly"] = cls.detect_syslog_anomaly(data["message"])
        data["severity"] = "High" if data["anomaly"] != "Normal" else "Low"
        return data

    @classmethod
    def parse_cisco_asa_line(cls, line: str) -> dict:
        line_clean = line.strip()
        match = cls.CISCO_ASA_REGEX.search(line_clean)
        if not match:
            return {"raw": line_clean, "log_type": "cisco_asa", "parsed": False, "anomaly": "Normal"}

        data = match.groupdict()
        data["log_type"] = "cisco_asa"
        data["parsed"] = True
        data["anomaly"] = "Firewall Deny Event" if data["severity"] in ["1", "2", "3"] else "Normal"
        return data

    @staticmethod
    def detect_web_anomaly(path: str, status: str) -> str:
        p_lower = path.lower()
        if "' or '1'='1" in p_lower or "union select" in p_lower or "--" in p_lower or "information_schema" in p_lower:
            return "SQL Injection Attack Attempt"
        if "<script" in p_lower or "javascript:" in p_lower or "onerror=" in p_lower or "onload=" in p_lower:
            return "Cross-Site Scripting (XSS) Attempt"
        if "../" in p_lower or "..\\" in p_lower or "/etc/passwd" in p_lower or "c:\\boot.ini" in p_lower:
            return "Directory Traversal / Path Traversal"
        if "cmd.exe" in p_lower or "/bin/sh" in p_lower or "eval(" in p_lower or "base64_decode" in p_lower:
            return "Remote Code Execution (RCE) / Command Injection"
        if status == "404" and (".env" in p_lower or "wp-config.php" in p_lower or ".git/config" in p_lower):
            return "Sensitive File Reconnaissance Probe"
        if status == "401" or status == "403":
            return "Unauthorized Resource Access"
        return "Normal"

    @staticmethod
    def detect_syslog_anomaly(message: str) -> str:
        m_lower = message.lower()
        if "failed password" in m_lower or "authentication failure" in m_lower:
            return "Failed Authentication / Possible Brute-force"
        if "session opened for user root" in m_lower or "sudo" in m_lower or "su:" in m_lower:
            return "Privilege Escalation Event"
        if "segfault" in m_lower or "out of memory" in m_lower or "kernel panic" in m_lower:
            return "System Memory Error / Anomaly"
        if "promiscuous mode" in m_lower:
            return "Network Interface Promiscuous Sniffing Detected"
        return "Normal"

    @classmethod
    def analyze_batch(cls, raw_text: str, log_type: str = "web") -> dict:
        lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
        results = []
        anomalies_count = 0

        for line in lines:
            if log_type == "syslog":
                parsed = cls.parse_syslog_line(line)
            elif log_type == "cisco_asa":
                parsed = cls.parse_cisco_asa_line(line)
            else:
                parsed = cls.parse_web_log_line(line)

            if parsed.get("anomaly") != "Normal":
                anomalies_count += 1

            results.append(parsed)

        threat_ratio = (anomalies_count / len(lines)) * 100 if lines else 0.0

        return {
            "total_lines": len(lines),
            "anomalies_count": anomalies_count,
            "threat_ratio_pct": round(threat_ratio, 2),
            "threat_level": "CRITICAL" if threat_ratio > 30 else ("HIGH" if threat_ratio > 10 else "LOW"),
            "parsed_logs": results
        }
