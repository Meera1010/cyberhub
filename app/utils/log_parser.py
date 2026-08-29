import re
from datetime import datetime

class LogParserEngine:

    APACHE_COMBINED_REGEX = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+(?P<status>\d+)\s+(?P<bytes>\S+)'
    )

    SYSLOG_REGEX = re.compile(
        r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$'
    )

    @classmethod
    def parse_web_log_line(cls, line: str):
        match = cls.APACHE_COMBINED_REGEX.match(line.strip())
        if not match:
            return None
        data = match.groupdict()
        data["anomaly"] = cls.detect_web_anomaly(data["path"], data["status"])
        return data

    @classmethod
    def parse_syslog_line(cls, line: str):
        match = cls.SYSLOG_REGEX.match(line.strip())
        if not match:
            return None
        data = match.groupdict()
        data["anomaly"] = cls.detect_syslog_anomaly(data["message"])
        return data

    @staticmethod
    def detect_web_anomaly(path: str, status: str) -> str:
        path_lower = path.lower()
        if "' or '1'='1" in path_lower or "union select" in path_lower or "--" in path_lower:
            return "SQL Injection Attack Attempt"
        if "<script" in path_lower or "javascript:" in path_lower or "onerror=" in path_lower:
            return "Cross-Site Scripting (XSS) Attempt"
        if "../" in path_lower or "..\\" in path_lower or "/etc/passwd" in path_lower:
            return "Directory Traversal Attempt"
        if status == "404" and ("wp-login" in path_lower or "admin" in path_lower or ".env" in path_lower):
            return "Admin Reconnaissance / Probe"
        return "Normal"

    @staticmethod
    def detect_syslog_anomaly(message: str) -> str:
        msg_lower = message.lower()
        if "failed password" in msg_lower or "authentication failure" in msg_lower:
            return "Failed Authentication / Possible Brute-force"
        if "session opened for user root" in msg_lower or "sudo" in msg_lower:
            return "Privileged Escalation Event"
        if "segfault" in msg_lower or "out of memory" in msg_lower:
            return "System Memory Error / Anomaly"
        return "Normal"
