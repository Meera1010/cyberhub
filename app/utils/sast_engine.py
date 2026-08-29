import ast
import re

class SASTEngine:
    """Static Application Security Testing Engine for analyzing code snippets safely."""

    RULES = [
        {
            "id": "SAST-001",
            "name": "SQL Injection Risk",
            "severity": "High",
            "pattern": r"(execute|query)\s*\(\s*f[\"'].*\{.*\}|SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*%s",
            "message": "Potential SQL Injection due to raw string interpolation or formatting in database query.",
            "recommendation": "Use parameterized queries or ORM models instead of concatenated string queries."
        },
        {
            "id": "SAST-002",
            "name": "Hardcoded Credentials",
            "severity": "Critical",
            "pattern": r"(password|secret|api_key|token)\s*=\s*['\"][A-Za-z0-9_\-]{8,}['\"]",
            "message": "Hardcoded secret or credential detected in source code.",
            "recommendation": "Store sensitive credentials in environment variables or a secure key vault."
        },
        {
            "id": "SAST-003",
            "name": "Insecure Deserialization / Eval",
            "severity": "Critical",
            "pattern": r"\b(eval|exec|pickle\.loads|yaml\.load)\b",
            "message": "Use of dynamic execution or unsafe deserialization methods.",
            "recommendation": "Avoid using eval/exec. Use safe deserializers like json.loads() or yaml.safe_load()."
        },
        {
            "id": "SAST-004",
            "name": "Weak Cryptography",
            "severity": "Medium",
            "pattern": r"\b(md5|sha1|DES|RC4)\b",
            "message": "Use of cryptographically weak algorithm (MD5/SHA1/DES).",
            "recommendation": "Upgrade to secure modern cryptographic hashing algorithms like SHA-256 or bcrypt."
        },
        {
            "id": "SAST-005",
            "name": "Cross-Site Scripting (XSS) Potential",
            "severity": "High",
            "pattern": r"innerHTML\s*=\s*|document\.write\s*\(|v-html|dangerouslySetInnerHTML",
            "message": "Direct HTML insertion without sanitization may allow XSS payload execution.",
            "recommendation": "Sanitize user input before insertion into the DOM or use textContent/safe bindings."
        }
    ]

    @classmethod
    def scan_code(cls, code: str, language: str = "python"):
        findings = []
        lines = code.splitlines()

        for line_num, line in enumerate(lines, 1):
            for rule in cls.RULES:
                if re.search(rule["pattern"], line, re.IGNORECASE):
                    findings.append({
                        "rule_id": rule["id"],
                        "rule_name": rule["name"],
                        "severity": rule["severity"],
                        "line_number": line_num,
                        "code_snippet": line.strip(),
                        "message": rule["message"],
                        "recommendation": rule["recommendation"]
                    })

        return {
            "total_lines": len(lines),
            "findings_count": len(findings),
            "findings": findings,
            "security_score": max(0, 100 - (len(findings) * 15))
        }
