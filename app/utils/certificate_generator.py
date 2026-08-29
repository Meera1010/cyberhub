import hashlib
import uuid
from datetime import datetime

class CertificateGenerator:
    @staticmethod
    def generate_certificate_code(user_id: int, course_id: int) -> str:
        unique_str = f"CYBERHUB-{user_id}-{course_id}-{datetime.utcnow().timestamp()}-{uuid.uuid4().hex[:8]}"
        return unique_str.upper()

    @staticmethod
    def generate_verification_hash(cert_code: str, username: str, course_title: str) -> str:
        payload = f"{cert_code}:{username}:{course_title}:CYBERHUB_VERIFY_KEY_2026"
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    @staticmethod
    def render_svg_certificate(user_name: str, course_title: str, cert_code: str, issue_date: str) -> str:
        return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 600" width="100%" height="100%">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0a0f1d"/>
      <stop offset="50%" stop-color="#0d1b2a"/>
      <stop offset="100%" stop-color="#1b263b"/>
    </linearGradient>
    <linearGradient id="goldGrad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#00f2fe"/>
      <stop offset="100%" stop-color="#4facfe"/>
    </linearGradient>
  </defs>

  <rect width="800" height="600" fill="url(#bgGrad)" stroke="#00f2fe" stroke-width="6" rx="12"/>
  <rect x="20" y="20" width="760" height="560" fill="none" stroke="#4facfe" stroke-width="2" stroke-dasharray="8,4" rx="8"/>

  <!-- Brand Title -->
  <text x="400" y="90" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="32" font-weight="bold" fill="url(#goldGrad)" letter-spacing="4">CYBERHUB ACADEMY</text>
  <text x="400" y="125" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="14" fill="#a0aec0" letter-spacing="2">CERTIFICATE OF EXCELLENCE &amp; ACHIEVEMENT</text>

  <!-- Divider Line -->
  <line x1="200" y1="145" x2="600" y2="145" stroke="#00f2fe" stroke-width="2"/>

  <!-- Recipient -->
  <text x="400" y="210" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="16" fill="#cbd5e0">THIS IS PROUDLY PRESENTED TO</text>
  <text x="400" y="265" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="36" font-weight="bold" fill="#ffffff">{user_name}</text>
  <line x1="250" y1="285" x2="550" y2="285" stroke="#4facfe" stroke-width="1"/>

  <!-- Achievement Description -->
  <text x="400" y="330" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="15" fill="#a0aec0">For successfully completing the comprehensive professional security curriculum</text>
  <text x="400" y="375" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="24" font-weight="bold" fill="#00f2fe">{course_title}</text>

  <!-- Footer Information -->
  <text x="150" y="490" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="12" fill="#718096">Date Issued</text>
  <text x="150" y="515" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="14" font-weight="bold" fill="#e2e8f0">{issue_date}</text>
  <line x1="80" y1="525" x2="220" y2="525" stroke="#4a5568" stroke-width="1"/>

  <text x="650" y="490" text-anchor="middle" font-family="'Segoe UI', Roboto, sans-serif" font-size="12" fill="#718096">Verification Code</text>
  <text x="650" y="515" text-anchor="middle" font-family="'Courier New', monospace" font-size="12" font-weight="bold" fill="#00f2fe">{cert_code[:18]}</text>
  <line x1="580" y1="525" x2="720" y2="525" stroke="#4a5568" stroke-width="1"/>

  <!-- Badge Symbol -->
  <circle cx="400" cy="500" r="30" fill="#0d1b2a" stroke="#00f2fe" stroke-width="3"/>
  <path d="M 390 500 L 397 507 L 412 492" fill="none" stroke="#00f2fe" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
</svg>'''
