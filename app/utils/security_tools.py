import hashlib
import base64
import urllib.parse
import re
import math
import json

class SecurityToolsEngine:
    """
    Comprehensive Security Utilities Engine for CyberHub.
    Contains tools for Cryptography, Encoding/Decoding, Subnet Calculation,
    Password Entropy Analysis, JWT Parsing, and Security Header Auditing.
    """

    # --- CRYPTOGRAPHY HASHER ---
    @staticmethod
    def compute_hash(text: str, algorithm: str = "sha256") -> str:
        text_bytes = text.encode('utf-8')
        algo_lower = algorithm.lower()

        if algo_lower == "md5":
            return hashlib.md5(text_bytes).hexdigest()
        elif algo_lower == "sha1":
            return hashlib.sha1(text_bytes).hexdigest()
        elif algo_lower == "sha224":
            return hashlib.sha224(text_bytes).hexdigest()
        elif algo_lower == "sha256":
            return hashlib.sha256(text_bytes).hexdigest()
        elif algo_lower == "sha384":
            return hashlib.sha384(text_bytes).hexdigest()
        elif algo_lower == "sha512":
            return hashlib.sha512(text_bytes).hexdigest()
        elif algo_lower == "blake2b":
            return hashlib.blake2b(text_bytes).hexdigest()
        elif algo_lower == "blake2s":
            return hashlib.blake2s(text_bytes).hexdigest()
        else:
            return hashlib.sha256(text_bytes).hexdigest()

    # --- ENCODERS & DECODERS ---
    @staticmethod
    def encode_base64(text: str) -> str:
        return base64.b64encode(text.encode('utf-8')).decode('utf-8')

    @staticmethod
    def decode_base64(encoded_text: str) -> str:
        try:
            return base64.b64decode(encoded_text.encode('utf-8')).decode('utf-8')
        except Exception:
            return "Error: Invalid Base64 payload format"

    @staticmethod
    def encode_hex(text: str) -> str:
        return text.encode('utf-8').hex()

    @staticmethod
    def decode_hex(hex_text: str) -> str:
        try:
            return bytes.fromhex(hex_text.strip()).decode('utf-8')
        except Exception:
            return "Error: Invalid Hexadecimal payload"

    @staticmethod
    def encode_url(text: str) -> str:
        return urllib.parse.quote(text)

    @staticmethod
    def decode_url(url_text: str) -> str:
        return urllib.parse.unquote(url_text)

    @staticmethod
    def rot13(text: str) -> str:
        out = []
        for char in text:
            if 'a' <= char <= 'z':
                out.append(chr((ord(char) - ord('a') + 13) % 26 + ord('a')))
            elif 'A' <= char <= 'Z':
                out.append(chr((ord(char) - ord('A') + 13) % 26 + ord('A')))
            else:
                out.append(char)
        return "".join(out)

    # --- SUBNET CALCULATOR ---
    @staticmethod
    def calculate_subnet(ip: str, mask: int) -> dict:
        try:
            parts = [int(p) for p in ip.split('.')]
            if len(parts) != 4 or not (0 <= mask <= 32):
                return {"error": "Invalid IPv4 address or CIDR mask boundary"}

            ip_int = (parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
            mask_int = (0xFFFFFFFF << (32 - mask)) & 0xFFFFFFFF
            network_int = ip_int & mask_int
            broadcast_int = network_int | (~mask_int & 0xFFFFFFFF)

            def int_to_ip(n):
                return f"{(n >> 24) & 0xFF}.{(n >> 16) & 0xFF}.{(n >> 8) & 0xFF}.{n & 0xFF}"

            total_hosts = 2 ** (32 - mask)
            usable_hosts = max(0, total_hosts - 2)

            return {
                "input_ip": ip,
                "cidr_mask": f"/{mask}",
                "netmask": int_to_ip(mask_int),
                "wildcard_mask": int_to_ip(~mask_int & 0xFFFFFFFF),
                "network_address": int_to_ip(network_int),
                "broadcast_address": int_to_ip(broadcast_int),
                "total_hosts": total_hosts,
                "usable_hosts": usable_hosts,
                "first_usable": int_to_ip(network_int + 1) if usable_hosts > 0 else int_to_ip(network_int),
                "last_usable": int_to_ip(broadcast_int - 1) if usable_hosts > 0 else int_to_ip(broadcast_int)
            }
        except Exception as e:
            return {"error": str(e)}

    # --- PASSWORD ENTROPY EVALUATOR ---
    @staticmethod
    def evaluate_password_entropy(password: str) -> dict:
        if not password:
            return {"entropy_bits": 0, "score": "Very Weak", "crack_time": "Instant"}

        pool_size = 0
        if re.search(r'[a-z]', password):
            pool_size += 26
        if re.search(r'[A-Z]', password):
            pool_size += 26
        if re.search(r'[0-9]', password):
            pool_size += 10
        if re.search(r'[^a-zA-Z0-9]', password):
            pool_size += 32

        if pool_size == 0:
            pool_size = 26

        length = len(password)
        entropy = length * math.log2(pool_size)

        if entropy < 30:
            rating = "Very Weak"
            crack_time = "Instant (< 1 second)"
        elif entropy < 50:
            rating = "Weak"
            crack_time = "Few minutes to hours"
        elif entropy < 70:
            rating = "Moderate"
            crack_time = "Several months"
        elif entropy < 90:
            rating = "Strong"
            crack_time = "Centuries"
        else:
            rating = "Very Strong"
            crack_time = "Millions of years"

        return {
            "password_length": length,
            "character_pool_size": pool_size,
            "entropy_bits": round(entropy, 2),
            "rating": rating,
            "estimated_crack_time": crack_time
        }

    # --- JWT DEBUGGER / PARSER ---
    @staticmethod
    def parse_jwt(token: str) -> dict:
        try:
            parts = token.strip().split('.')
            if len(parts) != 3:
                return {"error": "Invalid JWT format. Token must contain 3 dot-separated parts."}

            header_b64 = parts[0] + "=" * (-len(parts[0]) % 4)
            payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)

            header = json.loads(base64.urlsafe_b64decode(header_b64).decode('utf-8'))
            payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode('utf-8'))

            return {
                "header": header,
                "payload": payload,
                "signature_present": len(parts[2]) > 0,
                "alg": header.get("alg", "none"),
                "is_none_alg": header.get("alg", "").lower() == "none"
            }
        except Exception as e:
            return {"error": f"JWT Parse Error: {str(e)}"}
