import hashlib
import base64
import urllib.parse
import re

def compute_md5(text: str) -> str:
    return hashlib.md5(text.encode('utf-8')).hexdigest()

def compute_sha1(text: str) -> str:
    return hashlib.sha1(text.encode('utf-8')).hexdigest()

def compute_sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()

def compute_sha512(text: str) -> str:
    return hashlib.sha512(text.encode('utf-8')).hexdigest()

def encode_base64(text: str) -> str:
    return base64.b64encode(text.encode('utf-8')).decode('utf-8')

def decode_base64(encoded_text: str) -> str:
    try:
        return base64.b64decode(encoded_text.encode('utf-8')).decode('utf-8')
    except Exception:
        return "Error: Invalid Base64 string"

def encode_hex(text: str) -> str:
    return text.encode('utf-8').hex()

def decode_hex(hex_text: str) -> str:
    try:
        return bytes.fromhex(hex_text).decode('utf-8')
    except Exception:
        return "Error: Invalid Hex string"

def rot13(text: str) -> str:
    def transform_char(c):
        if 'a' <= c <= 'z':
            return chr((ord(c) - ord('a') + 13) % 26 + ord('a'))
        if 'A' <= c <= 'Z':
            return chr((ord(c) - ord('A') + 13) % 26 + ord('A'))
        return c
    return "".join(transform_char(c) for c in text)

def calculate_subnet(ip: str, mask: int):
    try:
        parts = [int(p) for p in ip.split('.')]
        if len(parts) != 4 or not (0 <= mask <= 32):
            return {"error": "Invalid IP address or CIDR mask"}
        
        ip_int = (parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
        mask_int = (0xFFFFFFFF << (32 - mask)) & 0xFFFFFFFF
        network_int = ip_int & mask_int
        broadcast_int = network_int | (~mask_int & 0xFFFFFFFF)
        
        def int_to_ip(n):
            return f"{(n >> 24) & 0xFF}.{(n >> 16) & 0xFF}.{(n >> 8) & 0xFF}.{n & 0xFF}"

        total_hosts = 2 ** (32 - mask)
        usable_hosts = max(0, total_hosts - 2)

        return {
            "network_address": int_to_ip(network_int),
            "broadcast_address": int_to_ip(broadcast_int),
            "netmask": int_to_ip(mask_int),
            "total_hosts": total_hosts,
            "usable_hosts": usable_hosts,
            "first_usable": int_to_ip(network_int + 1) if usable_hosts > 0 else int_to_ip(network_int),
            "last_usable": int_to_ip(broadcast_int - 1) if usable_hosts > 0 else int_to_ip(broadcast_int)
        }
    except Exception as e:
        return {"error": str(e)}
