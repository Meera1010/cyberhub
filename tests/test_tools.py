from app.utils.security_tools import compute_sha256, encode_base64, decode_base64, calculate_subnet
from app.utils.sast_engine import SASTEngine

def test_hash_calculation():
    h = compute_sha256("CyberHub")
    assert isinstance(h, str)
    assert len(h) == 64

def test_base64_encoding():
    encoded = encode_base64("CyberHub2026")
    decoded = decode_base64(encoded)
    assert decoded == "CyberHub2026"

def test_subnet_calculator():
    res = calculate_subnet("192.168.1.1", 24)
    assert res["network_address"] == "192.168.1.0"
    assert res["broadcast_address"] == "192.168.1.255"
    assert res["usable_hosts"] == 254

def test_sast_engine_vulnerability_detect():
    vulnerable_code = 'cursor.execute(f"SELECT * FROM users WHERE name = \'{user_input}\'")'
    scan = SASTEngine.scan_code(vulnerable_code, "python")
    assert scan["findings_count"] > 0
    assert scan["findings"][0]["rule_id"] == "PY-SEC-001"
