from flask import Blueprint, request, jsonify
from app.utils.security_tools import (
    compute_md5, compute_sha1, compute_sha256, compute_sha512,
    encode_base64, decode_base64, encode_hex, decode_hex, rot13, calculate_subnet
)
from app.utils.auth_helpers import token_required

tools_bp = Blueprint("tools", __name__)

@tools_bp.route("/hash", methods=["POST"])
@token_required
def hash_tool(current_user):
    data = request.get_json() or {}
    text = data.get("text", "")
    algo = data.get("algorithm", "sha256").lower()

    if algo == "md5":
        result = compute_md5(text)
    elif algo == "sha1":
        result = compute_sha1(text)
    elif algo == "sha512":
        result = compute_sha512(text)
    else:
        result = compute_sha256(text)

    return jsonify({"status": "success", "input": text, "algorithm": algo, "hash": result})

@tools_bp.route("/encoder", methods=["POST"])
@token_required
def encoder_tool(current_user):
    data = request.get_json() or {}
    text = data.get("text", "")
    operation = data.get("operation", "encode_base64")

    if operation == "encode_base64":
        result = encode_base64(text)
    elif operation == "decode_base64":
        result = decode_base64(text)
    elif operation == "encode_hex":
        result = encode_hex(text)
    elif operation == "decode_hex":
        result = decode_hex(text)
    elif operation == "rot13":
        result = rot13(text)
    else:
        result = encode_base64(text)

    return jsonify({"status": "success", "input": text, "operation": operation, "output": result})

@tools_bp.route("/subnet", methods=["POST"])
@token_required
def subnet_tool(current_user):
    data = request.get_json() or {}
    ip = data.get("ip", "192.168.1.1").strip()
    mask = int(data.get("mask", 24))

    result = calculate_subnet(ip, mask)
    if "error" in result:
        return jsonify({"status": "error", "message": result["error"]}), 400

    return jsonify({"status": "success", "result": result})
