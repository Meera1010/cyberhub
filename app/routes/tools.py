from flask import Blueprint, request, jsonify
from app.utils.security_tools import SecurityToolsEngine
from app.utils.auth_helpers import token_required

tools_bp = Blueprint("tools", __name__)

@tools_bp.route("/hash", methods=["POST"])
@token_required
def hash_tool(current_user):
    data = request.get_json() or {}
    text = data.get("text", "")
    algo = data.get("algorithm", "sha256").lower()

    result = SecurityToolsEngine.compute_hash(text, algo)

    return jsonify({"status": "success", "input": text, "algorithm": algo, "hash": result})

@tools_bp.route("/encoder", methods=["POST"])
@token_required
def encoder_tool(current_user):
    data = request.get_json() or {}
    text = data.get("text", "")
    operation = data.get("operation", "encode_base64")

    if operation == "encode_base64":
        result = SecurityToolsEngine.encode_base64(text)
    elif operation == "decode_base64":
        result = SecurityToolsEngine.decode_base64(text)
    elif operation == "encode_hex":
        result = SecurityToolsEngine.encode_hex(text)
    elif operation == "decode_hex":
        result = SecurityToolsEngine.decode_hex(text)
    elif operation == "encode_url":
        result = SecurityToolsEngine.encode_url(text)
    elif operation == "decode_url":
        result = SecurityToolsEngine.decode_url(text)
    elif operation == "rot13":
        result = SecurityToolsEngine.rot13(text)
    else:
        result = SecurityToolsEngine.encode_base64(text)

    return jsonify({"status": "success", "input": text, "operation": operation, "output": result})

@tools_bp.route("/subnet", methods=["POST"])
@token_required
def subnet_tool(current_user):
    data = request.get_json() or {}
    ip = data.get("ip", "192.168.1.1").strip()
    mask = int(data.get("mask", 24))

    result = SecurityToolsEngine.calculate_subnet(ip, mask)
    if "error" in result:
        return jsonify({"status": "error", "message": result["error"]}), 400

    return jsonify({"status": "success", "result": result})
