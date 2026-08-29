from datetime import datetime
from flask import Blueprint, request, jsonify
from app import db
from app.models.labs import LabCategory, LabEnvironment, LabTask, LabSession
from app.utils.auth_helpers import token_required

labs_bp = Blueprint("labs", __name__)

@labs_bp.route("/environments", methods=["GET"])
@token_required
def get_labs(current_user):
    labs = LabEnvironment.query.all()
    return jsonify({
        "status": "success",
        "labs": [l.to_dict() for l in labs]
    })

@labs_bp.route("/environments/<int:lab_id>", methods=["GET"])
@token_required
def get_lab_detail(current_user, lab_id):
    lab = LabEnvironment.query.get_or_404(lab_id)
    tasks = [{
        "id": t.id,
        "title": t.title,
        "instructions": t.instructions,
        "points": t.points,
        "order_index": t.order_index
    } for t in lab.tasks]

    session = LabSession.query.filter_by(user_id=current_user.id, lab_id=lab_id, status="Active").first()
    if not session:
        session = LabSession(user_id=current_user.id, lab_id=lab_id, status="Active")
        db.session.add(session)
        db.session.commit()

    return jsonify({
        "status": "success",
        "lab": lab.to_dict(),
        "tasks": tasks,
        "session_id": session.id
    })

@labs_bp.route("/terminal/execute", methods=["POST"])
@token_required
def execute_terminal_cmd(current_user):
    data = request.get_json() or {}
    cmd = data.get("command", "").strip()
    lab_id = data.get("lab_id")

    if not cmd:
        return jsonify({"status": "error", "output": ""})

    # Terminal command emulator logic
    output = ""
    if cmd == "help":
        output = "Available commands: ls, cat, ps, whoami, ifconfig, netstat, grep, clear, exit"
    elif cmd == "whoami":
        output = f"root@{current_user.username}-sandbox:~#"
    elif cmd.startswith("ls"):
        output = "sshd_config  firewall_rules.sh  web_access.log  app.py  secrets.env"
    elif cmd.startswith("cat /etc/ssh/sshd_config"):
        output = "# CyberHub Hardened SSH Config\nPort 22\nPermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes"
    elif cmd.startswith("ifconfig") or cmd.startswith("ip a"):
        output = "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255"
    elif cmd.startswith("ps"):
        output = "  PID TTY          TIME CMD\n    1 ?        00:00:01 systemd\n  412 ?        00:00:00 sshd\n 1024 ?        00:00:02 python3 app.py"
    else:
        output = f"bash: {cmd}: command executed in simulated container environment"

    return jsonify({
        "status": "success",
        "command": cmd,
        "output": output
    })
