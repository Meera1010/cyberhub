from flask import Blueprint, request, jsonify
from app import db
from app.models.user import User, UserProfile
from app.models.tools import AuditLog
from app.utils.auth_helpers import token_required, role_required

admin_bp = Blueprint("admin", __name__)

@admin_bp.route("/users", methods=["GET"])
@token_required
@role_required(["Admin"])
def get_users(current_user):
    users = User.query.all()
    return jsonify({
        "status": "success",
        "users": [u.to_dict() for u in users]
    })

@admin_bp.route("/users/<int:user_id>/role", methods=["PUT"])
@token_required
@role_required(["Admin"])
def update_user_role(current_user, user_id):
    user = User.query.get_or_404(user_id)
    data = request.get_json() or {}
    new_role = data.get("role")

    if new_role not in ["Student", "Instructor", "Analyst", "Admin"]:
        return jsonify({"status": "error", "message": "Invalid role specified"}), 400

    old_role = user.role
    user.role = new_role

    audit = AuditLog(
        user_id=current_user.id,
        username=current_user.username,
        action="UPDATE_USER_ROLE",
        details=f"Updated user {user.username} role from {old_role} to {new_role}"
    )
    db.session.add(audit)
    db.session.commit()

    return jsonify({
        "status": "success",
        "message": f"User role updated to {new_role}",
        "user": user.to_dict()
    })

@admin_bp.route("/audit-logs", methods=["GET"])
@token_required
@role_required(["Admin", "Analyst"])
def get_audit_logs(current_user):
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(100).all()
    return jsonify({
        "status": "success",
        "logs": [l.to_dict() for l in logs]
    })
