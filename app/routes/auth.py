from datetime import datetime, timedelta
from flask import Blueprint, request, jsonify, make_response, current_app
import jwt

from app import db
from app.models.user import User, UserProfile, UserSettings
from app.models.tools import AuditLog
from app.utils.auth_helpers import token_required

auth_bp = Blueprint("auth", __name__)

@auth_bp.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    role = data.get("role", "Student").strip()

    if not username or not email or not password:
        return jsonify({"status": "error", "message": "Username, email, and password are required"}), 400

    if len(password) < 8:
        return jsonify({"status": "error", "message": "Password must be at least 8 characters long"}), 400

    if role not in ["Student", "Instructor", "Analyst", "Admin"]:
        role = "Student"

    if User.query.filter_by(username=username).first():
        return jsonify({"status": "error", "message": "Username already exists"}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({"status": "error", "message": "Email address already registered"}), 400

    user = User(username=username, email=email, role=role)
    user.set_password(password)

    profile = UserProfile(user=user, full_name=username.title())
    settings = UserSettings(user=user)

    db.session.add_all([user, profile, settings])
    
    # Audit log entry
    audit = AuditLog(username=username, action="USER_REGISTER", ip_address=request.remote_addr, details=f"Registered role {role}")
    db.session.add(audit)
    db.session.commit()

    return jsonify({
        "status": "success",
        "message": "Registration successful. You can now log in.",
        "user": user.to_dict()
    }), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username_or_email = data.get("username", "").strip()
    password = data.get("password", "")

    if not username_or_email or not password:
        return jsonify({"status": "error", "message": "Please provide username/email and password"}), 400

    user = User.query.filter(
        (User.username == username_or_email) | (User.email == username_or_email.lower())
    ).first()

    if not user or not user.check_password(password):
        audit = AuditLog(username=username_or_email, action="LOGIN_FAILED", ip_address=request.remote_addr, details="Invalid credentials")
        db.session.add(audit)
        db.session.commit()
        return jsonify({"status": "error", "message": "Invalid credentials"}), 401

    if not user.is_active:
        return jsonify({"status": "error", "message": "User account has been deactivated"}), 403

    user.last_login = datetime.utcnow()
    audit = AuditLog(user_id=user.id, username=user.username, action="LOGIN_SUCCESS", ip_address=request.remote_addr)
    db.session.add(audit)
    db.session.commit()

    payload = {
        "sub": user.id,
        "username": user.username,
        "role": user.role,
        "exp": datetime.utcnow() + timedelta(hours=current_app.config["JWT_ACCESS_TOKEN_EXPIRES_HOURS"])
    }
    token = jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")

    resp = make_response(jsonify({
        "status": "success",
        "message": "Login successful",
        "access_token": token,
        "user": user.to_dict()
    }))

    resp.set_cookie("access_token", token, httponly=True, samesite="Lax")
    return resp


@auth_bp.route("/logout", methods=["POST"])
@token_required
def logout(current_user):
    audit = AuditLog(user_id=current_user.id, username=current_user.username, action="USER_LOGOUT", ip_address=request.remote_addr)
    db.session.add(audit)
    db.session.commit()

    resp = make_response(jsonify({"status": "success", "message": "Logged out successfully"}))
    resp.delete_cookie("access_token")
    return resp


@auth_bp.route("/me", methods=["GET"])
@token_required
def get_current_user(current_user):
    return jsonify({
        "status": "success",
        "user": current_user.to_dict()
    })
