from functools import wraps
from flask import request, jsonify, current_app
import jwt
from app.models.user import User

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if "Authorization" in request.headers:
            auth_header = request.headers["Authorization"]
            if auth_header.startswith("Bearer "):
                token = auth_header.split(" ")[1]

        if not token:
            token = request.cookies.get("access_token")

        if not token:
            return jsonify({"status": "error", "message": "Authentication token missing"}), 401

        try:
            payload = jwt.decode(token, current_app.config["JWT_SECRET_KEY"], algorithms=["HS256"])
            current_user = User.query.get(payload["sub"])
            if not current_user or not current_user.is_active:
                return jsonify({"status": "error", "message": "User account inactive or invalid"}), 401
        except jwt.ExpiredSignatureError:
            return jsonify({"status": "error", "message": "Session expired, please log in again"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"status": "error", "message": "Invalid authentication token"}), 401

        return f(current_user, *args, **kwargs)
    return decorated


def role_required(allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated(current_user, *args, **kwargs):
            if current_user.role not in allowed_roles and current_user.role != "Admin":
                return jsonify({
                    "status": "error",
                    "message": f"Access denied. Requires one of roles: {', '.join(allowed_roles)}"
                }), 403
            return f(current_user, *args, **kwargs)
        return decorated
    return decorator
