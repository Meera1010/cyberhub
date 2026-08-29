from flask import Blueprint, request, jsonify
from app import db
from app.models.tools import CodeExercise
from app.utils.sast_engine import SASTEngine
from app.utils.auth_helpers import token_required

practice_bp = Blueprint("practice", __name__)

@practice_bp.route("/exercises", methods=["GET"])
@token_required
def get_exercises(current_user):
    exercises = CodeExercise.query.all()
    if not exercises:
        # Fallback inline exercise if database is unseeded
        return jsonify({
            "status": "success",
            "exercises": [{
                "id": 1,
                "title": "Fix SQL Injection in Python Flask Query",
                "category": "SQL Injection",
                "language": "python",
                "vulnerable_code": "def get_user(username):\n    query = f\"SELECT * FROM users WHERE name = '{username}'\"\n    return db.execute(query)",
                "solution_code": "def get_user(username):\n    query = \"SELECT * FROM users WHERE name = %s\"\n    return db.execute(query, (username,))"
            }]
        })

    return jsonify({
        "status": "success",
        "exercises": [{
            "id": e.id,
            "title": e.title,
            "category": e.category,
            "language": e.language,
            "vulnerable_code": e.vulnerable_code
        } for e in exercises]
    })

@practice_bp.route("/evaluate", methods=["POST"])
@token_required
def evaluate_code(current_user):
    data = request.get_json() or {}
    submitted_code = data.get("code", "")

    scan = SASTEngine.scan_code(submitted_code, "python")
    is_secure = scan["findings_count"] == 0

    if is_secure and current_user.profile:
        current_user.profile.xp_points += 30
        db.session.commit()

    return jsonify({
        "status": "success",
        "is_secure": is_secure,
        "score": scan["security_score"],
        "findings": scan["findings"],
        "message": "Excellent secure code implementation!" if is_secure else "Vulnerabilities detected. Review SAST findings."
    })
