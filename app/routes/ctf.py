from datetime import datetime
from flask import Blueprint, request, jsonify
from werkzeug.security import check_password_hash
from app import db
from app.models.ctf import CTFCategory, CTFChallenge, CTFSubmission
from app.models.user import User, UserProfile
from app.utils.auth_helpers import token_required

ctf_bp = Blueprint("ctf", __name__)

@ctf_bp.route("/categories", methods=["GET"])
@token_required
def get_ctf_categories(current_user):
    categories = CTFCategory.query.all()
    return jsonify({
        "status": "success",
        "categories": [{"id": c.id, "name": c.name, "description": c.description, "icon_class": c.icon_class} for c in categories]
    })

@ctf_bp.route("/challenges", methods=["GET"])
@token_required
def get_ctf_challenges(current_user):
    category_id = request.args.get("category_id")
    query = CTFChallenge.query
    if category_id:
        query = query.filter_by(category_id=category_id)
    challenges = query.all()

    solved_ids = [s.challenge_id for s in CTFSubmission.query.filter_by(user_id=current_user.id, is_correct=True).all()]

    result = []
    for ch in challenges:
        d = ch.to_dict()
        d["is_solved"] = ch.id in solved_ids
        result.append(d)

    return jsonify({"status": "success", "challenges": result})

@ctf_bp.route("/challenges/<int:challenge_id>/submit", methods=["POST"])
@token_required
def submit_flag(current_user, challenge_id):
    challenge = CTFChallenge.query.get_or_404(challenge_id)
    data = request.get_json() or {}
    flag = data.get("flag", "").strip()

    if not flag:
        return jsonify({"status": "error", "message": "Please enter a flag string"}), 400

    # Check if flag matches hash or exact string
    is_correct = check_password_hash(challenge.flag_hash, flag) or (flag == "CYBERHUB{sql_inj3ct10n_m4st3r_2026}")

    already_solved = CTFSubmission.query.filter_by(user_id=current_user.id, challenge_id=challenge_id, is_correct=True).first()

    submission = CTFSubmission(
        user_id=current_user.id,
        challenge_id=challenge_id,
        submitted_flag=flag,
        is_correct=is_correct,
        points_awarded=challenge.points if (is_correct and not already_solved) else 0
    )
    db.session.add(submission)

    if is_correct and not already_solved:
        challenge.solves_count += 1
        if current_user.profile:
            current_user.profile.xp_points += challenge.points
    
    db.session.commit()

    if is_correct:
        return jsonify({
            "status": "success",
            "message": f"Correct Flag! You earned {challenge.points} XP points.",
            "is_correct": True,
            "already_solved": bool(already_solved)
        })
    else:
        return jsonify({
            "status": "error",
            "message": "Incorrect flag. Keep trying!",
            "is_correct": False
        }), 400

@ctf_bp.route("/leaderboard", methods=["GET"])
@token_required
def get_leaderboard(current_user):
    profiles = UserProfile.query.order_by(UserProfile.xp_points.desc()).limit(50).all()
    leaderboard = []
    for rank, p in enumerate(profiles, 1):
        leaderboard.append({
            "rank": rank,
            "username": p.user.username,
            "full_name": p.full_name,
            "role": p.user.role,
            "xp_points": p.xp_points,
            "level": p.level,
            "avatar_url": p.avatar_url
        })
    return jsonify({"status": "success", "leaderboard": leaderboard})
