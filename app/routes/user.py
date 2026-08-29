from flask import Blueprint, request, jsonify
from app import db
from app.models.user import User, UserProfile
from app.models.tools import AuditLog
from app.utils.auth_helpers import token_required

user_bp = Blueprint("user", __name__)

@user_bp.route("/profile", methods=["GET", "PUT"])
@token_required
def manage_profile(current_user):
    profile = current_user.profile
    if not profile:
        profile = UserProfile(user=current_user)
        db.session.add(profile)
        db.session.commit()

    if request.method == "GET":
        return jsonify({
            "status": "success",
            "profile": {
                "username": current_user.username,
                "email": current_user.email,
                "role": current_user.role,
                "full_name": profile.full_name,
                "bio": profile.bio,
                "avatar_url": profile.avatar_url,
                "organization": profile.organization,
                "xp_points": profile.xp_points,
                "level": profile.level,
                "github_handle": profile.github_handle,
                "linkedin_handle": profile.linkedin_handle
            }
        })

    # PUT: Update Profile
    data = request.get_json() or {}
    profile.full_name = data.get("full_name", profile.full_name)
    profile.bio = data.get("bio", profile.bio)
    profile.organization = data.get("organization", profile.organization)
    profile.github_handle = data.get("github_handle", profile.github_handle)
    profile.linkedin_handle = data.get("linkedin_handle", profile.linkedin_handle)

    audit = AuditLog(user_id=current_user.id, username=current_user.username, action="UPDATE_PROFILE", details="User updated profile metadata")
    db.session.add(audit)
    db.session.commit()

    return jsonify({"status": "success", "message": "Profile updated successfully"})
