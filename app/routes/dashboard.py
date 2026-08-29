from flask import Blueprint, jsonify
from app.models.user import User
from app.models.learning import Course, Certificate
from app.models.ctf import CTFChallenge, CTFSubmission
from app.models.labs import LabEnvironment, LabSession
from app.models.soc import SecurityAlert, IncidentTicket, SIEMLog
from app.utils.auth_helpers import token_required

dashboard_bp = Blueprint("dashboard", __name__)

@dashboard_bp.route("/stats", methods=["GET"])
@token_required
def get_dashboard_stats(current_user):
    total_users = User.query.count()
    total_courses = Course.query.count()
    total_ctfs = CTFChallenge.query.count()
    total_labs = LabEnvironment.query.count()
    active_alerts = SecurityAlert.query.filter(SecurityAlert.status.in_(["New", "Investigating"])).count()
    open_incidents = IncidentTicket.query.filter(IncidentTicket.status.in_(["Open", "Assigned", "Investigating"])).count()

    # User specific statistics
    user_ctf_solves = CTFSubmission.query.filter_by(user_id=current_user.id, is_correct=True).count()
    user_certs = Certificate.query.filter_by(user_id=current_user.id).count()
    user_labs_done = LabSession.query.filter_by(user_id=current_user.id, status="Completed").count()

    recent_alerts = [a.to_dict() for a in SecurityAlert.query.order_by(SecurityAlert.created_at.desc()).limit(5).all()]
    recent_logs = [l.to_dict() for l in SIEMLog.query.order_by(SIEMLog.timestamp.desc()).limit(5).all()]

    return jsonify({
        "status": "success",
        "global_metrics": {
            "total_users": total_users,
            "total_courses": total_courses,
            "total_ctfs": total_ctfs,
            "total_labs": total_labs,
            "active_alerts": active_alerts,
            "open_incidents": open_incidents
        },
        "user_metrics": {
            "xp_points": current_user.profile.xp_points if current_user.profile else 0,
            "level": current_user.profile.level if current_user.profile else 1,
            "ctf_solves": user_ctf_solves,
            "certificates_earned": user_certs,
            "labs_completed": user_labs_done
        },
        "recent_alerts": recent_alerts,
        "recent_logs": recent_logs
    })
