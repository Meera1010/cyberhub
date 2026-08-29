from flask import Blueprint, request, jsonify, Response
from app import db
from app.models.learning import Certificate, Course
from app.utils.auth_helpers import token_required
from app.utils.certificate_generator import CertificateGenerator

certificates_bp = Blueprint("certificates", __name__)

@certificates_bp.route("/", methods=["GET"])
@token_required
def get_user_certificates(current_user):
    certs = Certificate.query.filter_by(user_id=current_user.id).all()
    results = []
    for c in certs:
        course = Course.query.get(c.course_id)
        results.append({
            "id": c.id,
            "certificate_code": c.certificate_code,
            "course_title": course.title if course else "Security Course",
            "issued_at": c.issued_at.isoformat() if c.issued_at else None,
            "verification_hash": c.verification_hash
        })
    return jsonify({"status": "success", "certificates": results})

@certificates_bp.route("/<string:code>/render", methods=["GET"])
def render_certificate(code):
    cert = Certificate.query.filter_by(certificate_code=code.upper()).first_or_404()
    user_name = cert.user.profile.full_name if (cert.user and cert.user.profile) else "CyberHub Scholar"
    course = Course.query.get(cert.course_id)
    course_title = course.title if course else "Cybersecurity Curriculum"
    issue_date = cert.issued_at.strftime("%B %d, %Y") if cert.issued_at else "August 2026"

    svg_content = CertificateGenerator.render_svg_certificate(
        user_name=user_name,
        course_title=course_title,
        cert_code=cert.certificate_code,
        issue_date=issue_date
    )

    return Response(svg_content, mimetype="image/svg+xml")

@certificates_bp.route("/verify", methods=["POST"])
def verify_certificate():
    data = request.get_json() or {}
    code = data.get("code", "").strip().upper()

    cert = Certificate.query.filter_by(certificate_code=code).first()
    if not cert:
        return jsonify({"status": "error", "message": "Certificate verification code not found", "is_valid": False}), 404

    course = Course.query.get(cert.course_id)
    return jsonify({
        "status": "success",
        "is_valid": True,
        "recipient": cert.user.username,
        "course_title": course.title if course else "Cybersecurity Course",
        "issued_at": cert.issued_at.isoformat() if cert.issued_at else None,
        "verification_hash": cert.verification_hash
    })
