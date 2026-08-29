from datetime import datetime
from flask import Blueprint, request, jsonify
from app import db
from app.models.soc import SIEMLog, SecurityAlert, IncidentTicket, ThreatIOC
from app.utils.auth_helpers import token_required, role_required

soc_bp = Blueprint("soc", __name__)

@soc_bp.route("/siem-logs", methods=["GET"])
@token_required
def get_siem_logs(current_user):
    limit = int(request.args.get("limit", 50))
    logs = SIEMLog.query.order_by(SIEMLog.timestamp.desc()).limit(limit).all()
    return jsonify({
        "status": "success",
        "logs": [l.to_dict() for l in logs]
    })

@soc_bp.route("/alerts", methods=["GET"])
@token_required
def get_alerts(current_user):
    severity = request.args.get("severity")
    query = SecurityAlert.query
    if severity:
        query = query.filter_by(severity=severity)
    alerts = query.order_by(SecurityAlert.created_at.desc()).all()
    return jsonify({
        "status": "success",
        "alerts": [a.to_dict() for a in alerts]
    })

@soc_bp.route("/incidents", methods=["GET", "POST"])
@token_required
def manage_incidents(current_user):
    if request.method == "GET":
        incidents = IncidentTicket.query.order_by(IncidentTicket.created_at.desc()).all()
        return jsonify({"status": "success", "incidents": [i.to_dict() for i in incidents]})

    # POST: Create new Incident ticket
    data = request.get_json() or {}
    title = data.get("title", "").strip()
    description = data.get("description", "").strip()
    priority = data.get("priority", "Medium")

    if not title or not description:
        return jsonify({"status": "error", "message": "Title and description are required"}), 400

    ticket_num = f"INC-2026-{IncidentTicket.query.count() + 1001}"
    ticket = IncidentTicket(
        ticket_number=ticket_num,
        title=title,
        description=description,
        priority=priority,
        status="Open",
        created_by_id=current_user.id
    )
    db.session.add(ticket)
    db.session.commit()

    return jsonify({"status": "success", "message": "Incident ticket created", "incident": ticket.to_dict()}), 201

@soc_bp.route("/threat-intel", methods=["GET"])
@token_required
def get_threat_intel(current_user):
    query_param = request.args.get("query", "").strip()
    query = ThreatIOC.query
    if query_param:
        query = query.filter(ThreatIOC.indicator_value.contains(query_param))
    iocs = query.all()
    return jsonify({
        "status": "success",
        "iocs": [{
            "id": i.id,
            "indicator_value": i.indicator_value,
            "indicator_type": i.indicator_type,
            "threat_actor": i.threat_actor,
            "confidence_score": i.confidence_score,
            "description": i.description,
            "cve_reference": i.cve_reference
        } for i in iocs]
    })
