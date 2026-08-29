from datetime import datetime
from app import db

class SIEMLog(db.Model):
    __tablename__ = "siem_logs"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    source_ip = db.Column(db.String(45), nullable=False, index=True)
    destination_ip = db.Column(db.String(45), nullable=False)
    source_port = db.Column(db.Integer, nullable=True)
    destination_port = db.Column(db.Integer, nullable=True)
    protocol = db.Column(db.String(20), default="TCP")
    log_level = db.Column(db.String(20), default="INFO") # INFO, WARNING, ERROR, CRITICAL
    log_source = db.Column(db.String(50), default="Firewall") # Firewall, WebServer, AuthService, IDS
    raw_message = db.Column(db.Text, nullable=False)
    signature_matched = db.Column(db.String(100), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "log_level": self.log_level,
            "log_source": self.log_source,
            "raw_message": self.raw_message,
            "signature_matched": self.signature_matched
        }


class SecurityAlert(db.Model):
    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True) # Low, Medium, High, Critical
    category = db.Column(db.String(50), nullable=False) # BruteForce, SQLInjection, PortScan, Anomaly, Malware
    status = db.Column(db.String(20), default="New", index=True) # New, Investigating, Resolved, FalsePositive
    affected_asset = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "category": self.category,
            "status": self.status,
            "affected_asset": self.affected_asset,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }


class IncidentTicket(db.Model):
    __tablename__ = "incident_tickets"

    id = db.Column(db.Integer, primary_key=True)
    ticket_number = db.Column(db.String(32), unique=True, nullable=False)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=False)
    priority = db.Column(db.String(20), default="Medium") # Low, Medium, High, Critical
    status = db.Column(db.String(20), default="Open") # Open, Assigned, Investigating, Mitigated, Closed
    assigned_to_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    assigned_to = db.relationship("User", foreign_keys=[assigned_to_id])
    created_by = db.relationship("User", foreign_keys=[created_by_id])

    def to_dict(self):
        return {
            "id": self.id,
            "ticket_number": self.ticket_number,
            "title": self.title,
            "description": self.description,
            "priority": self.priority,
            "status": self.status,
            "assigned_to": self.assigned_to.username if self.assigned_to else "Unassigned",
            "created_by": self.created_by.username if self.created_by else "System",
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None
        }


class ThreatIOC(db.Model):
    __tablename__ = "threat_iocs"

    id = db.Column(db.Integer, primary_key=True)
    indicator_value = db.Column(db.String(255), unique=True, nullable=False, index=True) # IP, Hash, Domain, URL
    indicator_type = db.Column(db.String(20), nullable=False) # IP, MD5, SHA256, Domain, URL
    threat_actor = db.Column(db.String(100), default="Unknown")
    confidence_score = db.Column(db.Integer, default=75) # 0-100
    description = db.Column(db.Text, nullable=True)
    cve_reference = db.Column(db.String(50), nullable=True)
    added_at = db.Column(db.DateTime, default=datetime.utcnow)
