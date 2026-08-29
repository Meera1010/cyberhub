from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from app import db

class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="Student")  # Student, Instructor, Analyst, Admin
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)

    profile = db.relationship("UserProfile", backref="user", uselist=False, cascade="all, delete-orphan")
    settings = db.relationship("UserSettings", backref="user", uselist=False, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "bio": self.profile.bio if self.profile else "",
            "avatar_url": self.profile.avatar_url if self.profile else "",
            "xp_points": self.profile.xp_points if self.profile else 0,
            "level": self.profile.level if self.profile else 1
        }


class UserProfile(db.Model):
    __tablename__ = "user_profiles"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    full_name = db.Column(db.String(100), default="")
    bio = db.Column(db.Text, default="Cybersecurity Enthusiast")
    avatar_url = db.Column(db.String(255), default="/static/img/default-avatar.png")
    organization = db.Column(db.String(100), default="CyberHub Academy")
    xp_points = db.Column(db.Integer, default=0)
    level = db.Column(db.Integer, default=1)
    badges_json = db.Column(db.Text, default="[]")  # JSON array of badges earned
    github_handle = db.Column(db.String(64), default="")
    linkedin_handle = db.Column(db.String(64), default="")


class UserSettings(db.Model):
    __tablename__ = "user_settings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    theme = db.Column(db.String(20), default="dark")  # dark, cyber-neon, high-contrast
    email_notifications = db.Column(db.Boolean, default=True)
    security_alerts = db.Column(db.Boolean, default=True)
    api_key = db.Column(db.String(128), unique=True, nullable=True)
    compact_view = db.Column(db.Boolean, default=False)
