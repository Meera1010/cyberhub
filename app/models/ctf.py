from datetime import datetime
from app import db

class CTFCategory(db.Model):
    __tablename__ = "ctf_categories"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False, unique=True)
    description = db.Column(db.Text, nullable=True)
    icon_class = db.Column(db.String(50), default="fas fa-flag")

    challenges = db.relationship("CTFChallenge", backref="category_ref", cascade="all, delete-orphan")


class CTFChallenge(db.Model):
    __tablename__ = "ctf_challenges"

    id = db.Column(db.Integer, primary_key=True)
    category_id = db.Column(db.Integer, db.ForeignKey("ctf_categories.id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=False)
    difficulty = db.Column(db.String(20), nullable=False)  # Easy, Medium, Hard, Insane
    points = db.Column(db.Integer, nullable=False, default=100)
    flag_hash = db.Column(db.String(256), nullable=False)   # hashed flag value e.g., CYBERHUB{...}
    hints_json = db.Column(db.Text, default="[]")           # array of hints [{id: 1, text: "...", cost: 10}]
    attachment_url = db.Column(db.String(255), nullable=True)
    solves_count = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "category_id": self.category_id,
            "title": self.title,
            "description": self.description,
            "difficulty": self.difficulty,
            "points": self.points,
            "solves_count": self.solves_count,
            "attachment_url": self.attachment_url,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }


class CTFSubmission(db.Model):
    __tablename__ = "ctf_submissions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    challenge_id = db.Column(db.Integer, db.ForeignKey("ctf_challenges.id"), nullable=False)
    submitted_flag = db.Column(db.String(256), nullable=False)
    is_correct = db.Column(db.Boolean, nullable=False)
    submitted_at = db.Column(db.DateTime, default=datetime.utcnow)
    points_awarded = db.Column(db.Integer, default=0)
