from datetime import datetime
from app import db

class LabCategory(db.Model):
    __tablename__ = "lab_categories"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False, unique=True)
    description = db.Column(db.Text, nullable=True)

    labs = db.relationship("LabEnvironment", backref="category_ref", cascade="all, delete-orphan")


class LabEnvironment(db.Model):
    __tablename__ = "lab_environments"

    id = db.Column(db.Integer, primary_key=True)
    category_id = db.Column(db.Integer, db.ForeignKey("lab_categories.id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=False)
    difficulty = db.Column(db.String(20), default="Intermediate")
    estimated_time_mins = db.Column(db.Integer, default=30)
    topology_meta = db.Column(db.Text, default="{}") # JSON representation of lab sandbox topology
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    tasks = db.relationship("LabTask", backref="lab", cascade="all, delete-orphan", order_by="LabTask.order_index")

    def to_dict(self):
        return {
            "id": self.id,
            "category_id": self.category_id,
            "title": self.title,
            "description": self.description,
            "difficulty": self.difficulty,
            "estimated_time_mins": self.estimated_time_mins,
            "tasks_count": len(self.tasks)
        }


class LabTask(db.Model):
    __tablename__ = "lab_tasks"

    id = db.Column(db.Integer, primary_key=True)
    lab_id = db.Column(db.Integer, db.ForeignKey("lab_environments.id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    instructions = db.Column(db.Text, nullable=False)
    validation_command = db.Column(db.String(255), nullable=True)
    validation_regex = db.Column(db.String(255), nullable=True)
    points = db.Column(db.Integer, default=50)
    order_index = db.Column(db.Integer, default=1)


class LabSession(db.Model):
    __tablename__ = "lab_sessions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    lab_id = db.Column(db.Integer, db.ForeignKey("lab_environments.id"), nullable=False)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    ended_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), default="Active") # Active, Completed, Terminated
    completed_tasks_json = db.Column(db.Text, default="[]")
