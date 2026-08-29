from datetime import datetime
from app import db

class Course(db.Model):
    __tablename__ = "courses"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    slug = db.Column(db.String(150), unique=True, nullable=False)
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(50), nullable=False)  # Web Security, Network Security, Forensics, SOC Analysis, Cryptography
    difficulty = db.Column(db.String(20), nullable=False)  # Beginner, Intermediate, Advanced
    estimated_hours = db.Column(db.Integer, default=5)
    icon_class = db.Column(db.String(50), default="fas fa-shield-alt")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    modules = db.relationship("CourseModule", backref="course", cascade="all, delete-orphan", order_by="CourseModule.order_index")

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "slug": self.slug,
            "description": self.description,
            "category": self.category,
            "difficulty": self.difficulty,
            "estimated_hours": self.estimated_hours,
            "icon_class": self.icon_class,
            "modules_count": len(self.modules)
        }


class CourseModule(db.Model):
    __tablename__ = "course_modules"

    id = db.Column(db.Integer, primary_key=True)
    course_id = db.Column(db.Integer, db.ForeignKey("courses.id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    summary = db.Column(db.Text, nullable=True)
    order_index = db.Column(db.Integer, default=1)

    lessons = db.relationship("Lesson", backref="module", cascade="all, delete-orphan", order_by="Lesson.order_index")


class Lesson(db.Model):
    __tablename__ = "lessons"

    id = db.Column(db.Integer, primary_key=True)
    module_id = db.Column(db.Integer, db.ForeignKey("course_modules.id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    content_markdown = db.Column(db.Text, nullable=False)
    order_index = db.Column(db.Integer, default=1)
    duration_mins = db.Column(db.Integer, default=15)

    quizzes = db.relationship("Quiz", backref="lesson", cascade="all, delete-orphan")


class Quiz(db.Model):
    __tablename__ = "quizzes"

    id = db.Column(db.Integer, primary_key=True)
    lesson_id = db.Column(db.Integer, db.ForeignKey("lessons.id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    passing_score = db.Column(db.Integer, default=70)  # percentage

    questions = db.relationship("QuizQuestion", backref="quiz", cascade="all, delete-orphan")


class QuizQuestion(db.Model):
    __tablename__ = "quiz_questions"

    id = db.Column(db.Integer, primary_key=True)
    quiz_id = db.Column(db.Integer, db.ForeignKey("quizzes.id"), nullable=False)
    question_text = db.Column(db.Text, nullable=False)
    explanation = db.Column(db.Text, nullable=True)
    points = db.Column(db.Integer, default=10)

    options = db.relationship("QuizOption", backref="question", cascade="all, delete-orphan")


class QuizOption(db.Model):
    __tablename__ = "quiz_options"

    id = db.Column(db.Integer, primary_key=True)
    question_id = db.Column(db.Integer, db.ForeignKey("quiz_questions.id"), nullable=False)
    option_text = db.Column(db.Text, nullable=False)
    is_correct = db.Column(db.Boolean, default=False)


class UserProgress(db.Model):
    __tablename__ = "user_progress"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    course_id = db.Column(db.Integer, db.ForeignKey("courses.id"), nullable=False)
    completed_lessons_json = db.Column(db.Text, default="[]")  # array of lesson IDs
    quiz_scores_json = db.Column(db.Text, default="{}")        # dict of quiz_id -> score
    is_completed = db.Column(db.Boolean, default=False)
    completed_at = db.Column(db.DateTime, nullable=True)


class Certificate(db.Model):
    __tablename__ = "certificates"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    course_id = db.Column(db.Integer, db.ForeignKey("courses.id"), nullable=False)
    certificate_code = db.Column(db.String(64), unique=True, nullable=False)
    issued_at = db.Column(db.DateTime, default=datetime.utcnow)
    verification_hash = db.Column(db.String(128), nullable=False)
