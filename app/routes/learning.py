from datetime import datetime
import json
from flask import Blueprint, request, jsonify
from app import db
from app.models.learning import Course, CourseModule, Lesson, Quiz, QuizQuestion, QuizOption, UserProgress, Certificate
from app.utils.auth_helpers import token_required
from app.utils.certificate_generator import CertificateGenerator

learning_bp = Blueprint("learning", __name__)

@learning_bp.route("/courses", methods=["GET"])
@token_required
def get_courses(current_user):
    category = request.args.get("category")
    query = Course.query
    if category:
        query = query.filter_by(category=category)
    courses = query.all()
    return jsonify({
        "status": "success",
        "courses": [c.to_dict() for c in courses]
    })

@learning_bp.route("/courses/<int:course_id>", methods=["GET"])
@token_required
def get_course_detail(current_user, course_id):
    course = Course.query.get_or_404(course_id)
    modules_data = []
    for mod in course.modules:
        lessons_data = []
        for les in mod.lessons:
            lessons_data.append({
                "id": les.id,
                "title": les.title,
                "duration_mins": les.duration_mins,
                "content_markdown": les.content_markdown,
                "quizzes": [{"id": q.id, "title": q.title} for q in les.quizzes]
            })
        modules_data.append({
            "id": mod.id,
            "title": mod.title,
            "summary": mod.summary,
            "lessons": lessons_data
        })

    progress = UserProgress.query.filter_by(user_id=current_user.id, course_id=course_id).first()
    completed_lessons = json.loads(progress.completed_lessons_json) if progress else []

    return jsonify({
        "status": "success",
        "course": course.to_dict(),
        "modules": modules_data,
        "completed_lessons": completed_lessons
    })

@learning_bp.route("/quizzes/<int:quiz_id>", methods=["GET"])
@token_required
def get_quiz_detail(current_user, quiz_id):
    quiz = Quiz.query.get_or_404(quiz_id)
    questions_data = []
    for q in quiz.questions:
        options_data = [{"id": opt.id, "option_text": opt.option_text} for opt in q.options]
        questions_data.append({
            "id": q.id,
            "question_text": q.question_text,
            "points": q.points,
            "options": options_data
        })
    return jsonify({
        "status": "success",
        "quiz": {
            "id": quiz.id,
            "title": quiz.title,
            "passing_score": quiz.passing_score,
            "questions": questions_data
        }
    })

@learning_bp.route("/quizzes/<int:quiz_id>/submit", methods=["POST"])
@token_required
def submit_quiz(current_user, quiz_id):
    quiz = Quiz.query.get_or_404(quiz_id)
    data = request.get_json() or {}
    answers = data.get("answers", {}) # dict of question_id -> option_id

    total_points = 0
    earned_points = 0

    for question in quiz.questions:
        total_points += question.points
        user_option_id = answers.get(str(question.id))
        correct_option = QuizOption.query.filter_by(question_id=question.id, is_correct=True).first()
        if correct_option and user_option_id == correct_option.id:
            earned_points += question.points

    score_pct = int((earned_points / total_points * 100)) if total_points > 0 else 0
    passed = score_pct >= quiz.passing_score

    if passed and current_user.profile:
        current_user.profile.xp_points += earned_points
        db.session.commit()

    return jsonify({
        "status": "success",
        "score_pct": score_pct,
        "earned_points": earned_points,
        "total_points": total_points,
        "passed": passed
    })
