from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash
from app import db
from app.models.user import User, UserProfile, UserSettings
from app.models.learning import Course, CourseModule, Lesson, Quiz, QuizQuestion, QuizOption, UserProgress, Certificate
from app.models.ctf import CTFCategory, CTFChallenge, CTFSubmission
from app.models.labs import LabCategory, LabEnvironment, LabTask, LabSession
from app.models.soc import SIEMLog, SecurityAlert, IncidentTicket, ThreatIOC
from app.models.tools import CodeExercise, AuditLog, Notification

def seed_database():
    if User.query.first():
        print("Database already contains seed data.")
        return

    print("Seeding CyberHub database with realistic sample datasets...")

    # 1. Seed Users across all 4 roles
    admin_user = User(
        username="admin",
        email="admin@cyberhub.local",
        password_hash=generate_password_hash("AdminPass2026!"),
        role="Admin",
        is_active=True
    )
    admin_profile = UserProfile(
        user=admin_user,
        full_name="CyberHub Platform Admin",
        bio="Senior Security Director & System Administrator",
        xp_points=5000,
        level=10,
        badges_json='["System Admin", "Security Architect", "Master Instructor"]'
    )
    admin_settings = UserSettings(user=admin_user, theme="cyber-neon")

    analyst_user = User(
        username="analyst_sarah",
        email="sarah.analyst@cyberhub.local",
        password_hash=generate_password_hash("AnalystPass2026!"),
        role="Analyst",
        is_active=True
    )
    analyst_profile = UserProfile(
        user=analyst_user,
        full_name="Sarah Jenkins",
        bio="SOC Tier-2 Lead Threat Analyst",
        xp_points=3400,
        level=7,
        badges_json='["Incident Responder", "SIEM Master", "Threat Hunter"]'
    )
    analyst_settings = UserSettings(user=analyst_user, theme="dark")

    instructor_user = User(
        username="prof_nexus",
        email="nexus@cyberhub.local",
        password_hash=generate_password_hash("InstructorPass2026!"),
        role="Instructor",
        is_active=True
    )
    instructor_profile = UserProfile(
        user=instructor_user,
        full_name="Dr. Alex Vance",
        bio="Cybersecurity Professor & Offensive Security Researcher",
        xp_points=4200,
        level=9,
        badges_json='["Author", "CTF Creator", "Offensive Guru"]'
    )
    instructor_settings = UserSettings(user=instructor_user, theme="dark")

    student_user = User(
        username="cyber_student",
        email="student@cyberhub.local",
        password_hash=generate_password_hash("StudentPass2026!"),
        role="Student",
        is_active=True
    )
    student_profile = UserProfile(
        user=student_user,
        full_name="Jordan Reed",
        bio="Aspiring Penetration Tester & SOC Analyst",
        xp_points=1250,
        level=3,
        badges_json='["First Root", "Quiz Ninja"]'
    )
    student_settings = UserSettings(user=student_user, theme="dark")

    db.session.add_all([
        admin_user, admin_profile, admin_settings,
        analyst_user, analyst_profile, analyst_settings,
        instructor_user, instructor_profile, instructor_settings,
        student_user, student_profile, student_settings
    ])
    db.session.commit()

    # 2. Seed Courses & Quizzes
    course1 = Course(
        title="Web Security Fundamentals & OWASP Top 10",
        slug="web-security-owasp-top-10",
        description="Master modern web application security, SQL injection defense, XSS mitigation, CSRF tokens, and security headers.",
        category="Web Security",
        difficulty="Beginner",
        estimated_hours=6,
        icon_class="fas fa-globe"
    )
    module1 = CourseModule(course=course1, title="Module 1: Introduction to Web Vulnerabilities", order_index=1)
    lesson1 = Lesson(
        module=module1,
        title="Understanding SQL Injection (SQLi)",
        content_markdown="""# SQL Injection Analysis

SQL Injection occurs when unvalidated user input is directly concatenated into SQL database query strings.

### Vulnerable Pattern:
```python
query = "SELECT * FROM users WHERE username = '" + user_input + "' AND password = '" + pass_input + "'"
```

### Defense Standard:
Always utilize parameterized inputs or prepared statements:
```python
cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (user_input, pass_input))
```
""",
        order_index=1,
        duration_mins=20
    )
    quiz1 = Quiz(lesson=lesson1, title="SQLi Knowledge Check", passing_score=70)
    q1 = QuizQuestion(
        quiz=quiz1,
        question_text="Which mechanism is the primary defense against SQL Injection?",
        explanation="Parameterized queries separate SQL code from user parameters.",
        points=10
    )
    opt1 = QuizOption(question=q1, option_text="Input Blacklisting", is_correct=False)
    opt2 = QuizOption(question=q1, option_text="Parameterized Queries / Prepared Statements", is_correct=True)
    opt3 = QuizOption(question=q1, option_text="Base64 Encoding Input", is_correct=False)
    opt4 = QuizOption(question=q1, option_text="Using GET instead of POST", is_correct=False)

    db.session.add_all([course1, module1, lesson1, quiz1, q1, opt1, opt2, opt3, opt4])
    db.session.commit()

    # 3. Seed CTF Challenges
    ctf_cat_web = CTFCategory(name="Web Security", description="Exploit web vulnerabilities in controlled sandbox", icon_class="fas fa-code")
    ctf_cat_crypto = CTFCategory(name="Cryptography", description="Decrypt ciphers, break weak ciphers and RSA keys", icon_class="fas fa-key")
    db.session.add_all([ctf_cat_web, ctf_cat_crypto])
    db.session.commit()

    # Flag: CYBERHUB{sql_inj3ct10n_m4st3r_2026} hashed
    flag_hash1 = generate_password_hash("CYBERHUB{sql_inj3ct10n_m4st3r_2026}")
    ctf1 = CTFChallenge(
        category_id=ctf_cat_web.id,
        title="Sanitize Your Query",
        description="A legacy portal bypasses authentication when passed special SQL characters. Retrieve the flag stored in the admin record.",
        difficulty="Easy",
        points=100,
        flag_hash=flag_hash1,
        hints_json='[{"id": 1, "text": "Try using single quote payload to test syntax errors", "cost": 10}]',
        solves_count=14
    )
    db.session.add(ctf1)
    db.session.commit()

    # 4. Seed Labs
    lab_cat = LabCategory(name="Offensive & Defensive Security", description="Practical hands-on lab environments")
    db.session.add(lab_cat)
    db.session.commit()

    lab1 = LabEnvironment(
        category_id=lab_cat.id,
        title="Linux Security Auditing & SSH Hardening",
        description="Audit a Linux host for weak permissions, disable root SSH access, and enforce public key auth.",
        difficulty="Beginner",
        estimated_time_mins=25
    )
    task1 = LabTask(
        lab=lab1,
        title="Check SSH Service Configuration",
        instructions="Run `cat /etc/ssh/sshd_config | grep PermitRootLogin` in the interactive terminal emulator.",
        validation_command="cat /etc/ssh/sshd_config | grep PermitRootLogin",
        points=50,
        order_index=1
    )
    db.session.add_all([lab1, task1])
    db.session.commit()

    # 5. Seed SOC SIEM Logs & Alerts
    log1 = SIEMLog(
        source_ip="192.168.1.105",
        destination_ip="10.0.0.1",
        source_port=54210,
        destination_port=80,
        protocol="HTTP",
        log_level="WARNING",
        log_source="WebServer",
        raw_message="GET /login?user=admin' OR '1'='1 -- HTTP/1.1 200 4096",
        signature_matched="SQL Injection Signature Rule #104"
    )
    alert1 = SecurityAlert(
        title="Repeated Failed SSH Logins (Brute Force)",
        description="Multiple failed login attempts originating from IP 203.0.113.45 targeting user root.",
        severity="High",
        category="BruteForce",
        status="New",
        affected_asset="Authentication Gateway (auth-gw.cyberhub.local)"
    )
    db.session.add_all([log1, alert1])
    db.session.commit()

    # 6. Seed Incident Ticket
    ticket1 = IncidentTicket(
        ticket_number="INC-2026-0089",
        title="Suspicious Outbound Traffic Anomaly",
        description="Host 10.0.4.12 initiated high volume connections over non-standard port 4444 to external IP.",
        priority="High",
        status="Investigating",
        assigned_to_id=analyst_user.id,
        created_by_id=admin_user.id
    )
    db.session.add(ticket1)
    db.session.commit()

    # 7. Seed Threat IOCs
    ioc1 = ThreatIOC(
        indicator_value="198.51.100.77",
        indicator_type="IP",
        threat_actor="APT-ShadowRaven",
        confidence_score=90,
        description="Known Command & Control (C2) server for Cobalt Strike beacon distribution.",
        cve_reference="CVE-2024-30088"
    )
    db.session.add(ioc1)
    db.session.commit()

    # 8. Seed Audit Log & Notification
    audit1 = AuditLog(
        username="admin",
        action="INITIALIZE_PLATFORM_SEED",
        ip_address="127.0.0.1",
        details="Platform database successfully seeded with initial datasets."
    )
    notif1 = Notification(
        user_id=student_user.id,
        title="Welcome to CyberHub!",
        message="Your account is active. Start with Web Security Fundamentals or explore CTF Challenges.",
        type="success"
    )
    db.session.add_all([audit1, notif1])
    db.session.commit()

    print("CyberHub database seeding completed successfully.")
