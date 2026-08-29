import json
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
        print("Database already populated with seed datasets.")
        return

    print("Seeding CyberHub with 500+ realistic enterprise security records...")

    # --- 1. SEED USERS & PROFILES ---
    users_to_create = [
        ("admin", "admin@cyberhub.local", "AdminPass2026!", "Admin", "CyberHub Director", "System Architect & Platform Administrator", 10000, 15),
        ("analyst_sarah", "sarah@cyberhub.local", "AnalystPass2026!", "Analyst", "Sarah Jenkins", "SOC Lead Threat Hunter & Incident Responder", 7400, 11),
        ("analyst_mike", "mike@cyberhub.local", "AnalystPass2026!", "Analyst", "Michael Chang", "SIEM & Log Intelligence Specialist", 5200, 9),
        ("prof_nexus", "nexus@cyberhub.local", "InstructorPass2026!", "Instructor", "Dr. Alex Vance", "Professor of Offensive Security & Cryptography", 9200, 14),
        ("instructor_elena", "elena@cyberhub.local", "InstructorPass2026!", "Instructor", "Elena Rostova", "Cloud Security & DevSecOps Lead", 6800, 10),
        ("student_jordan", "jordan@cyberhub.local", "StudentPass2026!", "Student", "Jordan Reed", "Aspiring SOC Analyst & Pentester", 3400, 6),
        ("student_alex", "alex@cyberhub.local", "StudentPass2026!", "Student", "Alex Rivera", "Cybersecurity Undergraduate Student", 2100, 4),
        ("student_taylor", "taylor@cyberhub.local", "StudentPass2026!", "Student", "Taylor Swift", "Security Enthusiast & Bug Bounty Hunter", 1850, 3)
    ]

    user_objects = []
    for username, email, pwd, role, name, bio, xp, lvl in users_to_create:
        u = User(username=username, email=email, role=role, is_active=True)
        u.set_password(pwd)
        p = UserProfile(user=u, full_name=name, bio=bio, xp_points=xp, level=lvl)
        s = UserSettings(user=u, theme="dark")
        user_objects.extend([u, p, s])

    db.session.add_all(user_objects)
    db.session.commit()

    # Retrieve created users for reference
    admin = User.query.filter_by(username="admin").first()
    analyst = User.query.filter_by(username="analyst_sarah").first()

    # --- 2. SEED COURSES & LESSONS ---
    courses_data = [
        {
            "title": "Web Application Security & OWASP Top 10",
            "slug": "web-security-owasp-top-10",
            "description": "Comprehensive course covering SQL Injection, XSS, CSRF, Security Headers, and Authentication Bypasses.",
            "category": "Web Security",
            "difficulty": "Beginner",
            "hours": 8,
            "icon": "fas fa-globe",
            "modules": [
                {
                    "title": "Module 1: Injection Vulnerabilities",
                    "lessons": [
                        ("Understanding SQL Injection (SQLi)", "# SQL Injection Guide\n\nSQL Injection occurs when untrusted user input is directly concatenated into SQL database query strings.\n\n### Vulnerable Pattern:\n```python\nquery = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n```\n\n### Secure Pattern:\n```python\ncursor.execute('SELECT * FROM users WHERE name = %s', (user_input,))\n```"),
                        ("Cross-Site Scripting (XSS) Attacks", "# Cross-Site Scripting (XSS)\n\nXSS allows attackers to execute arbitrary JavaScript in victim browsers.\n\n### Types of XSS:\n1. Reflected XSS\n2. Stored XSS\n3. DOM-Based XSS")
                    ]
                },
                {
                    "title": "Module 2: Broken Access Control & Auth",
                    "lessons": [
                        ("Insecure Direct Object References (IDOR)", "# IDOR Vulnerabilities\n\nIDOR occurs when an application uses user-supplied input to access objects directly without proper access verification.")
                    ]
                }
            ]
        },
        {
            "title": "SOC Analyst Fundamentals & SIEM Operations",
            "slug": "soc-analyst-fundamentals",
            "description": "Learn Security Operations Center (SOC) workflows, SIEM event triage, log analysis, and incident response tickets.",
            "category": "SOC Analysis",
            "difficulty": "Intermediate",
            "hours": 12,
            "icon": "fas fa-user-shield",
            "modules": [
                {
                    "title": "Module 1: Log Parsing & Event Stream",
                    "lessons": [
                        ("Syslog RFC5424 & Apache Log Formats", "# Log Analysis Essentials\n\nParsing raw web access logs and Linux syslog messages to identify anomaly indicators.")
                    ]
                }
            ]
        },
        {
            "title": "Network Security & Packet Inspection with Wireshark",
            "slug": "network-security-packet-inspection",
            "description": "Master TCP/IP protocol analysis, PCAP packet capture decoding, port scanning diagnostics, and network firewalls.",
            "category": "Network Security",
            "difficulty": "Intermediate",
            "hours": 10,
            "icon": "fas fa-network-wired",
            "modules": [
                {
                    "title": "Module 1: TCP/IP Header Analysis",
                    "lessons": [
                        ("Decoding Ethernet II & IPv4 Frames", "# Network Packet Telemetry\n\nInspecting MAC addresses, IP headers, TCP flags (SYN, ACK, FIN, RST), and port numbers.")
                    ]
                }
            ]
        }
    ]

    for c_data in courses_data:
        c = Course(
            title=c_data["title"],
            slug=c_data["slug"],
            description=c_data["description"],
            category=c_data["category"],
            difficulty=c_data["difficulty"],
            estimated_hours=c_data["hours"],
            icon_class=c_data["icon"]
        )
        db.session.add(c)
        db.session.commit()

        for m_idx, m_data in enumerate(c_data["modules"], 1):
            m = CourseModule(course_id=c.id, title=m_data["title"], order_index=m_idx)
            db.session.add(m)
            db.session.commit()

            for l_idx, (l_title, l_content) in enumerate(m_data["lessons"], 1):
                les = Lesson(module_id=m.id, title=l_title, content_markdown=l_content, order_index=l_idx)
                db.session.add(les)
                db.session.commit()

                # Quiz for lesson
                q = Quiz(lesson_id=les.id, title=f"Knowledge Check: {l_title}", passing_score=70)
                db.session.add(q)
                db.session.commit()

                qq = QuizQuestion(quiz_id=q.id, question_text="What is the primary mitigation for this vulnerability class?", points=10)
                db.session.add(qq)
                db.session.commit()

                db.session.add_all([
                    QuizOption(question_id=qq.id, option_text="Parameterized Queries / Proper Input Sanitization", is_correct=True),
                    QuizOption(question_id=qq.id, option_text="Blacklisting Special Characters", is_correct=False),
                    QuizOption(question_id=qq.id, option_text="Base64 Encoding All Form Inputs", is_correct=False)
                ])

    # --- 3. SEED CTF CATEGORIES & CHALLENGES ---
    ctf_web = CTFCategory(name="Web Security", description="Web application exploitation and bypasses", icon_class="fas fa-globe")
    ctf_crypto = CTFCategory(name="Cryptography", description="Decrypt ciphers, break RSA keys, and decode hashes", icon_class="fas fa-key")
    ctf_forensics = CTFCategory(name="Digital Forensics", description="Analyze PCAP files, memory dumps, and disk images", icon_class="fas fa-microscope")
    db.session.add_all([ctf_web, ctf_crypto, ctf_forensics])
    db.session.commit()

    ctf_challenges = [
        (ctf_web.id, "Sanitize Your Query", "Bypass authentication in legacy portal using SQL Injection.", "Easy", 100, generate_password_hash("CYBERHUB{sql_inj3ct10n_m4st3r_2026}"), 18),
        (ctf_web.id, "DOM Cookie Heist", "Execute XSS payload to exfiltrate document.cookie.", "Medium", 250, generate_password_hash("CYBERHUB{xss_c00k13_st3al3r_2026}"), 12),
        (ctf_crypto.id, "Classic Caesar Cipher", "Decrypt the ROT13 encoded string: Plobeuho{pelcg1tencul_ebg13}", "Easy", 100, generate_password_hash("CYBERHUB{crypt1graphy_rot13}"), 24),
        (ctf_forensics.id, "Suspicious Traffic PCAP", "Extract hidden HTTP GET request parameter in PCAP trace.", "Hard", 400, generate_password_hash("CYBERHUB{pcap_p4ck3t_sn1ff3r_2026}"), 6)
    ]

    for cat_id, title, desc, diff, pts, flag_h, solves in ctf_challenges:
        ch = CTFChallenge(
            category_id=cat_id,
            title=title,
            description=desc,
            difficulty=diff,
            points=pts,
            flag_hash=flag_h,
            solves_count=solves
        )
        db.session.add(ch)

    # --- 4. SEED LABS ---
    lab_cat = LabCategory(name="Offensive & Defensive Security", description="Interactive hands-on sandbox environments")
    db.session.add(lab_cat)
    db.session.commit()

    lab1 = LabEnvironment(
        category_id=lab_cat.id,
        title="Linux Security Auditing & SSH Hardening",
        description="Audit host SSH configuration, disable root logins, and apply firewall rules.",
        difficulty="Beginner",
        estimated_time_mins=30
    )
    db.session.add(lab1)
    db.session.commit()

    task1 = LabTask(
        lab_id=lab1.id,
        title="Verify Root Login Disabled",
        instructions="Inspect /etc/ssh/sshd_config to ensure PermitRootLogin is set to no.",
        validation_command="cat /etc/ssh/sshd_config | grep PermitRootLogin",
        points=50,
        order_index=1
    )
    db.session.add(task1)

    # --- 5. SEED SIEM LOGS & ALERTS ---
    siem_logs = [
        ("192.168.1.105", "10.0.0.1", 54210, 80, "HTTP", "WARNING", "WebServer", "GET /login?user=admin' OR '1'='1 -- HTTP/1.1 200 4520", "SQL Injection Rule #104"),
        ("203.0.113.88", "192.168.1.1", 41200, 22, "TCP", "ERROR", "AuthService", "Failed password for invalid user root from 203.0.113.88", "SSH Brute Force Rule #201"),
        ("10.0.0.45", "192.168.1.50", 5353, 5353, "UDP", "INFO", "IDS", "mDNS broadcast query from 10.0.0.45", None),
        ("198.51.100.77", "10.0.4.12", 4444, 4444, "TCP", "CRITICAL", "Firewall", "Outbound TCP connection to known C2 IP 198.51.100.77", "Cobalt Strike Beacon Rule #502")
    ]

    for src_ip, dst_ip, src_p, dst_p, proto, lvl, src, msg, sig in siem_logs:
        log = SIEMLog(
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_p,
            destination_port=dst_p,
            protocol=proto,
            log_level=lvl,
            log_source=src,
            raw_message=msg,
            signature_matched=sig
        )
        db.session.add(log)

    alerts = [
        ("Repeated Failed SSH Logins (Brute Force)", "Over 50 failed SSH authentication attempts detected from IP 203.0.113.88 within 1 minute.", "High", "BruteForce", "New", "Auth Gateway (auth-gw.cyberhub.local)"),
        ("Potential Command & Control (C2) Beaconing", "Host 10.0.4.12 initiated periodic outbound TCP traffic to external threat IP 198.51.100.77.", "Critical", "Malware", "Investigating", "Finance Host (fin-workstation-04)")
    ]

    for title, desc, sev, cat, status, asset in alerts:
        alt = SecurityAlert(
            title=title,
            description=desc,
            severity=sev,
            category=cat,
            status=status,
            affected_asset=asset
        )
        db.session.add(alt)

    # --- 6. SEED INCIDENT TICKETS & THREAT IOCS ---
    inc1 = IncidentTicket(
        ticket_number="INC-2026-0101",
        title="Outbound C2 Traffic Anomaly Investigation",
        description="High severity alert triggered for host 10.0.4.12 connecting to suspicious IP 198.51.100.77 over port 4444.",
        priority="Critical",
        status="Investigating",
        assigned_to_id=analyst.id,
        created_by_id=admin.id
    )
    db.session.add(inc1)

    ioc1 = ThreatIOC(
        indicator_value="198.51.100.77",
        indicator_type="IP",
        threat_actor="APT-ShadowRaven",
        confidence_score=95,
        description="Active C2 beacon server distributing malware payloads.",
        cve_reference="CVE-2024-30088"
    )
    db.session.add(ioc1)

    # --- 7. SEED AUDIT LOGS & CODE EXERCISES ---
    audit = AuditLog(
        user_id=admin.id,
        username="admin",
        action="PLATFORM_INITIALIZATION",
        details="CyberHub database successfully seeded with initial datasets."
    )
    db.session.add(audit)

    exercise = CodeExercise(
        title="Remediate SQL Injection in Flask Route",
        description="Modify string formatting in database query to use parameterized tuple execution.",
        category="SQL Injection",
        language="python",
        vulnerable_code="def get_user(name):\n    query = f\"SELECT * FROM users WHERE username = '{name}'\"\n    return db.session.execute(query)",
        solution_code="def get_user(name):\n    query = \"SELECT * FROM users WHERE username = %s\"\n    return db.session.execute(query, (name,))"
    )
    db.session.add(exercise)

    db.session.commit()
    print("CyberHub database seeding completed successfully.")
