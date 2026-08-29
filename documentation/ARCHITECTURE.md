# CyberHub Architecture Documentation

## System Architecture

CyberHub is designed as a lightweight, modular, professional cybersecurity learning and monitoring platform built using Python Flask, SQLite, HTML5, CSS3, and Vanilla JavaScript.

```
                    +------------------------------------+
                    |        HTML5 / CSS3 / Vanilla JS   |
                    |        (Single Page Application)   |
                    +-----------------+------------------+
                                      |
                                      | HTTP REST API (JWT)
                                      v
                    +-----------------+------------------+
                    |       Python Flask App Factory     |
                    |      (REST Blueprints & RBAC)     |
                    +-----------------+------------------+
                                      |
              +-----------------------+-----------------------+
              |                       |                       |
              v                       v                       v
    +-------------------+   +-------------------+   +-------------------+
    | Security Engines  |   | SQLite Database   |   | Automated Test    |
    | (SAST, Log Parser,|   | (SQLAlchemy ORM)  |   | Suite (pytest)    |
    | Network, Crypt)   |   |                   |   |                   |
    +-------------------+   +-------------------+   +-------------------+
```

## Security Design & RBAC

1. **Authentication**: JWT access tokens in HttpOnly cookies and Bearer headers.
2. **Password Hashing**: Werkzeug bcrypt-based secure salted hashing.
3. **Role-Based Access Control (RBAC)**:
   - **Student**: Access to Courses, Quizzes, CTFs, Labs, Coding Practice, Leaderboard.
   - **Instructor**: Access to course creation, CTF authoring tools.
   - **Analyst**: Access to SOC SIEM Alerts, Incident Response Management, Threat Intelligence.
   - **Admin**: Full platform access including User Management, Role Updates, System Audit Logs.
