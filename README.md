# CyberHub — Cybersecurity Learning & Monitoring Platform

**CyberHub** is an enterprise-grade, professional Cybersecurity Learning & Monitoring Platform built using Python Flask, SQLite, HTML5, CSS3, and Vanilla JavaScript.

## Proprietary Copyright Notice

Copyright (c) 2026 CyberHub Platform Development Team. All Rights Reserved.
This repository and its source code are proprietary software. Unauthorized copying, distribution, or modification of this file, via any medium, is strictly prohibited.

---

## Technical Stack & Architecture

- **Backend**: Python Flask 3.0+, Flask-SQLAlchemy, PyJWT, Werkzeug.
- **Frontend**: Responsive HTML5, Vanilla CSS3 Cyber Dark Design System, Modular Vanilla JavaScript SPA client router.
- **Database**: SQLite ORM database (`cyberhub.db`).
- **Build System & Entry Points**: `app.py`, `main.py`, `Dockerfile`, `Makefile`.
- **Lockfile**: `requirements.lock`.

---

## Installation & Setup Instructions

### 1. Prerequisite Installation
Ensure Python 3.7+ is installed.

```bash
pip install -r requirements.lock
```

### 2. Launch the Application
Run via entry point:
```bash
python app.py
```
Or via Makefile:
```bash
make run
```
Or via Docker:
```bash
docker build -t cyberhub:latest .
docker run -p 5000:5000 cyberhub:latest
```

Open browser at `http://127.0.0.1:5000`.

---

## Default Login Credentials

- **Admin Account**: `admin` / `AdminPass2026!`
- **Analyst Account**: `analyst_sarah` / `AnalystPass2026!`
- **Instructor Account**: `prof_nexus` / `InstructorPass2026!`
- **Student Account**: `student_jordan` / `StudentPass2026!`

---

## Running Automated Test Suite

```bash
python -m pytest
```
Or via Makefile:
```bash
make test
```
