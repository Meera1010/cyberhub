# CyberHub Platform Documentation & Setup Guide

CyberHub is an enterprise-ready, professional Cybersecurity Learning & Monitoring Platform.

## Quick Setup Instructions

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Initialize Database & Seed Data**:
   ```bash
   python run.py
   ```

3. **Access the Application**:
   Open browser at `http://127.0.0.1:5000`

## Default Login Credentials

- **Admin Account**: `admin` / `AdminPass2026!`
- **Analyst Account**: `analyst_sarah` / `AnalystPass2026!`
- **Instructor Account**: `prof_nexus` / `InstructorPass2026!`
- **Student Account**: `cyber_student` / `StudentPass2026!`

## Running Automated Tests

```bash
pytest
```
