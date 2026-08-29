import os
import sys

# Ensure app package is importable
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import create_app, db
from app.utils.seed_data import seed_database

app = create_app()

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        seed_database()
        print("CyberHub Database Initialized & Seeded Successfully.")
    
    port = int(os.environ.get("PORT", 5000))
    print(f"Starting CyberHub Server on http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=True)
