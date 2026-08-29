import os
import sys

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import create_app, db
from app.utils.seed_data import seed_database

app = create_app()

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        seed_database()
        print("CyberHub Main Service Initialized Successfully.")

    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
