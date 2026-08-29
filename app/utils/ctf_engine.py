import hashlib
from datetime import datetime
from werkzeug.security import check_password_hash, generate_password_hash

class CTFEngine:
    """
    CTF Competition & Dynamic Scoring Engine for CyberHub.
    Manages flag hashing, submission validation, dynamic point decay,
    hint unlock penalties, and leaderboard rankings.
    """

    DEFAULT_DECAY_RATE = 0.05

    @classmethod
    def calculate_dynamic_points(cls, base_points: int, solves_count: int, min_points: int = 50) -> int:
        if solves_count <= 1:
            return base_points
        decayed = base_points * ((1 - cls.DEFAULT_DECAY_RATE) ** (solves_count - 1))
        return max(min_points, int(decayed))

    @classmethod
    def verify_flag(cls, submitted_flag: str, stored_hash: str) -> bool:
        flag_clean = submitted_flag.strip()
        if not flag_clean:
            return False

        if stored_hash.startswith("pbkdf2:") or stored_hash.startswith("scrypt:") or stored_hash.startswith("bcrypt"):
            return check_password_hash(stored_hash, flag_clean)
        
        return flag_clean == stored_hash

    @classmethod
    def compute_team_score(cls, user_submissions: list, hints_unlocked: list) -> int:
        total_points = 0
        for sub in user_submissions:
            if sub.get("is_correct"):
                total_points += sub.get("points_awarded", 0)

        for hint in hints_unlocked:
            total_points -= hint.get("cost", 0)

        return max(0, total_points)

    @classmethod
    def format_flag_hash(cls, raw_flag: str) -> str:
        return generate_password_hash(raw_flag.strip())
