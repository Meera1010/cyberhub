from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from app.config import Config

db = SQLAlchemy()

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)

    # Register Blueprints
    from app.routes.auth import auth_bp
    from app.routes.dashboard import dashboard_bp
    from app.routes.learning import learning_bp
    from app.routes.ctf import ctf_bp
    from app.routes.labs import labs_bp
    from app.routes.soc import soc_bp
    from app.routes.tools import tools_bp
    from app.routes.network import network_bp
    from app.routes.vulnerability import vuln_bp
    from app.routes.log_analyzer import log_bp
    from app.routes.practice import practice_bp
    from app.routes.admin import admin_bp
    from app.routes.user import user_bp
    from app.routes.certificates import certificates_bp

    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(dashboard_bp, url_prefix="/api/dashboard")
    app.register_blueprint(learning_bp, url_prefix="/api/learning")
    app.register_blueprint(ctf_bp, url_prefix="/api/ctf")
    app.register_blueprint(labs_bp, url_prefix="/api/labs")
    app.register_blueprint(soc_bp, url_prefix="/api/soc")
    app.register_blueprint(tools_bp, url_prefix="/api/tools")
    app.register_blueprint(network_bp, url_prefix="/api/network")
    app.register_blueprint(vuln_bp, url_prefix="/api/vulnerability")
    app.register_blueprint(log_bp, url_prefix="/api/log-analyzer")
    app.register_blueprint(practice_bp, url_prefix="/api/practice")
    app.register_blueprint(admin_bp, url_prefix="/api/admin")
    app.register_blueprint(user_bp, url_prefix="/api/user")
    app.register_blueprint(certificates_bp, url_prefix="/api/certificates")

    @app.route("/")
    def index():
        from flask import render_template
        return render_template("index.html")

    @app.route("/login")
    def login_page():
        from flask import render_template
        return render_template("login.html")

    @app.route("/register")
    def register_page():
        from flask import render_template
        return render_template("register.html")

    return app
