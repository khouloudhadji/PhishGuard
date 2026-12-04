
from flask import Flask
from flask_cors import CORS

from app.routes.url_routes import url_bp
from app.routes.email_routes import email_bp
from app.routes.history_routes import history_bp
from app.database import init_database
from app.routes.threat_intel_routes import threat_intel_bp

def create_app():
    app = Flask(__name__)

    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

    CORS(app)

    # Initialize SQLite database
    init_database()

    # Register API routes
    app.register_blueprint(url_bp)
    app.register_blueprint(email_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(threat_intel_bp)
    return app
