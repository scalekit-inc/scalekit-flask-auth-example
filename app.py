"""
Flask application for Scalekit authentication and authorization.
Uses session-based storage for authentication state.
"""
import os
import logging
from flask import Flask
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.DEBUG if os.getenv('DEBUG', 'True') == 'True' else logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

def create_app():
    """Application factory for Flask app."""
    app = Flask(__name__)

    # Flask configuration
    app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY', 'flask-insecure-change-me-in-production')
    app.config['DEBUG'] = os.getenv('DEBUG', 'True') == 'True'

    # Session configuration
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SECURE'] = False  # Set to False for local development (HTTP)
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 1 hour

    # Scalekit Configuration
    app.config['SCALEKIT_ENV_URL'] = os.getenv('SCALEKIT_ENV_URL', os.getenv('SCALEKIT_DOMAIN', ''))
    app.config['SCALEKIT_CLIENT_ID'] = os.getenv('SCALEKIT_CLIENT_ID', '')
    app.config['SCALEKIT_CLIENT_SECRET'] = os.getenv('SCALEKIT_CLIENT_SECRET', '')
    app.config['SCALEKIT_REDIRECT_URI'] = os.getenv('SCALEKIT_REDIRECT_URI', 'http://localhost:5000/auth/callback')

    # OAuth 2.0 Scopes
    # Note: 'offline_access' is needed to get a refresh token
    app.config['SCALEKIT_SCOPES'] = 'openid profile email offline_access'

    # Register blueprints
    from auth_app.views import auth_bp
    app.register_blueprint(auth_bp)

    # Register middleware
    from auth_app.middleware import TokenRefreshMiddleware
    app.before_request(TokenRefreshMiddleware.process_request)

    return app

if __name__ == '__main__':
    app = create_app()
    app.run(host='0.0.0.0', port=5000, debug=app.config['DEBUG'])
