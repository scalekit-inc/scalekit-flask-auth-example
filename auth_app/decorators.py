"""
Custom decorators for authentication and authorization.
"""
from functools import wraps
from flask import session, redirect, url_for, request, render_template
from auth_app.scalekit_client import ScalekitClient


def login_required(f):
    """
    Decorator that checks if user is authenticated via Scalekit session.
    Redirects to login if not authenticated.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('scalekit_user'):
            return redirect(url_for('auth.login', next=request.path))
        return f(*args, **kwargs)
    return decorated_function


def permission_required(permission):
    """
    Decorator that checks if user has a specific permission in their access token.
    Uses Scalekit SDK's validate_token method to extract permissions from the token.

    Args:
        permission: Permission name required (e.g., 'organization:settings')

    Usage:
        @permission_required('organization:settings')
        def my_view():
            ...
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # First check if user is authenticated
            if not session.get('scalekit_user'):
                return redirect(url_for('auth.login', next=request.path))

            # Get access token from session
            token_data = session.get('scalekit_tokens', {})
            access_token = token_data.get('access_token')

            if not access_token:
                return "No access token found. Please log in again.", 403

            # Check permission using Scalekit SDK
            client = ScalekitClient()
            if not client.has_permission(access_token, permission):
                return render_template(
                    'auth_app/permission_denied.html',
                    user=session.get('scalekit_user', {})
                ), 403

            return f(*args, **kwargs)
        return decorated_function
    return decorator
