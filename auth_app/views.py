"""
Views for Scalekit authentication and authorization.
Uses session-based storage for authentication state.
"""
import logging
import secrets
from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, request, session, jsonify
from auth_app.scalekit_client import ScalekitClient
from auth_app.decorators import login_required, permission_required

logger = logging.getLogger(__name__)

# Create Blueprint
auth_bp = Blueprint('auth', __name__)


@auth_bp.route('/')
def home():
    """
    Home page with login option.
    Route: /
    """
    # If user is already authenticated, redirect to dashboard
    if session.get('scalekit_user'):
        return redirect(url_for('auth.dashboard'))

    return render_template('auth_app/index.html')


@auth_bp.route('/login')
def login():
    """
    Custom login page.
    Route: /login
    """
    # If user is already authenticated, redirect to dashboard
    if session.get('scalekit_user'):
        return redirect(url_for('auth.dashboard'))

    # Generate state parameter for CSRF protection
    state = secrets.token_urlsafe(32)
    session['oauth_state'] = state

    # Get authorization URL from Scalekit
    client = ScalekitClient()
    auth_url = client.get_authorization_url(state=state)

    logger.debug(f"Generated OAuth state: {state[:10]}... (stored in session)")

    return render_template('auth_app/login.html', auth_url=auth_url)


@auth_bp.route('/auth/callback')
def callback():
    """
    Handle OAuth 2.0 callback from Scalekit.
    Route: /auth/callback
    """
    # Verify state parameter
    state = request.args.get('state')
    stored_state = session.get('oauth_state')

    logger.debug(f"Callback received state: {state[:10] if state else 'None'}...")
    logger.debug(f"Stored state in session: {stored_state[:10] if stored_state else 'None'}...")
    logger.debug(f"All request args: {list(request.args.keys())}")
    logger.debug(f"Session keys: {list(session.keys())}")

    if not state or state != stored_state:
        logger.error(f"OAuth state mismatch - received: {state}, stored: {stored_state}")
        error_details = f"State mismatch. Received state: {state[:20] if state else 'None'}, Stored state: {stored_state[:20] if stored_state else 'None'}"
        return render_template('auth_app/error.html',
                             error=f'Invalid state parameter. {error_details}. Please try logging in again. Make sure cookies are enabled.'), 400

    # Clear state from session
    session.pop('oauth_state', None)

    # Get authorization code
    code = request.args.get('code')
    error = request.args.get('error')

    if error:
        logger.error(f"OAuth error: {error}")
        return render_template('auth_app/error.html',
                             error=f'Authentication failed: {error}'), 400

    if not code:
        return render_template('auth_app/error.html',
                             error='No authorization code received.'), 400

    try:
        # Exchange code for tokens
        client = ScalekitClient()
        token_response = client.exchange_code_for_tokens(code)

        access_token = token_response.get('access_token')
        refresh_token = token_response.get('refresh_token')
        id_token = token_response.get('id_token')
        expires_in = token_response.get('expires_in', 3600)

        # Log token response for debugging
        logger.debug(f"Token response keys: {list(token_response.keys())}")
        logger.debug(f"Has refresh_token: {bool(refresh_token)}")

        # Decode ID token to get user profile information (primary source)
        id_token_claims = {}
        if id_token:
            try:
                # Decode ID token (without verification for now, just to extract claims)
                import base64
                import json
                # ID tokens are JWTs with format: header.payload.signature
                parts = id_token.split('.')
                if len(parts) == 3:
                    # Decode the payload (second part)
                    # Add padding if needed
                    payload = parts[1]
                    payload += '=' * (4 - len(payload) % 4)
                    decoded = base64.urlsafe_b64decode(payload)
                    id_token_claims = json.loads(decoded)
                    logger.debug(f"ID token claims: {list(id_token_claims.keys())}")
                    logger.debug(f"ID token user info: sub={id_token_claims.get('sub')}, email={id_token_claims.get('email')}, name={id_token_claims.get('name')}, given_name={id_token_claims.get('given_name')}, family_name={id_token_claims.get('family_name')}")
            except Exception as e:
                logger.error(f"Failed to decode ID token: {e}")

        # Get user information from access token (for roles/permissions)
        user_info = {}
        try:
            user_info = client.get_user_info(access_token)
            logger.debug(f"Access token claims received: {list(user_info.keys())}")
        except Exception as e:
            logger.warning(f"Could not get user info from access token: {e}")

        # Merge claims - ID token claims take precedence for user profile info
        # Start with access token (for roles/permissions), then overlay ID token claims
        merged_claims = {**user_info, **id_token_claims}

        # Log what we're using for user profile
        logger.debug(f"Using merged claims - name: {merged_claims.get('name')}, email: {merged_claims.get('email')}, given_name: {merged_claims.get('given_name')}, family_name: {merged_claims.get('family_name')}")

        # Store user and token information in session
        expires_at = datetime.utcnow() + timedelta(seconds=expires_in)
        session['scalekit_user'] = {
            'sub': merged_claims.get('sub'),
            'email': merged_claims.get('email'),
            'name': merged_claims.get('name'),
            'given_name': merged_claims.get('given_name'),
            'family_name': merged_claims.get('family_name'),
            'preferred_username': merged_claims.get('preferred_username'),
            'claims': merged_claims,  # Store all merged claims
        }
        session['scalekit_tokens'] = {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'id_token': id_token,
            'expires_at': expires_at.isoformat(),
            'expires_in': expires_in,
        }

        # Extract roles and permissions from user info
        roles = user_info.get('roles', []) or user_info.get('https://scalekit.com/roles', [])
        permissions = user_info.get('permissions', []) or user_info.get('https://scalekit.com/permissions', [])
        session['scalekit_roles'] = roles
        session['scalekit_permissions'] = permissions

        # Make session permanent
        session.permanent = True

        logger.info(f"User {merged_claims.get('email')} authenticated successfully via Scalekit")

        # Redirect to dashboard
        return redirect(url_for('auth.dashboard'))

    except Exception as e:
        logger.error(f"Authentication error: {e}")
        return render_template('auth_app/error.html',
                             error=f'Authentication failed: {str(e)}'), 500


@auth_bp.route('/dashboard')
@login_required
def dashboard():
    """
    Protected dashboard page.
    Route: /dashboard
    """
    user_data = session.get('scalekit_user', {})
    token_data = session.get('scalekit_tokens', {})
    roles = session.get('scalekit_roles', [])
    permissions = session.get('scalekit_permissions', [])

    # Parse expires_at
    expires_at = None
    if token_data.get('expires_at'):
        try:
            expires_at = datetime.fromisoformat(token_data['expires_at'].replace('Z', '+00:00'))
        except:
            pass

    context = {
        'user': user_data,
        'name': user_data.get('name', 'User'),
        'given_name': user_data.get('given_name', ''),
        'family_name': user_data.get('family_name', ''),
        'email': user_data.get('email', ''),
        'preferred_username': user_data.get('preferred_username', ''),
        'subject': user_data.get('sub', ''),
        'claims': user_data.get('claims', {}),
        'roles': roles,
        'permissions': permissions,
        'token_expires_at': expires_at,
        'has_access_token': bool(token_data.get('access_token')),
        'has_refresh_token': bool(token_data.get('refresh_token')),
        'has_id_token': bool(token_data.get('id_token')),
        'access_token': token_data.get('access_token', ''),
        'refresh_token': token_data.get('refresh_token', ''),
        'id_token': token_data.get('id_token', ''),
    }

    return render_template('auth_app/dashboard.html', **context)


@auth_bp.route('/logout', methods=['GET', 'POST'])
@login_required
def logout():
    """
    Logout the user from both Flask and Scalekit.
    Route: /logout
    """
    token_data = session.get('scalekit_tokens', {})
    access_token = token_data.get('access_token')

    # Get logout URL from Scalekit SDK
    if access_token:
        try:
            client = ScalekitClient()
            logout_url = client.logout(access_token)
            # Clear all session data
            session.clear()
            # Redirect to Scalekit logout URL instead of just clearing session
            # This ensures proper logout on Scalekit side
            return redirect(logout_url)
        except Exception as e:
            logger.error(f"Error during Scalekit logout: {e}")

    # Clear all session data
    session.clear()

    logger.info("User logged out")

    return redirect(url_for('auth.home'))


# Session Management endpoints
@auth_bp.route('/sessions')
@login_required
def sessions():
    """
    Display current session information.
    Route: /sessions
    """
    user_data = session.get('scalekit_user', {})
    token_data = session.get('scalekit_tokens', {})

    # Calculate token expiry info
    expires_at = None
    minutes_until_expiry = None
    is_expired = False
    is_expiring_soon = False

    if token_data.get('expires_at'):
        try:
            expires_at = datetime.fromisoformat(token_data['expires_at'].replace('Z', '+00:00'))
            # Make timezone-naive for comparison
            if expires_at.tzinfo:
                expires_at_naive = expires_at.replace(tzinfo=None)
            else:
                expires_at_naive = expires_at

            now = datetime.utcnow()
            delta = expires_at_naive - now
            minutes_until_expiry = int(delta.total_seconds() / 60)
            is_expired = delta.total_seconds() < 0
            is_expiring_soon = 0 <= minutes_until_expiry <= 5
        except Exception as e:
            logger.error(f"Error parsing expires_at: {e}")

    context = {
        'user': user_data,
        'name': user_data.get('name', 'User'),
        'given_name': user_data.get('given_name', ''),
        'family_name': user_data.get('family_name', ''),
        'email': user_data.get('email', ''),
        'preferred_username': user_data.get('preferred_username', ''),
        'subject': user_data.get('sub', ''),
        'session_info': {
            'userId': user_data.get('sub'),
            'email': user_data.get('email'),
            'name': user_data.get('name'),
            'given_name': user_data.get('given_name'),
            'family_name': user_data.get('family_name'),
            'hasAccessToken': bool(token_data.get('access_token')),
            'hasRefreshToken': bool(token_data.get('refresh_token')),
        },
        'expiry_info': {
            'expiresAt': expires_at,
            'minutesUntilExpiry': minutes_until_expiry,
            'isExpired': is_expired,
            'isExpiringSoon': is_expiring_soon,
        },
        'is_token_expired': is_expired,
        'is_token_expiring_soon': is_expiring_soon,
        # Token values for display
        'access_token': token_data.get('access_token', ''),
        'refresh_token': token_data.get('refresh_token', ''),
        'id_token': token_data.get('id_token', ''),
    }

    return render_template('auth_app/sessions.html', **context)


@auth_bp.route('/sessions/validate-token', methods=['POST'])
@login_required
def validate_token():
    """
    Validate the current access token (API endpoint).
    Route: /sessions/validate-token (POST)
    """
    token_data = session.get('scalekit_tokens', {})
    access_token = token_data.get('access_token')

    if not access_token:
        return jsonify({
            'valid': False,
            'error': 'No access token found'
        })

    try:
        client = ScalekitClient()
        user_info = client.get_user_info(access_token)

        return jsonify({
            'valid': True,
            'claims': user_info,
            'message': 'Token is valid',
            'userId': user_info.get('sub'),
            'email': user_info.get('email'),
            'name': user_info.get('name'),
            'given_name': user_info.get('given_name'),
            'family_name': user_info.get('family_name')
        })
    except Exception as e:
        logger.error(f"Token validation error: {e}")
        return jsonify({
            'valid': False,
            'error': f'Token validation failed: {str(e)}'
        })


@auth_bp.route('/sessions/refresh-token', methods=['POST'])
@login_required
def refresh_token():
    """
    Refresh the access token (API endpoint).
    Route: /sessions/refresh-token (POST)
    """
    token_data = session.get('scalekit_tokens', {})
    refresh_token = token_data.get('refresh_token')

    logger.debug(f"Token data keys in session: {list(token_data.keys()) if token_data else 'No token data'}")
    logger.debug(f"Refresh token present: {bool(refresh_token)}")

    if not refresh_token:
        return jsonify({
            'success': False,
            'error': 'No refresh token available. Make sure you requested the "offline_access" scope during authentication.'
        })

    try:
        client = ScalekitClient()
        token_response = client.refresh_access_token(refresh_token)

        # Update session with new tokens
        expires_in = token_response.get('expires_in', 3600)
        expires_at = datetime.utcnow() + timedelta(seconds=expires_in)

        session['scalekit_tokens'] = {
            'access_token': token_response.get('access_token'),
            'refresh_token': token_response.get('refresh_token', refresh_token),  # Keep old if not provided
            'id_token': token_response.get('id_token', token_data.get('id_token')),
            'expires_at': expires_at.isoformat(),
            'expires_in': expires_in,
        }

        return jsonify({
            'success': True,
            'message': 'Tokens refreshed successfully',
            'newAccessToken': token_response.get('access_token'),
            'newRefreshToken': token_response.get('refresh_token'),
            'newIdToken': token_response.get('id_token'),
        })
    except Exception as e:
        logger.error(f"Token refresh error: {e}")
        # If invalid_grant, clear the session to force re-authentication
        if 'invalid_grant' in str(e):
            logger.warning("Refresh token invalid or expired, clearing session")
            session.clear()
            return jsonify({
                'success': False,
                'error': 'Refresh token expired or invalid. Please log in again.',
                'requiresReauth': True
            }), 401
        return jsonify({
            'success': False,
            'error': f'Token refresh failed: {str(e)}'
        })


@auth_bp.route('/organization/settings')
@permission_required('organization:settings')
def organization_settings():
    """
    Protected organization settings page.
    Requires 'organization:settings' permission in the access token.
    Route: /organization/settings
    """
    user_data = session.get('scalekit_user', {})
    token_data = session.get('scalekit_tokens', {})

    # Get access token to validate and show permissions
    access_token = token_data.get('access_token')
    client = ScalekitClient()

    # Get token claims to show permissions
    claims = {}
    permissions = []
    if access_token:
        try:
            claims = client.validate_token_and_get_claims(access_token)
            permissions = (
                claims.get('permissions', []) or
                claims.get('https://scalekit.com/permissions', []) or
                claims.get('scalekit:permissions', []) or
                []
            )
        except Exception as e:
            logger.error(f"Error getting token claims: {e}")

    context = {
        'user': user_data,
        'name': user_data.get('name', 'User'),
        'email': user_data.get('email', ''),
        'permissions': permissions,
        'has_organization_settings': 'organization:settings' in permissions,
    }

    return render_template('auth_app/organization_settings.html', **context)
