"""
Custom middleware for Scalekit token refresh and session management.
Uses session-based storage.
"""
import logging
from datetime import datetime, timedelta
from flask import session, request
from auth_app.scalekit_client import ScalekitClient

logger = logging.getLogger(__name__)


class TokenRefreshMiddleware:
    """
    Middleware that automatically refreshes expired Scalekit access tokens.
    Uses session-based storage.

    This middleware:
    1. Checks if the user has an active Scalekit session
    2. Validates if the access token is expired or about to expire
    3. Automatically refreshes the token if needed
    4. Updates the session with new token information
    """

    @staticmethod
    def process_request():
        """
        Process each request to check and refresh tokens if needed.
        """
        # Skip token refresh for unauthenticated users
        if not session.get('scalekit_user'):
            return None

        # Skip token refresh for certain paths
        skip_paths = ['/login', '/auth/callback', '/logout', '/static/', '/sessions/refresh-token']
        if any(request.path.startswith(path) for path in skip_paths):
            return None

        try:
            # Get token data from session
            token_data = session.get('scalekit_tokens', {})
            if not token_data:
                return None

            # Check if token is expired or about to expire
            expires_at_str = token_data.get('expires_at')
            if not expires_at_str:
                return None

            try:
                # Parse ISO format datetime
                expires_at = datetime.fromisoformat(expires_at_str.replace('Z', '+00:00'))
                # Make timezone-naive for comparison
                if expires_at.tzinfo:
                    expires_at = expires_at.replace(tzinfo=None)
            except Exception as e:
                logger.error(f"Error parsing expires_at: {e}")
                return None

            # Check if token is expired or expiring soon (within 5 minutes)
            buffer_time = timedelta(minutes=5)
            if datetime.utcnow() + buffer_time >= expires_at:
                # Token is expired or expiring soon, try to refresh it
                refresh_token = token_data.get('refresh_token')
                if refresh_token:
                    try:
                        logger.info("Refreshing token automatically")
                        client = ScalekitClient()
                        token_response = client.refresh_access_token(refresh_token)

                        # Update session with new tokens
                        expires_in = token_response.get('expires_in', 3600)
                        new_expires_at = datetime.utcnow() + timedelta(seconds=expires_in)

                        session['scalekit_tokens'] = {
                            'access_token': token_response.get('access_token'),
                            'refresh_token': token_response.get('refresh_token', refresh_token),
                            'id_token': token_response.get('id_token', token_data.get('id_token')),
                            'expires_at': new_expires_at.isoformat(),
                            'expires_in': expires_in,
                        }

                        logger.info("Token refreshed successfully")
                    except Exception as e:
                        logger.error(f"Failed to refresh token: {e}")
                        # If refresh fails, clear session and require re-authentication
                        # This handles cases where refresh token is expired/revoked
                        if 'invalid_grant' in str(e):
                            logger.warning("Refresh token invalid or expired, clearing session")
                            session.clear()
                else:
                    logger.warning("No refresh token available")

        except Exception as e:
            logger.error(f"Error in token refresh middleware: {e}")

        return None
