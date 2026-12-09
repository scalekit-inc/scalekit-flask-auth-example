"""
Scalekit OAuth 2.0 / OIDC client implementation using official Scalekit SDK.
Handles authentication flows, token management, and user info retrieval.
"""
import logging
from datetime import datetime, timedelta
from flask import current_app
from scalekit import ScalekitClient as SDKClient
from scalekit.common.scalekit import (
    AuthorizationUrlOptions,
    CodeAuthenticationOptions,
    TokenValidationOptions,
)

logger = logging.getLogger(__name__)


class ScalekitClient:
    """
    Client for interacting with Scalekit OAuth 2.0 / OIDC endpoints.

    This class handles:
    - Authorization URL generation
    - Token exchange
    - Token refresh
    - User info retrieval
    - Token validation
    """

    def __init__(self):
        """
        Initialize Scalekit client using official SDK.
        """
        self.domain = current_app.config['SCALEKIT_ENVIRONMENT_URL']
        self.client_id = current_app.config['SCALEKIT_CLIENT_ID']
        self.client_secret = current_app.config['SCALEKIT_CLIENT_SECRET']
        self.redirect_uri = current_app.config['SCALEKIT_REDIRECT_URI']
        scopes = current_app.config.get('SCALEKIT_SCOPES', '')
        self.scopes = scopes.split() if scopes else ['openid', 'profile', 'email', 'offline_access']

        # Initialize official Scalekit SDK client
        self.sdk_client = SDKClient(
            env_url=self.domain,
            client_id=self.client_id,
            client_secret=self.client_secret
        )

    def get_authorization_url(self, state=None):
        """
        Generate the authorization URL for OAuth 2.0 login flow using Scalekit SDK.

        SDK Method Used: ScalekitClient.get_authorization_url()

        Args:
            state: Optional state parameter for CSRF protection

        Returns:
            str: Authorization URL to redirect user to
        """
        options = AuthorizationUrlOptions()
        options.state = state
        options.scopes = self.scopes

        # Use official SDK method
        auth_url = self.sdk_client.get_authorization_url(
            redirect_uri=self.redirect_uri,
            options=options
        )

        return auth_url

    def exchange_code_for_tokens(self, code):
        """
        Exchange authorization code for access and refresh tokens using Scalekit SDK.

        SDK Method Used: ScalekitClient.authenticate_with_code()

        Args:
            code: Authorization code from OAuth callback

        Returns:
            dict: Token response containing access_token, refresh_token, expires_in, etc.

        Raises:
            Exception: If token exchange fails
        """
        try:
            options = CodeAuthenticationOptions()

            # Use official SDK method (returns dict)
            token_response = self.sdk_client.authenticate_with_code(
                code=code,
                redirect_uri=self.redirect_uri,
                options=options
            )

            # SDK returns dict with access_token, refresh_token, id_token, etc.
            # Ensure we have expires_in (default to 3600 if not present)
            if 'expires_in' not in token_response:
                token_response['expires_in'] = 3600

            return token_response

        except Exception as e:
            logger.error(f"Token exchange failed: {e}")
            raise Exception(f"Failed to exchange code for tokens: {str(e)}")

    def refresh_access_token(self, refresh_token):
        """
        Refresh an expired access token using the refresh token via Scalekit SDK.

        SDK Method Used: ScalekitClient.refresh_access_token()

        Args:
            refresh_token: The refresh token from previous authentication

        Returns:
            dict: New token response containing updated access_token, etc.

        Raises:
            Exception: If token refresh fails
        """
        try:
            # Use official SDK method (returns dict with access_token and refresh_token)
            token_response = self.sdk_client.refresh_access_token(refresh_token)

            # SDK returns dict with access_token and refresh_token
            # Ensure we have expires_in (default to 3600 if not present)
            if 'expires_in' not in token_response:
                token_response['expires_in'] = 3600

            # Preserve old refresh_token if new one not provided
            if 'refresh_token' not in token_response or not token_response['refresh_token']:
                token_response['refresh_token'] = refresh_token

            return token_response

        except Exception as e:
            logger.error(f"Token refresh failed: {e}")
            raise Exception(f"Failed to refresh access token: {str(e)}")

    def get_user_info(self, access_token):
        """
        Retrieve user information from access token claims using Scalekit SDK.

        SDK Method Used: ScalekitClient.validate_access_token_and_get_claims()

        Args:
            access_token: Valid OAuth 2.0 access token

        Returns:
            dict: User information including email, name, roles, permissions, etc.

        Raises:
            Exception: If user info retrieval fails
        """
        try:
            # Use SDK to validate token and get claims (which includes user info)
            validation_options = TokenValidationOptions()
            claims = self.sdk_client.validate_access_token_and_get_claims(
                token=access_token,
                options=validation_options
            )

            # Claims contain user information
            # Ensure claims is a proper dict (SDK sometimes returns dict_items)
            if not isinstance(claims, dict):
                claims = dict(claims)
            return claims

        except Exception as e:
            logger.error(f"User info retrieval failed: {e}")
            raise Exception(f"Failed to retrieve user info: {str(e)}")

    def is_token_expired(self, expires_at):
        """
        Check if a token has expired.

        Args:
            expires_at: DateTime when the token expires

        Returns:
            bool: True if token is expired or expires within 5 minutes
        """
        if not expires_at:
            return True

        # Consider token expired if it expires within 5 minutes
        buffer_time = timedelta(minutes=5)
        return datetime.utcnow() + buffer_time >= expires_at

    def logout(self, access_token):
        """
        Get logout URL using Scalekit SDK.

        SDK Method Used: ScalekitClient.get_logout_url()

        Args:
            access_token: Current access token (not used in SDK, but kept for compatibility)

        Returns:
            str: Logout URL (caller should redirect user to this URL)
        """
        try:
            from scalekit.common.scalekit import LogoutUrlOptions

            options = LogoutUrlOptions()
            # Get the base URL from redirect_uri (e.g., http://localhost:5000)
            # Split by '/auth/callback' and take the first part
            base_url = self.redirect_uri.split('/auth/callback')[0]
            options.post_logout_redirect_uri = base_url

            logger.debug(f"Logout redirect URI: {base_url}")

            # Use official SDK method to get logout URL
            logout_url = self.sdk_client.get_logout_url(options)
            return logout_url

        except Exception as e:
            logger.error(f"Logout URL generation failed: {e}")
            # Fallback to basic logout URL
            return f"{self.domain}/oidc/logout"

    def validate_token_and_get_claims(self, access_token):
        """
        Validate access token using Scalekit SDK and get claims including permissions.

        SDK Method Used: ScalekitClient.validate_access_token_and_get_claims()

        Args:
            access_token: OAuth 2.0 access token to validate

        Returns:
            dict: Token claims including permissions, roles, etc.

        Raises:
            Exception: If token validation fails
        """
        try:
            # Use official SDK method for token validation
            validation_options = TokenValidationOptions()
            claims = self.sdk_client.validate_access_token_and_get_claims(
                token=access_token,
                options=validation_options
            )

            # Ensure claims is a proper dict (SDK sometimes returns dict_items)
            if not isinstance(claims, dict):
                claims = dict(claims)
            logger.debug(f"Token validated using Scalekit SDK. Claims keys: {list(claims.keys()) if claims else 'None'}")
            return claims

        except Exception as e:
            logger.error(f"Token validation failed: {e}")
            raise Exception(f"Failed to validate token: {str(e)}")

    def has_permission(self, access_token, permission):
        """
        Check if the access token has a specific permission.

        Args:
            access_token: OAuth 2.0 access token
            permission: Permission name to check (e.g., 'organization:settings')

        Returns:
            bool: True if user has the permission
        """
        try:
            claims = self.validate_token_and_get_claims(access_token)

            # Check permissions in various possible claim locations
            permissions = (
                claims.get('permissions', []) or
                claims.get('https://scalekit.com/permissions', []) or
                claims.get('scalekit:permissions', []) or
                []
            )

            # Also check in scope if permissions not found
            if not permissions:
                scope = claims.get('scope', '')
                if isinstance(scope, str):
                    permissions = scope.split()

            has_permission = permission in permissions
            logger.debug(f"Permission check: {permission} = {has_permission} (found permissions: {permissions})")

            return has_permission

        except Exception as e:
            logger.error(f"Error checking permission: {e}")
            return False
