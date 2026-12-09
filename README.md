## Flask Scalekit Authentication Example

A simple Flask app that shows how to add secure sign-in with Scalekit (OIDC). You can use it as a starting point or as a reference to integrate enterprise-grade authentication.

What this example includes:

- The app signs users in with Scalekit using the OpenID Connect (OIDC) authorization flow.
- The `/dashboard` page is protected and redirects unauthenticated users to the login flow.
- The configuration shows how to register an OAuth 2.0 client and wire login, callback, and logout endpoints.
- The templates use Bootstrap classes so pages render well on desktop and mobile.
- After login, the dashboard displays selected ID token claims to demonstrate how to access user information.

### Prerequisites

- Python 3.8 or later is installed.
- pip is installed.
- You have a Scalekit account with an OIDC application. [Sign up](https://app.scalekit.com/)

## 🛠️ Quick start

### Step 1: Clone the repository

```bash
git clone https://github.com/scalekit-inc/scalekit-flask-auth-example.git
cd scalekit-flask-auth-example
```

### Step 2: Set up Python virtual environment

**Create and activate a virtual environment:**

On macOS/Linux:
```bash
python3 -m venv venv
source venv/bin/activate
```

On Windows:
```bash
python -m venv venv
venv\Scripts\activate
```

**Verify virtual environment is activated:**
You should see `(venv)` in your terminal prompt.

### Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

This will install:
- Flask 3.0+
- scalekit-sdk-python (Official Scalekit SDK)
- python-dotenv
- PyJWT
- cryptography

### Step 4: Configure Scalekit

**Get your Scalekit credentials:**

1. Visit [Scalekit Dashboard](https://app.scalekit.com)
2. Navigate to **Settings**
3. Copy your API credentials:
   - **Environment URL** (e.g., `https://your-env.scalekit.dev`)
   - **Client ID**
   - **Client Secret**

**Configure redirect URIs in Scalekit:**

1. In Scalekit Dashboard, go to **Authentication > Redirect URLs**
2. Add these allowed redirect URIs:
   - `http://localhost:5000/auth/callback` (required for login)
   - `http://localhost:5000` (optional, for post-logout redirect)
3. Save the changes

**Create environment configuration:**

Create a `.env` file in the project root (copy from `.env.example` if available):

```env
# Replace with your actual Scalekit credentials
SCALEKIT_ENVIRONMENT_URL=https://your-env.scalekit.dev
SCALEKIT_CLIENT_ID=skc_YOUR_CLIENT_ID
SCALEKIT_CLIENT_SECRET=YOUR_CLIENT_SECRET
SCALEKIT_REDIRECT_URI=http://localhost:5000/auth/callback

# Optional: Add scopes (default includes offline_access for refresh tokens)
# SCALEKIT_SCOPES=openid profile email offline_access

# Optional: Flask server config
FLASK_SECRET_KEY=your-random-secret-key-here
DEBUG=True
```

**Generate a secure Flask secret key:**

```bash
# On macOS/Linux
python3 -c "import secrets; print(secrets.token_hex(32))"

# On Windows
python -c "import secrets; print(secrets.token_hex(32))"
```

Copy the output and use it as your `FLASK_SECRET_KEY` value.

**Important:**
- Never commit `.env` file or secrets to source control
- Ensure the redirect URI exactly matches what is configured in Scalekit
- The `.env` file should already be in `.gitignore`

### Step 5: Run the application

```bash
python app.py
```

The application will start at `http://localhost:5000`

**Expected output:**
```
 * Serving Flask app 'app'
 * Debug mode: on
WARNING: This is a development server. Do not use it in a production deployment.
 * Running on http://127.0.0.1:5000
```

### Step 6: Try the application

1. Make sure the app is running at `http://localhost:5000`
2. Open your browser and visit `http://localhost:5000`
3. Click **"Sign in with Scalekit"**
4. Authenticate with your identity provider (configured in Scalekit)
5. After successful login, you'll be redirected to the dashboard
6. Explore the features:
   - **Dashboard** - View your user profile information (name, email, ID token claims)
   - **Sessions** - See session details, token expiry, and manage tokens
   - **Logout** - Sign out and end your session

**Troubleshooting:**

If you encounter issues:
- Check that your `.env` file has correct Scalekit credentials
- Verify redirect URIs match exactly in Scalekit Dashboard
- Ensure cookies are enabled in your browser
- Check the Flask terminal output for error messages
- Review the debug logs (set `DEBUG=True` in `.env`)

### Application routes

| Route                            | Description                 | Auth required |
| -------------------------------- | --------------------------- | ------------- |
| `/`                              | Home page with login option | No            |
| `/login`                         | Custom login page           | No            |
| `/auth/callback`                 | OIDC callback               | No            |
| `/dashboard`                     | Protected dashboard with user profile | Yes           |
| `/sessions`                      | Session management and token details | Yes           |
| `/sessions/validate-token`       | API endpoint to validate access token | Yes           |
| `/sessions/refresh-token`        | API endpoint to refresh tokens | Yes           |
| `/logout`                        | Logout and end session      | Yes           |
| `/organization/settings`         | Permission-protected page (requires `organization:settings` permission) | Yes           |

### Features

**Authentication & Authorization:**
- OAuth 2.0 / OpenID Connect (OIDC) flow using Scalekit
- Session-based authentication with automatic token refresh
- Permission-based access control using decorators
- Secure logout with Scalekit

**Token Management:**
- ID Token extraction for user profile information (name, email, given_name, family_name)
- Access Token for API authorization and permissions
- Refresh Token for automatic token renewal
- Token expiry monitoring and automatic refresh middleware

**User Interface:**
- Responsive Bootstrap 5 design
- Dashboard with user profile display
- Session management page with token details
- Token validation and refresh buttons
- Copy-to-clipboard functionality for tokens

**Developer Experience:**
- Clean separation of concerns (Blueprint pattern)
- Comprehensive error handling
- Debug logging support
- Environment-based configuration
- Official Scalekit Python SDK integration

Need help? [Contact Scalekit Support](https://docs.scalekit.com/support/contact-us/)

---

## 📚 Additional Information

### Understanding ID Token vs Access Token

This application demonstrates the proper use of different OAuth 2.0 / OIDC tokens:

**ID Token** (Primary source for user profile):
- Contains user identity information: `sub`, `email`, `name`, `given_name`, `family_name`
- Issued by the identity provider during authentication
- Used to identify the authenticated user
- Decoded in the callback handler to extract user profile data

**Access Token** (Used for authorization):
- Contains authorization information: scopes, permissions, roles
- Used to make authenticated API calls
- Validated on each protected route
- Contains custom claims like `https://scalekit.com/permissions`

**Refresh Token** (Used for token renewal):
- Used to obtain new access and ID tokens without re-authentication
- Requires `offline_access` scope during login
- Automatically used by middleware when tokens expire

The application prioritizes ID token for user profile information and access token for permissions, following OIDC best practices.

### Enable debug logging

To see detailed debug information:

1. Set `DEBUG=True` in your `.env` file (already set by default)
2. Optionally modify logging level in `app.py`:

```python
logging.basicConfig(
    level=logging.DEBUG,  # Change to INFO, WARNING, or ERROR as needed
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
```

Debug logs show:
- OAuth state parameters
- Token exchange details
- ID token claims extraction
- Session data
- Token refresh operations

### Common Issues

**Issue: "Invalid state parameter" error**
- **Cause:** Browser cookies are disabled or session is not persisting
- **Solution:** Enable cookies in your browser and ensure Flask SECRET_KEY is set

**Issue: "No refresh token available" message**
- **Cause:** `offline_access` scope not requested during authentication
- **Solution:** Add `offline_access` to `SCALEKIT_SCOPES` in `.env` file

**Issue: Name and email showing as "None" on dashboard**
- **Cause:** ID token not being decoded properly or identity provider not returning these claims
- **Solution:** Check debug logs for ID token claims. Verify your identity provider is configured to return `name`, `email`, `given_name`, and `family_name` claims

**Issue: "ModuleNotFoundError: No module named 'flask'"**
- **Cause:** Virtual environment not activated or dependencies not installed
- **Solution:** Activate venv (`source venv/bin/activate`) and run `pip install -r requirements.txt`

**Issue: Redirect URI mismatch**
- **Cause:** The redirect URI in code doesn't match Scalekit configuration
- **Solution:** Ensure `SCALEKIT_REDIRECT_URI` in `.env` exactly matches the URI configured in Scalekit Dashboard (including protocol, port, and path)

### Code structure

```
flask-example/
├── auth_app/                    # Main authentication application
│   ├── __init__.py
│   ├── views.py                 # Authentication views (Blueprint)
│   ├── scalekit_client.py       # Scalekit OAuth client
│   ├── middleware.py            # Token refresh middleware
│   └── decorators.py            # Authentication decorators
├── templates/                   # HTML templates
│   └── auth_app/
│       ├── index.html           # Home page
│       ├── login.html           # Login page
│       ├── dashboard.html       # User dashboard
│       ├── sessions.html        # Session management
│       ├── organization_settings.html  # Permission-protected page
│       ├── permission_denied.html      # Access denied page
│       └── error.html           # Error page
├── app.py                       # Flask application factory
├── requirements.txt             # Python dependencies
├── .env.example                 # Environment variables template
├── .gitignore
└── README.md                    # This file
```

#### Dependencies

- Flask 3.0+
- **scalekit-sdk-python** (Official Scalekit Python SDK)
- python-dotenv (for environment variable management)
- PyJWT (for token validation)
- cryptography (for security)

See `requirements.txt` for exact versions.

#### Scalekit SDK Methods Used

This application uses the official Scalekit Python SDK for all authentication operations:

- `ScalekitClient.get_authorization_url()` - Generate OAuth authorization URL
- `ScalekitClient.authenticate_with_code()` - Exchange code for tokens
- `ScalekitClient.validate_access_token_and_get_claims()` - Validate tokens and extract permissions
- `ScalekitClient.refresh_access_token()` - Refresh expired tokens
- `ScalekitClient.get_logout_url()` - Generate logout URL

#### Support

- Read the Scalekit docs: [Documentation](https://docs.scalekit.com).
- Read the Flask docs: [Documentation](https://flask.palletsprojects.com).

#### License 📄

This project is for demonstration and learning. Refer to dependency licenses for production use.
