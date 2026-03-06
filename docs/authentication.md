# Authentication Architecture

Technical details on how the Monarch MCP Server handles authentication, session management, and security.

## Authentication Flow

1. On startup the server checks for a token in the system keyring
2. If no token is found, an HTTP auth server is started and the browser is opened to a login page
3. The user signs in (with MFA if enabled); the token is saved to the keyring
4. The temporary auth server shuts down automatically
5. If a token later expires, the same flow is re-triggered on the next tool call

## Session Management

- Tokens are stored securely in the system keyring (service: `com.mcp.monarch-mcp`)
- If keyring is unavailable, the server can use an encrypted file fallback store
  (enabled by setting `MONARCH_TOKEN_ENCRYPTION_SECRET`)
- The monarchmoneycommunity library hardwires `trusted_device=True`, which produces long-lived tokens that last weeks to months
- Sessions persist across Claude Desktop restarts
- Expired tokens are detected automatically and cleared, triggering re-authentication

## Security

- Credentials are entered in your local browser, never transmitted through Claude Desktop
- By default the auth server binds to `127.0.0.1` only (not accessible from the network)
- MFA/2FA fully supported
- Token stored in the OS keyring, not in plain-text files

## Remote URL Auth (Headless / Zo)

For headless environments, you can start auth and get a browser URL via MCP:

- Call tool `start_auth_via_url`
- Open the returned URL on any device/browser
- Complete sign-in and MFA, then retry `get_accounts`

Optional environment variables:

- `MONARCH_AUTH_BIND_HOST` (default: `127.0.0.1`)
- `MONARCH_AUTH_PORT` (default: random free port)
- `MONARCH_AUTH_PUBLIC_URL` (optional URL shown to users instead of local bind URL)
- `MONARCH_TOKEN_ENCRYPTION_SECRET` (required to enable encrypted fallback token store)
- `MONARCH_TOKEN_STORE_PATH` (optional path to encrypted fallback token file)

Example:

```bash
MONARCH_AUTH_BIND_HOST=0.0.0.0 \
MONARCH_AUTH_PORT=8765 \
MONARCH_AUTH_PUBLIC_URL=https://your-hostname.example.com \
python -m monarch_mcp
```

## Fallback: CLI Login

For headless environments where a browser is not available, run:

```bash
python login_setup.py
```

This authenticates interactively in the terminal and stores the token in the same keyring location.

## Google OAuth Login

If your Monarch account uses Google sign-in, you can use:

```bash
python google_login.py
```

Or call the MCP tool `authenticate_with_google`.
This opens a browser, captures the Monarch `Token` auth header on Monarch domains,
and stores it in the same system keyring location.
