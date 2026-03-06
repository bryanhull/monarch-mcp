"""
Secure session management for Monarch Money MCP Server using keyring.
"""

import logging
import os
import base64
import hashlib
from pathlib import Path
from typing import Optional

import keyring
try:
    from cryptography.fernet import Fernet, InvalidToken
except Exception:  # pylint: disable=broad-exception-caught
    Fernet = None  # type: ignore[assignment]
    InvalidToken = Exception  # type: ignore[assignment]
from monarchmoney import MonarchMoney, LoginFailedException
from gql.transport.exceptions import TransportServerError

logger = logging.getLogger(__name__)

# Keyring service identifiers
KEYRING_SERVICE = "com.mcp.monarch-mcp"
KEYRING_USERNAME = "monarch-token"


class SecureMonarchSession:
    """Manages Monarch Money sessions securely using the system keyring."""

    def __init__(self) -> None:
        self._fallback_token: Optional[str] = None
        self._last_token_source = "none"

    def save_token(self, token: str) -> None:
        """Save the authentication token to the system keyring."""
        try:
            keyring.set_password(KEYRING_SERVICE, KEYRING_USERNAME, token)
            logger.info("Token saved securely to keyring")
            self._fallback_token = token
            self._last_token_source = "keyring"

            # Clean up any old insecure files
            self._cleanup_old_session_files()

        except Exception as e:
            self._fallback_token = token
            self._last_token_source = "memory"
            logger.warning(
                "Keyring unavailable; using process-local token fallback (not persisted): %s",
                e,
            )
            self._save_encrypted_file_token(token)

    def load_token(self) -> Optional[str]:
        """Load the authentication token from the system keyring."""
        try:
            token = keyring.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
            if token:
                logger.info("Token loaded from keyring")
                self._fallback_token = token
                self._last_token_source = "keyring"
                return token
            logger.info("No token found in keyring")
            file_token = self._load_encrypted_file_token()
            if file_token:
                self._fallback_token = file_token
                self._last_token_source = "file"
                return file_token
            if self._fallback_token:
                self._last_token_source = "memory"
            return self._fallback_token
        except Exception as e:  # pylint: disable=broad-exception-caught
            file_token = self._load_encrypted_file_token()
            if file_token:
                logger.warning(
                    "Failed to load token from keyring; using encrypted file fallback: %s",
                    e,
                )
                self._fallback_token = file_token
                self._last_token_source = "file"
                return file_token
            if self._fallback_token:
                logger.warning(
                    "Failed to load token from keyring; using process-local token fallback: %s",
                    e,
                )
                self._last_token_source = "memory"
                return self._fallback_token
            logger.error("Failed to load token from keyring: %s", e)
            self._last_token_source = "none"
            return None

    def delete_token(self) -> None:
        """Delete the authentication token from the system keyring."""
        self._fallback_token = None
        self._last_token_source = "none"
        try:
            keyring.delete_password(KEYRING_SERVICE, KEYRING_USERNAME)
            logger.info("Token deleted from keyring")

            # Also clean up any old insecure files
            self._cleanup_old_session_files()

        except keyring.errors.PasswordDeleteError:
            logger.info("No token found in keyring to delete")
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to delete token from keyring: %s", e)
        self._delete_encrypted_file_token()

    def get_authenticated_client(self) -> Optional[MonarchMoney]:
        """Get an authenticated MonarchMoney client."""
        token = self.load_token()
        if not token:
            return None

        try:
            client = MonarchMoney(token=token)
            logger.info("MonarchMoney client created with stored token")
            return client
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to create MonarchMoney client: %s", e)
            return None

    def save_authenticated_session(self, mm: MonarchMoney) -> None:
        """Save the session from an authenticated MonarchMoney instance."""
        if mm.token:
            self.save_token(mm.token)
        else:
            logger.warning("MonarchMoney instance has no token to save")

    def _cleanup_old_session_files(self) -> None:
        """Clean up old insecure session files."""
        cleanup_paths = [
            ".mm/mm_session.pickle",
            "monarch_session.json",
            ".mm",  # Remove the entire directory if empty
        ]

        for path in cleanup_paths:
            try:
                if os.path.exists(path):
                    if os.path.isfile(path):
                        os.remove(path)
                        logger.info("Cleaned up old insecure session file: %s", path)
                    elif os.path.isdir(path) and not os.listdir(path):
                        os.rmdir(path)
                        logger.info("Cleaned up empty session directory: %s", path)
            except Exception as e:  # pylint: disable=broad-exception-caught
                logger.warning("Could not clean up %s: %s", path, e)

    def token_source(self) -> str:
        """Return where the current token was loaded from."""
        return self._last_token_source

    def encrypted_file_store_status(self) -> dict[str, object]:
        """Return status of encrypted token fallback store."""
        path = self._token_store_path()
        key = self._store_key()
        return {
            "path": str(path),
            "exists": path.exists(),
            "enabled": key is not None,
        }

    @staticmethod
    def _token_store_path() -> Path:
        override = os.getenv("MONARCH_TOKEN_STORE_PATH", "").strip()
        if override:
            return Path(override).expanduser()
        return Path.home() / ".config" / "monarch-mcp" / "token.enc"

    @staticmethod
    def _store_key() -> Optional[bytes]:
        secret = os.getenv("MONARCH_TOKEN_ENCRYPTION_SECRET", "")
        secret = secret.strip()
        if not secret:
            return None
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            secret.encode("utf-8"),
            b"monarch-mcp-token-store-v1",
            390000,
            dklen=32,
        )
        return base64.urlsafe_b64encode(derived)

    def _save_encrypted_file_token(self, token: str) -> None:
        key = self._store_key()
        if not key:
            return
        if Fernet is None:
            logger.warning("Encrypted token store disabled: cryptography is unavailable")
            return
        path = self._token_store_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            ciphertext = Fernet(key).encrypt(token.encode("utf-8"))
            path.write_bytes(ciphertext)
            logger.info("Saved token to encrypted fallback store: %s", path)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            logger.warning("Failed to save encrypted token fallback: %s", exc)

    def _load_encrypted_file_token(self) -> Optional[str]:
        key = self._store_key()
        if not key or Fernet is None:
            return None
        path = self._token_store_path()
        if not path.exists():
            return None
        try:
            token = Fernet(key).decrypt(path.read_bytes()).decode("utf-8")
            logger.info("Token loaded from encrypted fallback store")
            return token
        except InvalidToken:
            logger.warning("Encrypted fallback token could not be decrypted; deleting store")
            self._delete_encrypted_file_token()
            return None
        except Exception as exc:  # pylint: disable=broad-exception-caught
            logger.warning("Failed to load encrypted token fallback: %s", exc)
            return None

    def _delete_encrypted_file_token(self) -> None:
        path = self._token_store_path()
        try:
            if path.exists():
                path.unlink()
        except Exception as exc:  # pylint: disable=broad-exception-caught
            logger.warning("Failed to delete encrypted fallback token: %s", exc)


def is_auth_error(exc: Exception) -> bool:
    """Return True if the exception signals an expired or invalid auth token.

    Covers the two concrete error paths from the monarchmoney / gql stack:

    1. Expired token on a GraphQL call -> gql raises
       ``TransportServerError`` with ``.code == 401`` or ``.code == 403``.
    2. Token/headers never set -> monarchmoney raises
       ``LoginFailedException``.

    For 403 responses, we distinguish genuine auth failures from WAF
    (Web Application Firewall) blocks.  Monarch's WAF returns 403 with
    an HTML body when it rejects input containing patterns like
    ``<script>`` tags.  These are NOT auth errors and must not trigger
    token deletion / re-auth.

    gql wraps the underlying ``aiohttp.ClientResponseError`` as the
    ``__cause__`` of the ``TransportServerError``.  The cause carries
    the original response headers, letting us check ``Content-Type``:
    API auth errors return ``application/json``; WAF blocks return
    ``text/html``.
    """
    if isinstance(exc, TransportServerError):
        code = getattr(exc, "code", None)
        if code == 401:
            return True
        if code == 403:
            cause = exc.__cause__
            if cause is not None:
                headers = getattr(cause, "headers", None) or {}
                content_type = str(headers.get("content-type", "")).lower()
                if "application/json" not in content_type:
                    logger.warning(
                        "403 with content-type %r — likely WAF block, not auth error",
                        content_type,
                    )
                    return False
            return True
    if isinstance(exc, LoginFailedException):
        return True
    return False


# Global session manager instance
secure_session = SecureMonarchSession()
