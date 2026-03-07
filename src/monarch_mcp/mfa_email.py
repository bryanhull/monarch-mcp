"""Utilities for retrieving Monarch MFA codes from Gmail."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from email.message import Message
from email.policy import default
from email.utils import parsedate_to_datetime
import imaplib
import os
import re

_DEFAULT_GMAIL_IMAP_HOST = "imap.gmail.com"
_DEFAULT_MFA_FROM = "no-reply@monarchmoney.com"
_MFA_CODE_PATTERN = re.compile(r"(?<!\d)(\d{6})(?!\d)")


def _decode_message_text(msg: Message) -> str:
    """Extract plain text from a message body."""
    parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            content_type = part.get_content_type().lower()
            if content_type not in ("text/plain", "text/html"):
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="replace")
            if content_type == "text/html":
                decoded = re.sub(r"<[^>]+>", " ", decoded)
            parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            parts.append(payload.decode(charset, errors="replace"))
    return "\n".join(parts)


def _extract_mfa_code(msg: Message) -> str | None:
    """Extract a 6-digit MFA code from subject/body."""
    subject = str(msg.get("Subject", ""))
    subject_match = _MFA_CODE_PATTERN.search(subject)
    if subject_match:
        return subject_match.group(1)

    body_text = _decode_message_text(msg)
    body_match = _MFA_CODE_PATTERN.search(body_text)
    if body_match:
        return body_match.group(1)
    return None


def _is_recent_enough(msg: Message, cutoff: datetime) -> bool:
    """Check message Date header is newer than cutoff."""
    date_header = msg.get("Date")
    if not date_header:
        return False
    parsed = parsedate_to_datetime(date_header)
    if parsed is None:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed >= cutoff


def fetch_latest_monarch_mfa_code_from_gmail(lookback_minutes: int = 10) -> str:
    """Read recent unread Monarch MFA email from Gmail and return the code."""
    if lookback_minutes < 1:
        raise RuntimeError("lookback_minutes must be at least 1.")

    email_address = (os.getenv("MONARCH_GMAIL_EMAIL") or os.getenv("MONARCH_EMAIL") or "").strip()
    app_password = (os.getenv("MONARCH_GMAIL_APP_PASSWORD") or "").strip()
    imap_host = (os.getenv("MONARCH_GMAIL_IMAP_HOST") or _DEFAULT_GMAIL_IMAP_HOST).strip()
    mfa_from = (os.getenv("MONARCH_MFA_EMAIL_FROM") or _DEFAULT_MFA_FROM).strip()

    if not email_address:
        raise RuntimeError("Set MONARCH_GMAIL_EMAIL (or MONARCH_EMAIL) for Gmail MFA retrieval.")
    if not app_password:
        raise RuntimeError("Set MONARCH_GMAIL_APP_PASSWORD (Gmail app password) for MFA retrieval.")

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    since_date = (cutoff - timedelta(days=1)).strftime("%d-%b-%Y")

    with imaplib.IMAP4_SSL(imap_host) as imap_conn:
        imap_conn.login(email_address, app_password)
        status, _ = imap_conn.select("INBOX", readonly=True)
        if status != "OK":
            raise RuntimeError("Failed to open Gmail INBOX.")

        criteria = f'(UNSEEN FROM "{mfa_from}" SINCE {since_date})'
        status, data = imap_conn.search(None, criteria)
        if status != "OK" or not data or not data[0]:
            raise RuntimeError("No unread Monarch MFA emails found.")

        message_ids = data[0].split()
        for msg_id in reversed(message_ids):
            fetch_status, msg_data = imap_conn.fetch(msg_id, "(RFC822)")
            if fetch_status != "OK" or not msg_data:
                continue
            raw = msg_data[0][1]
            if not isinstance(raw, bytes):
                continue
            msg = message_from_bytes(raw, policy=default)
            if not _is_recent_enough(msg, cutoff):
                continue
            code = _extract_mfa_code(msg)
            if code:
                return code

    raise RuntimeError("No recent Monarch MFA code found in unread Gmail messages.")
