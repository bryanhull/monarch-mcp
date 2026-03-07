"""Tests for Gmail-based MFA code retrieval."""

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from unittest.mock import patch

import pytest

from monarch_mcp.mfa_email import fetch_latest_monarch_mfa_code_from_gmail


class _FakeImap:
    def __init__(self, messages: dict[bytes, bytes]):
        self._messages = messages

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def login(self, email_address: str, app_password: str):
        return ("OK", [b"logged-in"])

    def select(self, mailbox: str, readonly: bool = True):
        return ("OK", [b"1"])

    def search(self, charset, criteria: str):
        return ("OK", [b"1 2"])

    def fetch(self, msg_id: bytes, query: str):
        raw = self._messages.get(msg_id)
        if raw is None:
            return ("NO", [])
        return ("OK", [(b"RFC822", raw)])


def _build_email(subject: str, body: str, date_value: datetime) -> bytes:
    msg = EmailMessage()
    msg["From"] = "no-reply@monarchmoney.com"
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    msg["Date"] = date_value.strftime("%a, %d %b %Y %H:%M:%S +0000")
    msg.set_content(body)
    return msg.as_bytes()


def test_fetch_mfa_code_missing_email(monkeypatch):
    monkeypatch.delenv("MONARCH_GMAIL_EMAIL", raising=False)
    monkeypatch.delenv("MONARCH_EMAIL", raising=False)
    monkeypatch.setenv("MONARCH_GMAIL_APP_PASSWORD", "app-pass")
    with pytest.raises(RuntimeError, match="MONARCH_GMAIL_EMAIL"):
        fetch_latest_monarch_mfa_code_from_gmail()


def test_fetch_mfa_code_missing_app_password(monkeypatch):
    monkeypatch.setenv("MONARCH_GMAIL_EMAIL", "user@example.com")
    monkeypatch.delenv("MONARCH_GMAIL_APP_PASSWORD", raising=False)
    with pytest.raises(RuntimeError, match="MONARCH_GMAIL_APP_PASSWORD"):
        fetch_latest_monarch_mfa_code_from_gmail()


def test_fetch_mfa_code_success(monkeypatch):
    now = datetime.now(timezone.utc)
    old_msg = _build_email(
        subject="Your code",
        body="Use 111111 to sign in.",
        date_value=now - timedelta(minutes=30),
    )
    recent_msg = _build_email(
        subject="Monarch verification",
        body="Your verification code is 654321.",
        date_value=now - timedelta(minutes=2),
    )
    fake_imap = _FakeImap({b"1": old_msg, b"2": recent_msg})

    monkeypatch.setenv("MONARCH_GMAIL_EMAIL", "user@example.com")
    monkeypatch.setenv("MONARCH_GMAIL_APP_PASSWORD", "app-pass")
    with patch("monarch_mcp.mfa_email.imaplib.IMAP4_SSL", return_value=fake_imap):
        code = fetch_latest_monarch_mfa_code_from_gmail(lookback_minutes=10)

    assert code == "654321"
