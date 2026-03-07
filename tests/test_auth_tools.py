"""Phase 1: Authentication tool tests (3 tests)."""

# pylint: disable=missing-function-docstring

import json
from unittest.mock import patch


async def test_check_auth_status_with_token(mcp_client):
    result = (await mcp_client.call_tool("check_auth_status")).content[0].text
    assert "Authentication token found" in result


async def test_debug_session_loading_with_token(mcp_client):
    result = (await mcp_client.call_tool("debug_session_loading")).content[0].text
    assert "Token found in keyring" in result
    assert "length:" in result


async def test_setup_authentication(mcp_client):
    result = (await mcp_client.call_tool("setup_authentication")).content[0].text
    assert "Authentication" in result
    assert "\n" in result  # multi-line instructions
    assert "get_accounts" in result


async def test_authenticate_with_google_success(mcp_client):
    with patch(
        "monarch_mcp.server.authenticate_with_google_oauth",
        return_value={"success": True, "message": "ok"},
    ):
        result = (
            (await mcp_client.call_tool("authenticate_with_google")).content[0].text
        )
    payload = json.loads(result)
    assert payload["success"] is True
    assert payload["message"] == "ok"


async def test_authenticate_with_google_failure(mcp_client):
    with patch(
        "monarch_mcp.server.authenticate_with_google_oauth",
        side_effect=RuntimeError("playwright missing"),
    ):
        result = (
            (await mcp_client.call_tool("authenticate_with_google")).content[0].text
        )
    payload = json.loads(result)
    assert payload["success"] is False
    assert "playwright missing" in payload["message"]


async def test_start_auth_via_url_success(mcp_client):
    with patch(
        "monarch_mcp.server.trigger_auth_flow",
        return_value="https://auth.example.com",
    ):
        result = (
            (await mcp_client.call_tool("start_auth_via_url")).content[0].text
        )
    assert "Authentication flow started" in result
    assert "https://auth.example.com" in result


async def test_get_auth_state(mcp_client):
    with patch(
        "monarch_mcp.server.secure_session.load_token",
        return_value="tok-123",
    ), patch(
        "monarch_mcp.server.secure_session.token_source",
        return_value="keyring",
    ), patch(
        "monarch_mcp.server.secure_session.encrypted_file_store_status",
        return_value={"path": "/tmp/token.enc", "exists": False, "enabled": False},
    ), patch(
        "monarch_mcp.server.get_auth_flow_status",
        return_value={"active": False, "url": None, "bind_host": None, "port": None, "started_at": None},
    ):
        result = (await mcp_client.call_tool("get_auth_state")).content[0].text

    payload = json.loads(result)
    assert payload["authenticated"] is True
    assert payload["token_source"] == "keyring"


async def test_clear_authentication(mcp_client):
    with patch("monarch_mcp.server.secure_session.delete_token") as mock_delete:
        result = (await mcp_client.call_tool("clear_authentication")).content[0].text
    mock_delete.assert_called_once()
    assert "cleared" in result.lower()


async def test_submit_mfa_code_from_gmail_success(mcp_client):
    with patch(
        "monarch_mcp.server.fetch_latest_monarch_mfa_code_from_gmail",
        return_value="123456",
    ), patch(
        "monarch_mcp.server.submit_pending_mfa_code",
        return_value={"success": True},
    ) as mock_submit:
        result = (
            await mcp_client.call_tool(
                "submit_mfa_code_from_gmail",
                {"auth_session_id": "session-123"},
            )
        ).content[0].text
    mock_submit.assert_called_once_with(auth_session_id="session-123", code="123456")
    assert "submitted successfully" in result


async def test_submit_mfa_code_from_gmail_failure(mcp_client):
    with patch(
        "monarch_mcp.server.fetch_latest_monarch_mfa_code_from_gmail",
        side_effect=RuntimeError("No unread Monarch MFA emails found."),
    ):
        result = (
            await mcp_client.call_tool(
                "submit_mfa_code_from_gmail",
                {"auth_session_id": "session-123"},
            )
        ).content[0].text
    assert "Failed to submit MFA code from Gmail" in result
    assert "No unread Monarch MFA emails found." in result
