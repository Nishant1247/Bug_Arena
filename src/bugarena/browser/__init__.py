"""Isolated browser discovery, RFC 6455 CDP client, [mcp_<browser>] cursors, and access gate."""

from bugarena.browser import live_session
from bugarena.browser.cdp import CDPClient, CDPError
from bugarena.browser.cursor import (
    AccessPolicy,
    AuthorizationError,
    BrowserCursor,
    CursorIsolationError,
)
from bugarena.browser.discovery import BrowserInstall, discover_browsers
from bugarena.browser.live_session import (
    LiveSessionRegistry,
    end_session,
    get_live_cursor,
    get_or_launch,
    list_run_cursors,
)
from bugarena.browser.questionnaire import QUESTIONNAIRE_ITEMS, SessionManager

__all__ = [
    "QUESTIONNAIRE_ITEMS",
    "AccessPolicy",
    "AuthorizationError",
    "BrowserCursor",
    "BrowserInstall",
    "CDPClient",
    "CDPError",
    "CursorIsolationError",
    "LiveSessionRegistry",
    "SessionManager",
    "discover_browsers",
    "end_session",
    "get_live_cursor",
    "get_or_launch",
    "list_run_cursors",
    "live_session",
]
