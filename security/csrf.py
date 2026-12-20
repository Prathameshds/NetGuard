"""CSRF protection for state-changing API requests.

The server stores a random token in the (HttpOnly, SameSite=Strict) session and
embeds it in each page. Every POST, PUT, PATCH or DELETE under /api must echo it
in the X-CSRF-Token header. A cross-site page cannot read the token, so it cannot
forge a request, even though the app has no login.
"""
import hmac
import secrets

from flask import request, session

TOKEN_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def is_valid_request_token() -> bool:
    expected = session.get("csrf_token")
    supplied = request.headers.get(TOKEN_HEADER, "")
    if not expected or not supplied:
        return False
    return hmac.compare_digest(expected, supplied)
