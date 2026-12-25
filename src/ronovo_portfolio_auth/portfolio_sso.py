"""Log in with a portfolio account.

The app sends the player to the portfolio's /sso/authorize, which posts a short-lived token signed with the
portfolio's private key back to the app's /sso/callback. The app checks it with PORTFOLIO_SSO_PUBLIC_KEY.
The token only works in the browser that asked for it: that browser keeps a secret in a cookie, and the token
carries the secret's hash, the state.
Without PORTFOLIO_SSO_URL and PORTFOLIO_SSO_PUBLIC_KEY set, portfolio login is off and the app runs on its own.
Both sides of the token, issue() for the portfolio and verify() for the apps, live here.
"""
import base64
import hashlib
import os
import secrets
import time
from functools import lru_cache
from typing import Optional
from urllib.parse import urlencode

from flask import abort, make_response, redirect, request, url_for

ISSUER = "portfolio"
TOKEN_SECONDS = 300
CALLBACK_PATH = "sso/callback"
APP_PARAM = "app"
RETURN_PARAM = "return"
STATE_PARAM = "state"
STATE_SECONDS = 600

# Why a callback was refused: the state did not match (back button, double submit, expired cookie) or the
# token did not check out.
LOGIN_EXPIRED = "expired"
LOGIN_INVALID = "invalid"
LOGIN_MESSAGES = {
    LOGIN_EXPIRED: "Your portfolio login expired. Try again.",
    LOGIN_INVALID: "That portfolio login didn't check out. Try again.",
}


@lru_cache
def _public_key(raw: str):
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    return load_der_public_key(base64.b64decode(raw))


def enabled() -> bool:
    return bool(os.environ.get("PORTFOLIO_SSO_URL", "").strip()
                and os.environ.get("PORTFOLIO_SSO_PUBLIC_KEY", "").strip())


def portfolio_url() -> str:
    """The portfolio's address, or "" when portfolio login is off. Its /sso/me tells a page which portfolio account the
    browser is logged in to."""
    return os.environ["PORTFOLIO_SSO_URL"].strip().rstrip("/") if enabled() else ""


def state_for(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def safe_next(target) -> Optional[str]:
    """target when it is a path on this site, so a link can't bounce a login elsewhere; otherwise None"""
    target = target or ""
    on_site = (target.startswith("/") and not target.startswith("//") and target.isprintable()
               and "\\" not in target)
    return target if on_site else None


def authorize_url(app_id: str, callback_url: str, state: str) -> str:
    query = urlencode({APP_PARAM: app_id, RETURN_PARAM: callback_url, STATE_PARAM: state})
    return f"{portfolio_url()}/sso/authorize?{query}"


def new_key_pair():
    """A new signing key, and its public half as PORTFOLIO_SSO_PUBLIC_KEY holds it (base64 DER)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return key, base64.b64encode(public).decode()


def private_key_text(key) -> str:
    """A signing key as PORTFOLIO_SSO_PRIVATE_KEY holds it (base64 DER)."""
    from cryptography.hazmat.primitives import serialization
    return base64.b64encode(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption())).decode()


def load_private_key(text: str):
    from cryptography.hazmat.primitives import serialization
    return serialization.load_der_private_key(base64.b64decode(text), password=None)


def issue(key, app_id: str, user_id, username: str, state: str, seconds: int = TOKEN_SECONDS) -> str:
    """A login token for one app and the browser that sent state, signed by the portfolio."""
    import jwt
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": app_id, "sub": str(user_id), "name": username, "iat": now, "exp": now + seconds,
              "state": state, "jti": secrets.token_urlsafe(8)}
    return jwt.encode(claims, key, algorithm="RS256")


def verify(token: str, app_id: str, state: str) -> Optional[dict]:
    """The portfolio account ({"sub", "username"}) a token was issued to for this app and state, or None"""
    if not enabled() or not token:
        return None
    import jwt
    try:
        claims = jwt.decode(token, _public_key(os.environ["PORTFOLIO_SSO_PUBLIC_KEY"].strip()), algorithms=["RS256"],
                            audience=app_id, issuer=ISSUER, options={"require": ["exp", "iss", "aud", "sub", "state"]})
    except (jwt.InvalidTokenError, ValueError):
        return None
    if not claims["sub"] or claims["state"] != state:
        return None
    return {"sub": claims["sub"], "username": claims.get("name", "")}


def add_flask_routes(app, app_id: str, on_login, on_error) -> None:
    """Adds /sso/login and /sso/callback to a Flask app.

    on_login(account) runs once a token checks out, and on_error(reason) for a refused callback, with reason
    LOGIN_EXPIRED or LOGIN_INVALID. Each returns the response."""
    cookie = f"{app_id.replace('-', '_')}_sso_state"

    @app.get("/sso/login")
    def sso_login():
        if not enabled():
            abort(404)
        secret = secrets.token_urlsafe(32)
        response = redirect(authorize_url(app_id, url_for("sso_callback", _external=True), state_for(secret)))
        response.set_cookie(cookie, secret, max_age=STATE_SECONDS, path="/sso", httponly=True, samesite="Lax",
                            secure=app.config["SESSION_COOKIE_SECURE"])
        return response

    def finish_login():
        state = state_for(request.cookies.get(cookie, ""))
        if cookie not in request.cookies or not secrets.compare_digest(
                state.encode(), request.form.get(STATE_PARAM, "").encode()):
            return on_error(LOGIN_EXPIRED)
        account = verify(request.form.get("token", ""), app_id, state)
        return on_error(LOGIN_INVALID) if account is None else on_login(account)

    @app.post("/" + CALLBACK_PATH)
    def sso_callback():
        response = make_response(finish_login())
        response.delete_cookie(cookie, path="/sso")
        return response
