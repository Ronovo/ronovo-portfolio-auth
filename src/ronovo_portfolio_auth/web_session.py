"""Login sessions in a Flask app: the signing key and cookie, form protection, who is logged in to one of the app's own
accounts, and a first portfolio login waiting for the player to choose an account."""
import os
import secrets
import time
from datetime import timedelta
from pathlib import Path
from typing import Optional

from flask import Flask, abort, g, request, session

from ronovo_portfolio_auth.accounts import Account, AccountError, Accounts

LOGIN_LIFETIME = timedelta(days=30)
CHOICE_SECONDS = 600
CHOICE_EXPIRED = "Log in with your portfolio account again."


def _secret_key(name: str, data_dir) -> str:
    """The key from the environment, or one made once and kept in the data folder. It is linked into place, so server
    processes starting together can't each make their own."""
    key = os.environ.get(f"{name.upper()}_SECRET_KEY")
    if key:
        return key
    path = Path(data_dir, "secret_key")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(f"secret_key.{secrets.token_hex(8)}")
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(secrets.token_hex(32))
        try:
            os.link(temp, path)
        except FileExistsError:
            pass
        finally:
            temp.unlink()
    return path.read_text().strip()


def configure(app: Flask, name: str, data_dir) -> None:
    """Sets up the app's login cookie, <name>_session. It is signed with the app's SECRET_KEY when that is already set,
    or else with <NAME>_SECRET_KEY from the environment or a key kept in data_dir."""
    app.config.update(
        SECRET_KEY=app.config["SECRET_KEY"] or _secret_key(name, data_dir),
        # The apps can share one host name, and browsers don't separate cookies by port.
        SESSION_COOKIE_NAME=f"{name}_session",
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SECURE_COOKIES") == "1",
        PERMANENT_SESSION_LIFETIME=LOGIN_LIFETIME,
        # A cookie sent with every reply would log the browser back in when a slow reply lands after logging out.
        SESSION_REFRESH_EACH_REQUEST=False,
    )


def csrf_token() -> str:
    """The token this browser's forms and scripts send back, so check_csrf can tell them from another site's."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


def check_csrf() -> None:
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
        abort(400, description="This page is out of date. Reload it and try again.")


def new_password() -> str:
    """The new password in the form just sent, which has it twice: password and confirm_password."""
    password = request.form.get("password", "")
    if password != request.form.get("confirm_password"):
        raise AccountError("Passwords do not match.")
    return password


class LoginSession:
    """Which of the app's accounts this browser is logged in to."""

    def __init__(self, accounts: Accounts):
        self._accounts = accounts

    def account(self) -> Optional[Account]:
        """The logged-in account, looked up once per request, or None. Resetting its password ends the login."""
        if "login_account" not in g:
            g.login_account = None
            if "user_id" in session:
                account = self._accounts.get(session["user_id"])
                if account is not None and secrets.compare_digest(session["session_key"], account.session_key):
                    g.login_account = account
                else:
                    session.clear()
        return g.login_account

    def log_in(self, account: Account) -> None:
        session.clear()
        session.permanent = True
        session["user_id"] = account.id
        session["session_key"] = account.session_key
        g.login_account = account

    def log_out(self) -> None:
        session.clear()
        g.login_account = None

    def portfolio_login(self, portfolio_account: dict) -> bool:
        """Logs in to the account linked to a portfolio account. When there is none, the login waits for the player to
        link an account they already have or make a new one, and this returns False."""
        account = self._accounts.linked(portfolio_account["sub"])
        if account is not None:
            self.log_in(account)
            return True
        self.log_out()
        session["portfolio_pending"] = {**portfolio_account, "expires": time.time() + CHOICE_SECONDS}
        return False

    def _waiting(self) -> Optional[dict]:
        waiting = session.get("portfolio_pending")
        return waiting if waiting and waiting["expires"] > time.time() else None

    def waiting_name(self) -> Optional[str]:
        """The username of the portfolio account whose login is waiting, or None."""
        waiting = self._waiting()
        return waiting and waiting["username"]

    def _claim(self) -> dict:
        waiting = self._waiting()
        if waiting is None:
            raise AccountError(CHOICE_EXPIRED)
        return waiting

    def link_waiting(self, username, password) -> Account:
        """Links the waiting portfolio login to the account this username and password open, and logs in to it."""
        waiting = self._claim()
        account = self._accounts.check_login(username, password)
        self._accounts.link(account, waiting["sub"])
        self.log_in(account)
        return account

    def create_waiting(self) -> Account:
        """Makes a new account for the waiting portfolio login, and logs in to it."""
        waiting = self._claim()
        account = self._accounts.create_linked(waiting["sub"], waiting["username"])
        self.log_in(account)
        return account
