"""An app's own accounts, in the users table of its SQLite database: signing up, logging in, resetting a password and
linking a portfolio account."""
import hashlib
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Optional

from werkzeug.security import check_password_hash, generate_password_hash

from ronovo_portfolio_auth import security_questions
from ronovo_portfolio_auth.login_limiter import LockedOut, LoginLimiter

MIN_USERNAME_LENGTH, MAX_USERNAME_LENGTH = 3, 20
# The dash is escaped so the pattern also works in an HTML pattern attribute.
USERNAME_PATTERN = re.compile(rf"[A-Za-z0-9_\-]{{{MIN_USERNAME_LENGTH},{MAX_USERNAME_LENGTH}}}")
USERNAME_RULE = f"Usernames are {MIN_USERNAME_LENGTH}-{MAX_USERNAME_LENGTH} letters, numbers, _ or -."
MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH = 8, 128
SYMBOL_PATTERN = re.compile(r"[^A-Za-z0-9]")
PASSWORD_RULE = (f"Passwords are {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters with at least one symbol, "
                 "such as ! or ?")
REGISTRATION_WINDOW_SECONDS = 600
MAX_REGISTRATIONS = 20

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    portfolio_sub TEXT UNIQUE,
    security_question TEXT,
    security_answer_hash TEXT,
    reset_failures INTEGER NOT NULL DEFAULT 0,
    reset_locked_until REAL NOT NULL DEFAULT 0
);
"""


class AccountError(ValueError):
    """An account request that can't be honoured. The message is shown to the player."""


@dataclass(frozen=True)
class Account:
    id: int
    username: str
    # Changes whenever the password does, so a login that remembers it ends when the password is reset.
    session_key: str


def _clean(username) -> str:
    return username.strip() if isinstance(username, str) else ""


def _check_new_password(password):
    if (not isinstance(password, str) or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH
            or not SYMBOL_PATTERN.search(password)):
        raise AccountError(PASSWORD_RULE)


def database(path):
    """A connect() for Accounts that opens the SQLite file at path, with the users table made when it is new."""
    @contextmanager
    def connect():
        db = sqlite3.connect(path, timeout=10)
        try:
            with db:
                yield db
        finally:
            db.close()

    with connect() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
    return connect


class Accounts:
    def __init__(self, connect):
        """connect() is a context manager that gives a connection to a database holding SCHEMA, and commits what was
        written on the way out."""
        self._connect = connect
        self._logins = LoginLimiter()
        self.max_registrations = MAX_REGISTRATIONS
        self._registrations: list[float] = []
        self._lock = threading.Lock()

    def _find(self, column: str, value) -> Optional[tuple[Account, str]]:
        with self._connect() as db:
            row = db.execute(f"SELECT id, username, password_hash FROM users WHERE {column} = ?", (value,)).fetchone()
        if row is None:
            return None
        return Account(row[0], row[1], hashlib.sha256(row[2].encode()).hexdigest()[:16]), row[2]

    def _create(self, username: str, password: str, **columns) -> Optional[Account]:
        """None when the username, or the portfolio account, is taken."""
        columns = {"username": username, "password_hash": generate_password_hash(password), **columns}
        try:
            with self._connect() as db:
                account_id = db.execute(
                    f"INSERT INTO users ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})",
                    tuple(columns.values())).lastrowid
        except sqlite3.IntegrityError:
            return None
        return self.get(account_id)

    def get(self, account_id: int) -> Optional[Account]:
        found = self._find("id", account_id)
        return found and found[0]

    def register(self, username, password, question, answer) -> Account:
        username = _clean(username)
        if not USERNAME_PATTERN.fullmatch(username):
            raise AccountError(USERNAME_RULE)
        _check_new_password(password)
        problem = security_questions.problem(question, answer)
        if problem:
            raise AccountError(problem)
        with self._lock:
            now = time.monotonic()
            self._registrations = [t for t in self._registrations if t > now - REGISTRATION_WINDOW_SECONDS]
            if len(self._registrations) >= self.max_registrations:
                raise AccountError("Too many new accounts right now. Try again in a few minutes.")
            self._registrations.append(now)
        account = self._create(username, password, security_question=question,
                               security_answer_hash=generate_password_hash(security_questions.normalize_answer(answer)))
        if account is None:
            with self._lock:
                self._registrations.remove(now)
            raise AccountError("That username is taken.")
        return account

    def check_login(self, username, password) -> Account:
        username = _clean(username)
        found = self._find("username", username)
        try:
            valid = self._logins.attempt(username, lambda: found is not None and isinstance(password, str)
                                         and check_password_hash(found[1], password))
        except LockedOut as locked:
            raise AccountError(str(locked)) from None
        if not valid:
            raise AccountError("Wrong username or password.")
        return found[0]

    def _reset_details(self, username) -> tuple[int, str, str]:
        """The id, security question and answer hash of the account a password reset is for."""
        username = _clean(username)
        if not username:
            raise AccountError("Enter your username.")
        with self._connect() as db:
            row = db.execute("SELECT id, security_question, security_answer_hash FROM users WHERE username = ?",
                             (username,)).fetchone()
        if row is None:
            raise AccountError("There is no account with that username.")
        if row[2] is None:
            raise AccountError("That account logs in with the portfolio and has no security question.")
        return row

    def security_question(self, username) -> str:
        return self._reset_details(username)[1]

    def reset_password(self, username, answer, password) -> None:
        """Sets a new password when the security answer is right. Too many wrong answers lock resets for a while."""
        _check_new_password(password)
        account_id, _, answer_hash = self._reset_details(username)
        # Each try is counted before the answer is checked, in one statement, so answers sent at the same moment
        # can't all slip in under the limit.
        with self._connect() as db:
            tries = db.execute("""UPDATE users SET reset_failures = reset_failures + 1
                                  WHERE id = ? AND reset_locked_until <= ? RETURNING reset_failures""",
                               (account_id, time.time())).fetchone()
        if tries is None or tries[0] > security_questions.MAX_RESET_FAILURES:
            raise AccountError("Too many wrong answers. Try again in "
                               f"{security_questions.RESET_LOCK_SECONDS // 60} minutes.")
        if not check_password_hash(answer_hash, security_questions.normalize_answer(answer)):
            if tries[0] == security_questions.MAX_RESET_FAILURES:
                with self._connect() as db:
                    db.execute("UPDATE users SET reset_failures = 0, reset_locked_until = ? WHERE id = ?",
                               (time.time() + security_questions.RESET_LOCK_SECONDS, account_id))
            raise AccountError("That answer is wrong.")
        with self._connect() as db:
            db.execute("UPDATE users SET password_hash = ?, reset_failures = 0, reset_locked_until = 0 WHERE id = ?",
                       (generate_password_hash(password), account_id))

    def linked(self, sub: str) -> Optional[Account]:
        """The account linked to a portfolio account, or None."""
        found = self._find("portfolio_sub", sub)
        return found and found[0]

    def link(self, account: Account, sub: str) -> None:
        try:
            with self._connect() as db:
                linked = db.execute("UPDATE users SET portfolio_sub = ? WHERE id = ? AND portfolio_sub IS NULL",
                                    (sub, account.id)).rowcount
        except sqlite3.IntegrityError:
            raise AccountError("Your portfolio account is already linked to another account here.") from None
        if not linked:
            raise AccountError("That account is already linked to another portfolio account.")

    def create_linked(self, sub: str, username: str) -> Account:
        """The account linked to a portfolio account, made now and named after it if there is none. Its password is
        random and never shown, so logging in with the portfolio account is the only way in."""
        base = username if USERNAME_PATTERN.fullmatch(username) else "player"
        n = 1
        while (account := self.linked(sub)) is None:
            name = base if n == 1 else f"{base[:MAX_USERNAME_LENGTH - len(str(n))]}{n}"
            self._create(name, secrets.token_urlsafe(32), portfolio_sub=sub)
            n += 1
        return account
