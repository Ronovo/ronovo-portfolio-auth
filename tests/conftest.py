import pytest

from ronovo_portfolio_auth import accounts as accounts_module
from ronovo_portfolio_auth.accounts import Accounts, database
from ronovo_portfolio_auth.security_questions import QUESTIONS

QUESTION, ANSWER = QUESTIONS[0], "Blue Whale"
PASSWORD = "hunter-22"


@pytest.fixture(autouse=True)
def quick_hashes(monkeypatch):
    real = accounts_module.generate_password_hash
    monkeypatch.setattr(accounts_module, "generate_password_hash", lambda password: real(password, "pbkdf2:sha256:1"))


@pytest.fixture
def accounts(tmp_path):
    return Accounts(database(tmp_path / "accounts.db"))


@pytest.fixture
def player(accounts):
    return accounts.register("Player", PASSWORD, QUESTION, ANSWER)
