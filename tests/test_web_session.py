import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from flask import Flask, jsonify, request

from conftest import ANSWER, PASSWORD
from ronovo_portfolio_auth import web_session
from ronovo_portfolio_auth.accounts import AccountError
from ronovo_portfolio_auth.web_session import LoginSession

PORTFOLIO_ACCOUNT = {"sub": "7", "username": "Gambler"}


@pytest.fixture
def app(accounts, tmp_path):
    app = Flask(__name__)
    web_session.configure(app, "test_app", tmp_path / "data")
    login = LoginSession(accounts)

    def answer():
        account = login.account()
        return jsonify(account=account and account.username, waiting=login.waiting_name())

    @app.get("/")
    def index():
        return answer()

    @app.post("/<action>")
    def act(action):
        body = request.get_json()
        try:
            if action == "login":
                login.log_in(accounts.check_login(*body))
            elif action == "portfolio":
                assert login.portfolio_login(PORTFOLIO_ACCOUNT) == (accounts.linked("7") is not None)
            elif action == "link":
                login.link_waiting(*body)
            elif action == "new":
                login.create_waiting()
            else:
                login.log_out()
        except AccountError as error:
            return jsonify(error=str(error))
        return answer()

    @app.route("/form", methods=["GET", "POST"])
    def form():
        if request.method == "GET":
            return web_session.csrf_token()
        web_session.check_csrf()
        return "sent"

    return app


@pytest.fixture
def client(app):
    return app.test_client()


def send(client, action, *body):
    return client.post(f"/{action}", json=body).get_json()


LOGGED_OUT = {"account": None, "waiting": None}


def test_logging_in_and_out(client, player):
    assert client.get("/").get_json() == LOGGED_OUT
    assert send(client, "login", "player", PASSWORD) == {"account": "Player", "waiting": None}
    assert client.get("/").get_json()["account"] == "Player"
    assert send(client, "logout") == LOGGED_OUT == client.get("/").get_json()


def test_a_login_lasts_thirty_days_in_a_cookie_scripts_cannot_read(client, player):
    send(client, "login", "Player", PASSWORD)
    cookie = client.get_cookie("test_app_session")
    assert timedelta(days=29) < cookie.expires - datetime.now(timezone.utc) < timedelta(days=31)
    assert cookie.http_only and cookie.same_site == "Lax" and not cookie.secure


def test_only_a_changed_login_sends_the_cookie(client, player):
    send(client, "login", "Player", PASSWORD)
    assert "Set-Cookie" not in client.get("/").headers
    assert "Set-Cookie" in client.post("/logout", json=[]).headers


def test_the_cookie_is_https_only_when_the_server_says_so(monkeypatch, tmp_path):
    monkeypatch.setenv("SECURE_COOKIES", "1")
    app = Flask(__name__)
    web_session.configure(app, "test_app", tmp_path)
    assert app.config["SESSION_COOKIE_SECURE"] is True


def test_a_password_reset_ends_logins_on_other_browsers(app, client, accounts, player):
    send(client, "login", "Player", PASSWORD)
    accounts.reset_password("Player", ANSWER, "different?1")
    assert client.get("/").get_json() == LOGGED_OUT
    with client.session_transaction() as kept:
        assert "user_id" not in kept


def test_a_login_to_an_account_that_is_gone_ends(client, accounts, player):
    send(client, "login", "Player", PASSWORD)
    with accounts._connect() as db:
        db.execute("DELETE FROM users")
    assert client.get("/").get_json() == LOGGED_OUT


def test_a_first_portfolio_login_waits_and_can_make_an_account(app, client):
    assert send(client, "portfolio") == {"account": None, "waiting": "Gambler"}
    assert send(client, "new") == {"account": "Gambler", "waiting": None}
    assert send(app.test_client(), "portfolio") == {"account": "Gambler", "waiting": None}


def test_a_waiting_portfolio_login_can_link_an_account(app, client, player):
    send(client, "portfolio")
    assert send(client, "link", "Player", "nope") == {"error": "Wrong username or password."}
    assert client.get("/").get_json()["waiting"] == "Gambler"
    assert send(client, "link", "Player", PASSWORD) == {"account": "Player", "waiting": None}
    assert send(app.test_client(), "portfolio")["account"] == "Player"


def test_a_waiting_portfolio_login_logs_out_the_account_that_was_open(client, player):
    send(client, "login", "Player", PASSWORD)
    assert send(client, "portfolio") == {"account": None, "waiting": "Gambler"}


def test_a_waiting_portfolio_login_expires(client, accounts, monkeypatch):
    send(client, "portfolio")
    later = time.time() + web_session.CHOICE_SECONDS + 1
    monkeypatch.setattr(web_session.time, "time", lambda: later)
    assert client.get("/").get_json() == LOGGED_OUT
    expired = {"error": web_session.CHOICE_EXPIRED}
    assert send(client, "new") == expired == send(client, "link", "Player", PASSWORD)
    assert accounts.linked("7") is None


def test_forms_need_the_token_this_browser_was_given(app, client):
    assert client.post("/form", data={"csrf_token": ""}).status_code == 400
    token = client.get("/form").text
    assert client.get("/form").text == token
    assert client.post("/form", data={"csrf_token": token}).text == "sent"
    assert client.post("/form", headers={"X-CSRF-Token": token}).text == "sent"
    for wrong in ("", "nope", "caf\u00e9"):
        assert client.post("/form", data={"csrf_token": wrong}).status_code == 400
    assert app.test_client().post("/form", data={"csrf_token": token}).status_code == 400


def test_a_new_password_is_typed_twice(app):
    with app.test_request_context(method="POST", data={"password": PASSWORD, "confirm_password": PASSWORD}):
        assert web_session.new_password() == PASSWORD
    for form in ({"password": PASSWORD, "confirm_password": "hunter-23"}, {"password": PASSWORD}):
        with app.test_request_context(method="POST", data=form), pytest.raises(AccountError, match="do not match"):
            web_session.new_password()


def key_for(data_dir, **config):
    app = Flask(__name__)
    app.config.update(config)
    web_session.configure(app, "test_app", data_dir)
    return app.config["SECRET_KEY"]


def test_the_key_is_made_once_and_kept(tmp_path):
    key = key_for(tmp_path / "data")
    assert len(key) == 64
    assert key_for(tmp_path / "data") == key != key_for(tmp_path / "other")
    assert [path.name for path in (tmp_path / "data").iterdir()] == ["secret_key"]


def test_a_key_from_the_app_or_the_environment_is_used_as_it_is(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_APP_SECRET_KEY", "from the environment")
    assert key_for(tmp_path) == "from the environment"
    assert key_for(tmp_path, SECRET_KEY="from the app") == "from the app"
    assert list(tmp_path.iterdir()) == []


def test_a_process_starting_second_uses_the_first_ones_key(tmp_path, monkeypatch):
    def first_one_got_there(_source, target):
        Path(target).write_text("the first key")
        raise FileExistsError

    monkeypatch.setattr(web_session.os, "link", first_one_got_there)
    assert key_for(tmp_path) == "the first key"
    assert [path.name for path in tmp_path.iterdir()] == ["secret_key"]
