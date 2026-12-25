import json
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from flask import Flask, redirect

from ronovo_portfolio_auth import portfolio_sso

KEY, PUBLIC_KEY = portfolio_sso.new_key_pair()
APP_ID = "test-app"
SECRET = "kept by the browser"
STATE = portfolio_sso.state_for(SECRET)
COOKIE = "test_app_sso_state"
SAMPLES = json.loads(Path(__file__).with_name("portfolio_tokens.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def sso_env(monkeypatch):
    monkeypatch.setenv("PORTFOLIO_SSO_URL", "https://portfolio.example/")
    monkeypatch.setenv("PORTFOLIO_SSO_PUBLIC_KEY", PUBLIC_KEY)


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config.update(TESTING=True)
    app.logins = []

    def on_login(account):
        app.logins.append(account)
        return redirect("/home")

    portfolio_sso.add_flask_routes(app, APP_ID, on_login, lambda reason: redirect(f"/login?error={reason}"))
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def token(app_id=APP_ID, state=STATE, user_id=7, **claims):
    return portfolio_sso.issue(KEY, app_id, user_id, "player", state, **claims)


def unsigned_claims(**claims):
    return {"iss": "portfolio", "aud": APP_ID, "sub": "7", "state": STATE, "exp": int(time.time()) + 60, **claims}


def start_login(client):
    """The state /sso/login sends to the portfolio."""
    response = client.get("/sso/login")
    return parse_qs(urlsplit(response.location).query)["state"][0]


def call_back(client, state, login_token):
    return client.post("/sso/callback", data={"state": state, "token": login_token}).location


def test_enabled_needs_both_settings(monkeypatch):
    assert portfolio_sso.enabled()
    monkeypatch.setenv("PORTFOLIO_SSO_PUBLIC_KEY", " ")
    assert not portfolio_sso.enabled()


def test_portfolio_url_drops_the_trailing_slash():
    assert portfolio_sso.portfolio_url() == "https://portfolio.example"


def test_there_is_no_portfolio_url_when_the_login_is_off(monkeypatch):
    monkeypatch.delenv("PORTFOLIO_SSO_URL")
    assert portfolio_sso.portfolio_url() == ""


def test_key_pair_round_trips_through_env_text():
    loaded = portfolio_sso.load_private_key(portfolio_sso.private_key_text(KEY))
    assert portfolio_sso.verify(portfolio_sso.issue(loaded, APP_ID, 1, "a", STATE), APP_ID, STATE) == {"sub": "1", "username": "a"}


def test_issue_signs_the_expected_claims():
    claims = jwt.decode(token(), KEY.public_key(), algorithms=["RS256"], audience=APP_ID, issuer="portfolio")
    assert claims["sub"] == "7"
    assert claims["name"] == "player"
    assert claims["state"] == STATE
    assert claims["exp"] - claims["iat"] == portfolio_sso.TOKEN_SECONDS


def test_two_tokens_for_one_login_are_never_the_same():
    assert token() != token()


@pytest.mark.parametrize("bad", [
    "",
    "not.a.token",
    token(app_id="other-app"),
    token(seconds=-1),
    token(user_id=""),
    token(state=portfolio_sso.state_for("another browser")),
    jwt.encode(unsigned_claims(iss="someone"), KEY, algorithm="RS256"),
    jwt.encode({k: v for k, v in unsigned_claims().items() if k != "sub"}, KEY, algorithm="RS256"),
    jwt.encode({k: v for k, v in unsigned_claims().items() if k != "state"}, KEY, algorithm="RS256"),
    jwt.encode(unsigned_claims(), "shared secret long enough for sha256 hmac", algorithm="HS256"),
])
def test_verify_refuses_bad_tokens(bad):
    assert portfolio_sso.verify(bad, APP_ID, STATE) is None


def test_the_sample_tokens_match_what_verify_does(monkeypatch):
    monkeypatch.setenv("PORTFOLIO_SSO_PUBLIC_KEY", SAMPLES["publicKey"])
    state = portfolio_sso.state_for(SAMPLES["secret"])
    assert state == SAMPLES["state"]
    for name, sample in SAMPLES["accepted"].items():
        account = {"sub": sample["sub"], "username": sample["username"]}
        assert portfolio_sso.verify(sample["token"], SAMPLES["appId"], state) == account, name
    for name, sample in SAMPLES["refused"].items():
        assert portfolio_sso.verify(sample, SAMPLES["appId"], state) is None, name


def test_verify_is_off_without_the_settings(monkeypatch):
    monkeypatch.delenv("PORTFOLIO_SSO_URL")
    assert portfolio_sso.verify(token(), APP_ID, STATE) is None


def test_verify_tolerates_a_missing_name():
    unnamed = jwt.encode(unsigned_claims(), KEY, algorithm="RS256")
    assert portfolio_sso.verify(unnamed, APP_ID, STATE) == {"sub": "7", "username": ""}


@pytest.mark.parametrize("target, expected", [
    ("/play", "/play"),
    ("/play?table=1#x", "/play?table=1#x"),
    ("", None),
    (None, None),
    ("play", None),
    ("//evil.example/x", None),
    ("///evil.example/x", None),
    ("////evil.example/x", None),
    ("//[", None),
    ("https://evil.example/x", None),
    ("/back\\slash", None),
    ("/line\nbreak", None),
])
def test_safe_next_keeps_only_paths_on_this_site(target, expected):
    assert portfolio_sso.safe_next(target) == expected


def test_login_sends_the_browser_to_the_portfolio(client):
    response = client.get("/sso/login")
    cookie = client.get_cookie(COOKIE, path="/sso")
    assert cookie.http_only and cookie.same_site == "Lax" and not cookie.secure
    assert response.location == portfolio_sso.authorize_url(
        APP_ID, "http://localhost/sso/callback", portfolio_sso.state_for(cookie.value))
    assert cookie.value not in response.location


def test_the_login_cookie_is_https_only_when_the_apps_own_cookie_is(app, client):
    app.config["SESSION_COOKIE_SECURE"] = True
    assert "Secure" in client.get("/sso/login").headers["Set-Cookie"]


def test_login_is_off_without_the_settings(client, monkeypatch):
    monkeypatch.delenv("PORTFOLIO_SSO_URL")
    assert client.get("/sso/login").status_code == 404


def test_callback_logs_the_account_in(app, client):
    state = start_login(client)
    assert call_back(client, state, token(state=state)) == "/home"
    assert app.logins == [{"sub": "7", "username": "player"}]


def test_callback_refuses_a_state_this_browser_did_not_send(app, client):
    start_login(client)
    assert call_back(client, STATE, token()) == "/login?error=expired"
    assert client.post("/sso/callback", data={"token": token()}).location == "/login?error=expired"
    assert call_back(client, "caf\u00e9", token()) == "/login?error=expired"
    assert app.logins == []


def test_callback_refuses_without_a_login_in_progress(app, client):
    blank = portfolio_sso.state_for("")
    assert call_back(client, blank, token(state=blank)) == "/login?error=expired"
    assert app.logins == []


def test_a_token_only_works_once_and_only_in_the_browser_it_was_made_for(app, client):
    state = start_login(client)
    login_token = token(state=state)
    thief = app.test_client()
    assert call_back(thief, start_login(thief), login_token) == "/login?error=invalid"
    assert call_back(thief, state, login_token) == "/login?error=expired"
    assert app.logins == []
    assert call_back(client, state, login_token) == "/home"
    assert call_back(client, state, login_token) == "/login?error=expired"
    assert len(app.logins) == 1


def test_callback_refuses_a_bad_token(app, client):
    state = start_login(client)
    assert call_back(client, state, token(app_id="other", state=state)) == "/login?error=invalid"
    assert client.get_cookie(COOKIE, path="/sso") is None
    assert app.logins == []


def test_every_refusal_has_a_message():
    assert set(portfolio_sso.LOGIN_MESSAGES) == {portfolio_sso.LOGIN_EXPIRED, portfolio_sso.LOGIN_INVALID}
