"""Writes portfolio_tokens.json: sample login tokens that verify() must take or refuse, for the tests here and in the
apps that check tokens in another language. Run it after a change to issue(), then copy the file to those apps:

    python tests/make_portfolio_tokens.py
"""
import json
from pathlib import Path

from ronovo_portfolio_auth.portfolio_sso import issue, new_key_pair, state_for

PATH = Path(__file__).with_name("portfolio_tokens.json")
APP_ID = "osrs-tracker"
SECRET = "kept by the browser"
CENTURY = 100 * 365 * 24 * 60 * 60

if __name__ == "__main__":
    key, public_key = new_key_pair()
    other_key, _ = new_key_pair()
    state = state_for(SECRET)
    accepted = {
        "a login": {"token": issue(key, APP_ID, 7, "player7", state, CENTURY), "sub": "7", "username": "player7"},
        "a login without a name": {"token": issue(key, APP_ID, 8, "", state, CENTURY), "sub": "8", "username": ""},
    }
    refused = {
        "for another app": issue(key, "casino", 7, "player7", state, CENTURY),
        "for another browser": issue(key, APP_ID, 7, "player7", state_for("another secret"), CENTURY),
        "for no account": issue(key, APP_ID, "", "player7", state, CENTURY),
        "expired": issue(key, APP_ID, 7, "player7", state, -60),
        "signed with another key": issue(other_key, APP_ID, 7, "player7", state, CENTURY),
    }
    PATH.write_text(json.dumps({"appId": APP_ID, "publicKey": public_key, "secret": SECRET, "state": state,
                                "accepted": accepted, "refused": refused}, indent=2) + "\n", encoding="utf-8",
                    newline="\n")
