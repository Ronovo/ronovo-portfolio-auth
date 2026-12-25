import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from conftest import ANSWER, PASSWORD, QUESTION
from ronovo_portfolio_auth import accounts as accounts_module
from ronovo_portfolio_auth.accounts import (MAX_USERNAME_LENGTH, PASSWORD_RULE, REGISTRATION_WINDOW_SECONDS,
                                            USERNAME_RULE, AccountError, Accounts, database)
from ronovo_portfolio_auth.security_questions import MAX_RESET_FAILURES, RESET_LOCK_SECONDS

NEW_PASSWORD = "different?1"


def refused(action, *args):
    with pytest.raises(AccountError) as error:
        action(*args)
    return str(error.value)


def test_a_new_account_logs_in_whatever_the_case_or_spaces_around_its_name(accounts, player):
    assert player.username == "Player"
    assert accounts.check_login(" pLAYER ", PASSWORD) == player == accounts.get(player.id)


def test_accounts_are_kept_when_the_database_is_opened_again(tmp_path):
    made = Accounts(database(tmp_path / "a.db")).register("Player", PASSWORD, QUESTION, ANSWER)
    assert Accounts(database(tmp_path / "a.db")).get(made.id) == made


@pytest.mark.parametrize("username", ["ab", "x" * 21, "has space", "dot.dot", "<script>", "caf\u00e9", "name\nx", "", None, 7])
def test_usernames_follow_the_rule(accounts, username):
    assert refused(accounts.register, username, PASSWORD, QUESTION, ANSWER) == USERNAME_RULE


@pytest.mark.parametrize("username", ["abc", "x" * 20, "a_b-c", "123"])
def test_usernames_at_the_edges_of_the_rule_are_fine(accounts, username):
    assert accounts.register(username, PASSWORD, QUESTION, ANSWER).username == username


@pytest.mark.parametrize("password", ["short-1", "x" * 128 + "!", "nosymbols123", "", None, 12345678, ["hunter-22"]])
def test_passwords_follow_the_rule(accounts, player, password):
    assert refused(accounts.register, "Other", password, QUESTION, ANSWER) == PASSWORD_RULE
    assert refused(accounts.reset_password, "Player", ANSWER, password) == PASSWORD_RULE


@pytest.mark.parametrize("password", ["1234567!", "x" * 127 + "?", "under_score", "two words"])
def test_passwords_at_the_edges_of_the_rule_are_fine(accounts, password):
    account = accounts.register("Other", password, QUESTION, ANSWER)
    assert accounts.check_login("Other", password) == account


def test_signing_up_needs_a_listed_question_and_an_answer(accounts):
    assert refused(accounts.register, "Player", PASSWORD, "Favorite color?", ANSWER) == "Pick a security question."
    assert refused(accounts.register, "Player", PASSWORD, QUESTION, "  ") == "Answer your security question."


def test_a_taken_username_is_refused_and_does_not_count_as_a_new_account(accounts, player):
    accounts.max_registrations = 2
    assert refused(accounts.register, "PLAYER", PASSWORD, QUESTION, ANSWER) == "That username is taken."
    accounts.register("Other", PASSWORD, QUESTION, ANSWER)
    assert "Too many new accounts" in refused(accounts.register, "Third", PASSWORD, QUESTION, ANSWER)


def test_the_limit_on_new_accounts_is_a_rolling_window(accounts, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(accounts_module.time, "monotonic", lambda: now[0])
    accounts.max_registrations = 1
    accounts.register("Player", PASSWORD, QUESTION, ANSWER)
    now[0] += REGISTRATION_WINDOW_SECONDS - 1
    assert "Too many new accounts" in refused(accounts.register, "Other", PASSWORD, QUESTION, ANSWER)
    now[0] += 1
    accounts.register("Other", PASSWORD, QUESTION, ANSWER)


def test_a_wrong_password_and_an_unknown_name_look_the_same(accounts, player):
    wrong = "Wrong username or password."
    assert refused(accounts.check_login, "Player", "nope") == wrong
    assert refused(accounts.check_login, "Nobody", PASSWORD) == wrong
    assert refused(accounts.check_login, "Player", None) == wrong
    assert refused(accounts.check_login, ["Player"], PASSWORD) == wrong


def test_wrong_passwords_lock_the_name(accounts, player):
    for _ in range(5):
        refused(accounts.check_login, "Player", "nope")
    assert "Too many wrong passwords" in refused(accounts.check_login, "Player", PASSWORD)


def test_the_right_answer_sets_a_new_password_and_changes_the_session_key(accounts, player):
    assert accounts.security_question(" player ") == QUESTION
    accounts.reset_password("player", "  blue   WHALE", NEW_PASSWORD)
    assert "Wrong" in refused(accounts.check_login, "Player", PASSWORD)
    assert accounts.check_login("Player", NEW_PASSWORD).session_key != player.session_key


def test_wrong_answers_lock_resets_until_the_time_is_up(accounts, player, monkeypatch):
    for _ in range(MAX_RESET_FAILURES):
        assert refused(accounts.reset_password, "Player", "red", NEW_PASSWORD) == "That answer is wrong."
    assert refused(accounts.reset_password, "Player", ANSWER, NEW_PASSWORD) == (
        "Too many wrong answers. Try again in 15 minutes.")
    later = time.time() + RESET_LOCK_SECONDS + 1
    monkeypatch.setattr(accounts_module.time, "time", lambda: later)
    accounts.reset_password("Player", ANSWER, NEW_PASSWORD)


def test_a_right_answer_clears_the_wrong_ones(accounts, player):
    for _ in range(2):
        for _ in range(MAX_RESET_FAILURES - 1):
            refused(accounts.reset_password, "Player", "red", NEW_PASSWORD)
        accounts.reset_password("Player", ANSWER, NEW_PASSWORD)


def test_answers_sent_at_the_same_moment_cannot_slip_in_under_the_limit(accounts, player):
    with ThreadPoolExecutor(20) as pool:
        messages = list(pool.map(lambda _: refused(accounts.reset_password, "Player", "red", NEW_PASSWORD), range(20)))
    assert messages.count("That answer is wrong.") == MAX_RESET_FAILURES


def test_a_reset_says_when_there_is_nothing_to_reset(accounts):
    accounts.create_linked("7", "Gambler")
    assert refused(accounts.security_question, "  ") == "Enter your username."
    assert refused(accounts.security_question, None) == "Enter your username."
    assert refused(accounts.security_question, "ghost") == "There is no account with that username."
    assert "logs in with the portfolio" in refused(accounts.reset_password, "Gambler", "", NEW_PASSWORD)


def test_a_portfolio_account_links_to_one_account_only(accounts, player):
    accounts.link(player, "7")
    assert accounts.linked("7") == player
    other = accounts.register("Other", PASSWORD, QUESTION, ANSWER)
    assert refused(accounts.link, other, "7") == "Your portfolio account is already linked to another account here."
    assert refused(accounts.link, player, "8") == "That account is already linked to another portfolio account."


def test_a_linked_account_is_made_once(accounts):
    made = accounts.create_linked("7", "Gambler")
    assert made.username == "Gambler"
    assert accounts.create_linked("7", "Gambler") == made == accounts.linked("7")


def test_a_linked_account_gets_a_number_when_its_name_is_taken(accounts):
    long_name = "x" * MAX_USERNAME_LENGTH
    names = [accounts.create_linked(str(n), long_name).username for n in range(11)]
    assert names[:2] == [long_name, "x" * 19 + "2"]
    assert names[10] == "x" * 18 + "11"


def test_a_portfolio_name_the_rule_refuses_becomes_player(accounts):
    assert accounts.create_linked("7", "").username == "player"
