# ronovo-portfolio-auth

Accounts, logins and portfolio login, shared by the Ronovo portfolio and the Python apps that log in through it:
Ronovo's Casino, Dead But Dreaming, Space Station Explorer, Stand Alone Gun System, Esoteric Chat and TTRPG Player
Toolkit. The portfolio uses it to issue login tokens, the apps to check them.

## What is in it

| Module | What it does |
| --- | --- |
| `ronovo_portfolio_auth.accounts` | An app's own accounts, in the `users` table of its SQLite database: `Accounts` signs up, checks passwords, resets them and links portfolio accounts. Also the sign-up rules, as `USERNAME_RULE` and `PASSWORD_RULE` for the pages to show. At most 20 accounts can be made in any 10 minutes. |
| `ronovo_portfolio_auth.web_session` | Who is logged in to a Flask app: `configure` sets up the login cookie and its key, `LoginSession` logs in and out and holds a first portfolio login until the player links or makes an account, and `csrf_token` and `check_csrf` protect forms. A login lasts 30 days, and a password reset ends it everywhere. |
| `ronovo_portfolio_auth.portfolio_sso` | Both sides of the login token: `issue` signs one (the portfolio), `verify` checks one (the apps). Also the key helpers, the callback path and query names, `safe_next`, and `add_flask_routes`, which adds `/sso/login` and `/sso/callback` to a Flask app. |
| `ronovo_portfolio_auth.security_questions` | The 30 security questions, answer normalizing and checks, and the reset limits (5 wrong answers, then a 15 minute lock). The list is written by the portfolio's `sync_security_questions.py` from its `security-questions.json`; change it there. |
| `ronovo_portfolio_auth.login_limiter` | Locks a username for a minute after 5 wrong passwords in a row. |

Wrong passwords and new accounts are counted in memory, so each server process counts on its own.

Portfolio login is on only when both `PORTFOLIO_SSO_URL` and `PORTFOLIO_SSO_PUBLIC_KEY` are set.

`add_flask_routes(app, app_id, on_login, on_error)` calls `on_login(account)` once a token checks out; `account` is
`{"sub", "username"}`. A callback the app can't accept, because the state didn't match (back button, double submit,
expired login) or the token didn't check out, goes to `on_error(reason)` with `LOGIN_EXPIRED` or `LOGIN_INVALID`, and
`LOGIN_MESSAGES[reason]` is the line to show the player.

A token only works in the browser that asked for it. `/sso/login` keeps a secret in a cookie and sends the portfolio
its hash, the `state`. The portfolio signs the `state` into the token, and the callback checks both against the
cookie.

An app with its own accounts sets up like this:

```python
web_session.configure(app, "casino", data_dir)
accounts = Accounts(database(data_dir / "accounts.db"))
login = web_session.LoginSession(accounts)
```

`configure` names the cookie `casino_session` and signs it with `CASINO_SECRET_KEY`, or with a key it makes once and
keeps in `data_dir/secret_key`. An app that keeps other tables in the same database passes `Accounts` its own
`connect` instead, and adds `accounts.SCHEMA` to its schema. With `SECURE_COOKIES=1` the cookies are only sent over
HTTPS.

## Using it

Each app pins one release in its `requirements.txt`, as a GitHub release tarball so no `git` is needed:

```
ronovo-portfolio-auth @ https://github.com/Ronovo/ronovo-portfolio-auth/archive/refs/tags/v2.0.0.tar.gz
```

To release a change: bump `version` in `pyproject.toml`, push, tag it (for example `v2.0.1`), then
update the tag in each app's `requirements.txt`.

To work on it next to an app, install it from the folder instead: `pip install -e ../ronovo-portfolio-auth`.

## Tests

```
pip install -e .[dev]
pytest
```

`tests/portfolio_tokens.json` holds sample tokens that must be taken or refused. The RuneScape Tracker checks tokens in
TypeScript and tests itself against a copy, `src/lib/fixtures/portfolio-tokens.json`. After a change to the token, run
`python tests/make_portfolio_tokens.py` and copy the file there.

## License

BSD 2-Clause. See [LICENSE](LICENSE).
