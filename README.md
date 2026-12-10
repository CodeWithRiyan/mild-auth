# mild-auth repository

| Folder | What it is |
|--------|------------|
| [`crates/mild-auth`](crates/mild-auth) | The library, published as `mild-auth`. Its [README](crates/mild-auth/README.md) is the place to start; the guides are in [`crates/mild-auth/docs`](crates/mild-auth/docs). |
| [`starter`](starter) | A small app with plain HTML pages over the library ([README](starter/README.md)). Not published. |
| [`fixtures`](fixtures) | Real answers of Google and GitHub, used by the social sign-in tests |
| [`scripts`](scripts) | `check-docs.py`: runs the documentation's examples |

## Working on it

```bash
cp .example.env .env                              # optional: settings for development
./dev-db.sh start                                 # PostgreSQL on port 55432 and Redis on 56379
./ci.sh                                           # format, lint, build, tests on SQLite and PostgreSQL, docs
python3 scripts/check-docs.py                     # every example of the documentation, end to end
cargo run --example dev_server --all-features     # Swagger UI at http://localhost:3000/docs
cargo run -p starter                              # the starter at http://localhost:3000
```

`./dev-db.sh stop` stops the databases; `./dev-db.sh status` shows them. `check-docs.py`
needs curl, jq, openssl, and the Python package `playwright` with Chromium for the passkey
page (`--quick` skips that part and the new-project check).
