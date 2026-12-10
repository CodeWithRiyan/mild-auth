# Fixtures for social sign-in

What Google and GitHub send during "Sign in with …", kept as files so the social sign-in code
can be tested offline: the tests serve these files from a local mock server (`wiremock`).

- `google/`: Google (OpenID Connect).
- `github/`: GitHub (OAuth 2.0 + REST API; GitHub has no OpenID Connect for user sign-in).

All personal data is made up and uses the reserved domains `example.com` / `example.org`.

These files were written from the providers' public documentation, **not** captured from the
live services (the machine that wrote them had no internet access). The live tests
(`MILD_LIVE_TESTS=1`, see `crates/mild-auth/tests/live.rs`) compare them with the real
endpoints; run them with internet access before relying on a change here.
