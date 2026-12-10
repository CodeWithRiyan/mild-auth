#!/usr/bin/env python3
"""Checks the documentation of mild-auth by doing what it says.

1. Builds the API documentation (default and all features) with warnings as errors: broken
   intra-doc links fail.
2. Checks every docs.rs link of the README and the guides against the built documentation
   (page and #anchor), and every #anchor inside the built guide pages.
3. README: makes a new project as a user would (the README's Cargo.toml lines and main.rs,
   with mild-auth taken from this repository), starts it with `cargo run`, and runs the
   README's ```sh blocks in order, comparing the output with the ```text block after each.
4. docs/http-api.md: starts examples/quickstart.rs with a fresh MILD_ENCRYPTION_KEY and runs
   the walk-through the same way.
5. docs/features/passkey.md: runs the page's JavaScript in Chromium (Playwright) with a
   virtual authenticator, against examples/dev_server.rs.

In the documentation: ```sh blocks are run, ```bash blocks are commands this script runs in its
own way (listed in BASH_COMMANDS), and "…" in a ```text block matches anything.
Needs curl, jq, openssl and (for step 5) the Python package playwright with Chromium.

    python3 scripts/check-docs.py            # everything
    python3 scripts/check-docs.py --quick    # skip steps 3 and 5 (no new project, no browser)
"""

import html.parser
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "crates" / "mild-auth"
WORK = ROOT / "target" / "doc-check"
DOCS_RS = "https://docs.rs/mild-auth/latest/mild_auth/"
QUICK = "--quick" in sys.argv

# The ```bash blocks of the documentation, and how this script runs each.
BASH_COMMANDS = {
    "cargo run": "README: started with `cargo run` in the new project",
    "MILD_ENCRYPTION_KEY=$(openssl rand -base64 32) cargo run --example quickstart":
        "http-api: the quickstart example, started with a fresh key",
}

failures = []


def step(text):
    print(f"\n==> {text}", flush=True)


def fail(text):
    print(f"FAIL: {text}", flush=True)
    failures.append(text)


def run(cmd, **kw):
    print("   $", cmd if isinstance(cmd, str) else " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=True, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(url, timeout=600):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except Exception as err:  # noqa: BLE001
            if getattr(err, "code", None):  # an HTTP answer: the server is up
                return
            time.sleep(0.5)
    raise RuntimeError(f"{url} did not answer")


def blocks(markdown):
    """(language, text) of every fenced code block, in order."""
    return [(m.group(1).strip(), m.group(2))
            for m in re.finditer(r"^```([^\n]*)\n(.*?)^```", markdown, re.M | re.S)]


def matches(expected, actual):
    pattern = "".join(".*?" if part == "…" else re.escape(part)
                      for part in re.split("(…)", expected.rstrip()))
    clean = "\n".join(line.rstrip() for line in actual.rstrip().splitlines())
    return re.fullmatch(pattern, clean, re.S) is not None


def run_shell_blocks(name, markdown, cwd, port):
    """Runs the ```sh blocks of `markdown` in one bash session; checks the ```text after each."""
    code_blocks = blocks(markdown)
    for lang, text in code_blocks:
        if lang == "bash" and text.strip() not in BASH_COMMANDS:
            fail(f"{name}: ```bash block not known to this script: {text.strip()!r}")
    pairs = []  # (sh text, expected text or None)
    for i, (lang, text) in enumerate(code_blocks):
        if lang != "sh":
            continue
        expected = None
        for later_lang, later_text in code_blocks[i + 1:]:
            if later_lang == "sh":
                break
            if later_lang == "text":
                expected = later_text
                break
        pairs.append((text, expected))
    script = ["set -euo pipefail"]
    for i, (text, _) in enumerate(pairs):
        # A newline first: a command's output may not end with one.
        script.append(f"printf '\\n@@@ block {i}\\n'")
        script.append(text.replace("localhost:3000", f"localhost:{port}"))
    script.append("printf '\\n@@@ end\\n'")
    result = subprocess.run(["bash", "-c", "\n".join(script)], cwd=cwd, capture_output=True,
                            text=True, timeout=300)
    if result.returncode != 0:
        fail(f"{name}: the shell blocks failed ({result.returncode}): {result.stderr[-2000:]}")
    outputs = re.split(r"^@@@ block \d+\n", result.stdout.split("\n@@@ end")[0], flags=re.M)[1:]
    for i, (text, expected) in enumerate(pairs):
        actual = outputs[i] if i < len(outputs) else "(not run)"
        if expected is None:
            print(f"   block {i}: ran (no expected output)")
        elif matches(expected, actual):
            print(f"   block {i}: output as documented")
        else:
            fail(f"{name}, block {i}:\n--- documented\n{expected}\n--- actual\n{actual}")


def start(cmd, cwd, env, log):
    return subprocess.Popen(cmd, cwd=cwd, env=env, stdout=open(log, "w"),
                            stderr=subprocess.STDOUT, start_new_session=True)


def stop(process):
    try:
        os.killpg(process.pid, 15)
    except ProcessLookupError:
        pass
    process.wait(timeout=30)


# ---------------------------------------------------------------------------------------------

def build_docs():
    step("API documentation, warnings as errors (default features, then all)")
    env = dict(os.environ, RUSTDOCFLAGS="-D warnings")
    run(["cargo", "doc", "--locked", "--no-deps", "-p", "mild-auth"], cwd=ROOT, env=env)
    run(["cargo", "doc", "--locked", "--no-deps", "-p", "mild-auth", "--all-features"],
        cwd=ROOT, env=env)


class Ids(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.hrefs = set(), []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag == "a" and "href" in attrs:
            self.hrefs.append(attrs["href"])


def parse(path):
    parser = Ids()
    parser.feed(path.read_text())
    return parser


def check_links():
    step("docs.rs links and #anchors against the built documentation")
    doc_root = ROOT / "target" / "doc" / "mild_auth"
    sources = [CRATE / "README.md", *CRATE.glob("docs/**/*.md"), *CRATE.glob("src/**/*.rs")]
    count = 0
    for source in sources:
        for url in re.findall(r"https://docs\.rs/mild-auth/latest/mild_auth/[^\s)>\]\"']*",
                              source.read_text()):
            page, _, anchor = url[len(DOCS_RS):].partition("#")
            path = doc_root / (page or "index.html")
            count += 1
            if not path.exists():
                fail(f"{source.name}: {url}: no page {path}")
            elif anchor and anchor not in parse(path).ids:
                fail(f"{source.name}: {url}: no #{anchor}")
    for page in [doc_root / "index.html", *doc_root.glob("guide/**/index.html")]:
        for href in parse(page).hrefs:
            target, _, anchor = href.partition("#")
            # Skip outside links and the "source" links (their anchors are line numbers).
            if not anchor or href.startswith("http") or "/src/" in href:
                continue
            target_path = (page.parent / target).resolve() if target else page
            count += 1
            if target_path.exists() and anchor not in parse(target_path).ids:
                fail(f"{page.relative_to(doc_root)}: link {href}: no #{anchor}")
    print(f"   {count} links checked")


def check_readme():
    step("README: a new project, `cargo run`, the curl walk-through")
    readme = (CRATE / "README.md").read_text()
    toml = next(text for lang, text in blocks(readme) if lang == "toml")
    main = next(text for lang, text in blocks(readme) if lang.startswith("rust"))
    app = WORK / "readme-app"
    if app.exists():
        shutil.rmtree(app)
    (app / "src").mkdir(parents=True)
    (app / "Cargo.toml").write_text(
        '[package]\nname = "readme-app"\nversion = "0.1.0"\nedition = "2024"\n\n'
        + toml
        + f'\n[patch.crates-io]\nmild-auth = {{ path = "{CRATE}" }}\n\n[workspace]\n')
    (app / "src" / "main.rs").write_text(main)
    # Reuse the lock file of the repository, so the same dependency versions are used.
    shutil.copy(ROOT / "Cargo.lock", app / "Cargo.lock")
    env = dict(os.environ, CARGO_TARGET_DIR=str(WORK / "target"))
    env.pop("MILD_ENCRYPTION_KEY", None)
    run(["cargo", "build"], cwd=app, env=env)
    port = free_port()
    server = start(["cargo", "run"], app, dict(env, PORT=str(port)), app / "server.log")
    try:
        wait_for(f"http://localhost:{port}/bookings")
        run_shell_blocks("README.md", readme, app, port)
    finally:
        stop(server)


def check_http_api():
    step("docs/http-api.md: the walk-through against examples/quickstart.rs")
    run(["cargo", "build", "--locked", "-p", "mild-auth", "--example", "quickstart"], cwd=ROOT)
    here = WORK / "http-api"
    if here.exists():
        shutil.rmtree(here)
    here.mkdir(parents=True)
    key = subprocess.run(["openssl", "rand", "-base64", "32"], capture_output=True, text=True,
                         check=True).stdout.strip()
    port = free_port()
    env = dict(os.environ, PORT=str(port), MILD_ENCRYPTION_KEY=key)
    server = start([str(ROOT / "target" / "debug" / "examples" / "quickstart")], here, env,
                   here / "server.log")
    try:
        wait_for(f"http://localhost:{port}/bookings")
        run_shell_blocks("docs/http-api.md", (CRATE / "docs" / "http-api.md").read_text(), here,
                         port)
    finally:
        stop(server)


def check_passkey_js():
    step("docs/features/passkey.md: the JavaScript in Chromium with a virtual authenticator")
    from playwright.sync_api import sync_playwright

    js = next(text for lang, text in blocks((CRATE / "docs/features/passkey.md").read_text())
              if lang == "js")
    run(["cargo", "build", "--locked", "-p", "mild-auth", "--all-features", "--example",
         "dev_server"], cwd=ROOT)
    here = WORK / "passkey"
    if here.exists():
        shutil.rmtree(here)
    here.mkdir(parents=True)
    port = free_port()
    base = f"http://localhost:{port}"
    env = dict(os.environ, PORT=str(port), DATABASE_URL=f"sqlite://{here}/db.sqlite?mode=rwc")
    env.pop("MILD_SMTP_URL", None)
    server = start([str(ROOT / "target" / "debug" / "examples" / "dev_server")], here, env,
                   here / "server.log")
    try:
        wait_for(f"{base}/docs/")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            page.goto(f"{base}/docs/")
            cdp = page.context.new_cdp_session(page)
            cdp.send("WebAuthn.enable")
            cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
                "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                "hasUserVerification": True, "isUserVerified": True}})
            email = "passkey@example.com"
            page.evaluate("""async (email) => {
                const post = (path, body) => fetch(path, {method: "POST",
                    headers: {"content-type": "application/json"}, body: JSON.stringify(body)});
                await post("/auth/sign-up", {email, password: "Correct-Horse-9"});
            }""", email)
            mails = sorted((here / "target" / "dev-mail").glob("*.eml"))
            token = re.search(r"token=([A-Za-z0-9_-]+)", mails[-1].read_text()).group(1)
            page.evaluate("""async ([email, token]) => {
                const post = (path, body) => fetch(path, {method: "POST",
                    headers: {"content-type": "application/json"}, body: JSON.stringify(body)});
                await post("/auth/verify-email", {token});
                await post("/auth/sign-in", {email, password: "Correct-Horse-9"});
            }""", [email, token])
            registered = page.evaluate(f"async () => {{ {js}\n return await registerPasskey(); }}")
            if registered.get("status") != "passkey_registered":
                fail(f"passkey registration: {registered}")
            page.evaluate("() => fetch('/auth/sign-out', {method: 'POST'})")
            signed_in = page.evaluate(
                f"async (email) => {{ {js}\n return await signInWithPasskey(email); }}", email)
            if signed_in.get("user", {}).get("email") != email:
                fail(f"passkey sign-in: {signed_in}")
            else:
                print("   registerPasskey() and signInWithPasskey() work")
            browser.close()
    finally:
        stop(server)


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    build_docs()
    check_links()
    check_http_api()
    if not QUICK:
        check_readme()
        check_passkey_js()
    if failures:
        print(f"\n{len(failures)} problem(s) in the documentation", flush=True)
        sys.exit(1)
    print("\n==> ok: the documentation does what it says", flush=True)


if __name__ == "__main__":
    main()
