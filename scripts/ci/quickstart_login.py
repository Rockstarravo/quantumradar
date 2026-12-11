#!/usr/bin/env python3
"""Signs in to a quickstart console as its first administrator, as a browser
would, and checks that the operator API serves the demo findings.

usage: quickstart_login.py CA_FILE PASSWORD_FILE

It follows /auth/login to Keycloak, submits the generated password, sets a
new one when Keycloak asks for it, and returns to the server's callback,
which exchanges the code at the token endpoint. Standard library only. The
passwords are never printed.
"""

import html
import http.cookiejar
import json
import re
import secrets
import ssl
import sys
import time
import urllib.parse
import urllib.request

CONSOLE = "https://localhost:10443"


def main() -> int:
    ca_file, password_file = sys.argv[1], sys.argv[2]
    with open(password_file, encoding="ascii") as f:
        password = f.read().strip()
    context = ssl.create_default_context(cafile=ca_file)
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPCookieProcessor(jar),
    )

    def form_action(page: str) -> str:
        match = re.search(r'<form[^>]*\baction="([^"]+)"', page)
        if not match:
            raise SystemExit("no form on the Keycloak page")
        return html.unescape(match.group(1))

    def post(url: str, fields: dict) -> tuple[str, str]:
        body = urllib.parse.urlencode(fields).encode()
        with opener.open(urllib.request.Request(url, data=body, method="POST")) as r:
            return r.geturl(), r.read().decode()

    with opener.open(CONSOLE + "/auth/login") as r:
        if not r.geturl().startswith("https://localhost:8843/"):
            raise SystemExit("login did not reach Keycloak")
        page = r.read().decode()
    url, page = post(form_action(page), {"username": "admin", "password": password})
    if "password-new" not in page:
        raise SystemExit("Keycloak did not ask for a new password")
    new = secrets.token_urlsafe(24)
    url, page = post(form_action(page), {"password-new": new, "password-confirm": new})
    if not url.startswith(CONSOLE + "/"):
        raise SystemExit("the sign-in did not return to the console")

    with opener.open(CONSOLE + "/auth/session") as r:
        session = json.load(r)
    if session["role"] != "administrator":
        raise SystemExit("the first user is not an administrator")
    print("signed in as an administrator")

    # The demo collector's first scan may still be on its way.
    deadline = time.monotonic() + 180
    while True:
        with opener.open(CONSOLE + "/v1/findings") as r:
            findings = json.load(r)
        items = findings["items"]
        if items:
            print("findings:", len(items))
            return 0
        if time.monotonic() > deadline:
            raise SystemExit("no findings after three minutes")
        time.sleep(5)


if __name__ == "__main__":
    sys.exit(main())
