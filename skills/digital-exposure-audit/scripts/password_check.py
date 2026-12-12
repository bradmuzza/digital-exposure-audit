#!/usr/bin/env python3
"""Single password, manually operated in a trusted local terminal."""
import getpass
import hashlib
import re
import sys
import urllib.request
import warnings

BASE = "https://api.pwnedpasswords.com/range/"
MAX_RESPONSE = 2 * 1024 * 1024

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch_range(prefix):
    if not re.fullmatch(r"[A-F0-9]{5}", prefix):
        raise ValueError("Invalid prefix")
    req = urllib.request.Request(BASE + prefix, headers={
        "Add-Padding": "true", "User-Agent": "DigitalExposureAudit/1.0"})
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=15) as response:
        if response.status != 200:
            raise ValueError("Unexpected response")
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("Response too large")
    return raw.decode("ascii")

def match_suffix(suffix, body):
    if not re.fullmatch(r"[A-F0-9]{35}", suffix):
        raise ValueError("Invalid suffix")
    seen = {}
    for line in body.splitlines():
        if not line:
            continue
        m = re.fullmatch(r"([A-Fa-f0-9]{35}):([0-9]{1,12})", line)
        if not m:
            raise ValueError("Malformed provider response")
        candidate, count = m.group(1).upper(), int(m.group(2))
        if candidate in seen:
            raise ValueError("Duplicate provider entry")
        seen[candidate] = count
    if not seen:
        raise ValueError("Empty provider response")
    return seen.get(suffix, 0)

def check(password, fetch=fetch_range):
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return match_suffix(digest[5:], fetch(digest[:5]))

def main():
    if len(sys.argv) != 1 or not (sys.stdin.isatty() and sys.stderr.isatty()):
        print("Run interactively in your own trusted terminal. No arguments or pipes.", file=sys.stderr)
        return 2
    print("Only use this in a private terminal outside any AI assistant. This sends a short hash prefix to HIBP.")
    try:
        if input("Check one of your own passwords? Type YES: ") != "YES":
            return 2
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Password (hidden): ")
        if not password:
            print("Unchecked: empty input.")
            return 2
        try:
            count = check(password)
        finally:
            del password
        print("Status:", "found" if count else "not_found")
        print("Occurrences:", count)
        print("A zero result is not proof of safety. Share only status with the assistant.")
        return 0
    except (Exception, KeyboardInterrupt):
        print("Status: unchecked. Check failed or cancelled; no exposure conclusion.")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
