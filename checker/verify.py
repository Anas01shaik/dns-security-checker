"""Proof of domain ownership. Extra checks that make additional requests (admin portal exposure)
only run for domains whose owner has added this token to DNS or to a file on the website."""
import hashlib
import hmac
import os
import secrets

from . import checks, net

SECRET = os.environ.get("SECRET_KEY") or secrets.token_hex(16)  # set SECRET_KEY so tokens survive restarts


def token(domain: str) -> str:
    return hmac.new(SECRET.encode(), domain.encode(), hashlib.sha256).hexdigest()[:24]


def instructions(domain: str) -> dict:
    t = token(domain)
    return {"txt_name": f"_sitecheck.{domain}", "txt_value": f"sitecheck-verify={t}",
            "file_url": f"https://{domain}/.well-known/sitecheck.txt", "file_text": f"sitecheck-verify={t}"}


def is_verified(domain: str) -> bool:
    want = f"sitecheck-verify={token(domain)}"
    if any(want in r for r in (checks.lookup(f"_sitecheck.{domain}", "TXT") or [])):
        return True
    try:
        f = net.safe_get(f"https://{domain}/.well-known/sitecheck.txt", max_bytes=2000)
        return f.status == 200 and want in f.text
    except net.FetchError:
        return False
