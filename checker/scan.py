"""Runs the website checks and the DNS checks together."""
from concurrent.futures import ThreadPoolExecutor

from bs4 import BeautifulSoup

from . import checks, hardening, net, verify, website

_POOL = ThreadPoolExecutor(4)


def _is_verified(domain):
    try:
        return verify.is_verified(domain)
    except Exception:
        return False


def _site_bundle(domain, vf):
    verified = False
    try:
        verified = vf.result()
        page = net.fetch_site(domain)
        if page.ok and page.status < 400:
            soup = BeautifulSoup(page.html, "html.parser")
            ex = website.probe(page, soup)
        else:
            soup, ex = None, None
        site = website.analyze_site(page, soup, ex)
        items = website.security_items(page, soup or BeautifulSoup("", "html.parser"), ex or {"security_txt": False})
        return site, items + hardening.items(domain, page, verified), verified
    except Exception:  # never let a website problem break the DNS scan
        return {"reachable": False, "readable": False, "scope": website.SCOPE,
                "error": "The website check failed unexpectedly. The DNS and email results are still valid."}, [], verified


def scan(raw_domain):
    domain = checks.clean_domain(raw_domain)
    if not domain:
        raise ValueError("Enter a valid domain name such as example.com")
    if domain.endswith(checks.BLOCKED_SUFFIXES):
        raise checks.BlockedDomain("This service does not scan government or defence domains.")
    vf = _POOL.submit(_is_verified, domain)
    fut = _POOL.submit(_site_bundle, domain, vf)
    result = checks.analyze(domain, extra_items=lambda: fut.result()[1], allow_active=vf.result)
    result["site"] = fut.result()[0]
    result["verified"] = fut.result()[2]
    result["verify"] = verify.instructions(domain)
    result["routine"] = hardening.routine(result["checks"], result["verified"])
    return result
