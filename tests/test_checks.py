"""Offline tests: DNS is faked, so no network is needed."""
import base64
import re

import pytest

import app as app_module
from checker import checks, hardening, net, scan as scanner, verify, website
from checker.report import to_csv

GOOD_KEY = "v=DKIM1; k=rsa; p=" + base64.b64encode(b"x" * 294).decode()


def fake_dns(monkeypatch, records):
    monkeypatch.setattr(checks, "lookup", lambda name, rtype: records.get((name, rtype), []))


def secure_zone(d="example.org"):
    return {
        (d, "NS"): ["ns1.dns.test.", "ns2.dns.test."], (d, "A"): ["93.184.216.34"],
        ("ns1.dns.test", "A"): ["10.0.0.1"], ("ns2.dns.test", "A"): ["10.0.0.2"],
        (d, "MX"): ["10 mail.example.org."], ("mail.example.org", "A"): ["10.0.0.3"],
        (d, "TXT"): ["v=spf1 include:_spf.mail.test -all"],
        ("_dmarc." + d, "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.org"],
        ("default._domainkey." + d, "TXT"): [GOOD_KEY],
        ("_mta-sts." + d, "TXT"): ["v=STSv1; id=1"], ("_smtp._tls." + d, "TXT"): ["v=TLSRPTv1; rua=mailto:t@example.org"],
        (d, "DS"): ["1 13 2 abcd"], (d, "DNSKEY"): ["257 3 13 abcd"], (d, "CAA"): ['0 issue "letsencrypt.org"'],
    }


def test_clean_domain():
    assert checks.clean_domain("https://WWW.Example.com/path?x=1") == "www.example.com"
    assert checks.clean_domain("user@example.com") == "example.com"
    assert checks.clean_domain("example.com:8080") == "example.com"
    for bad in ("", "localhost", "a b.com", "-x.com", "127.0.0.1", "exa mple"):
        assert checks.clean_domain(bad) is None


def test_secure_domain_scores_100(monkeypatch):
    fake_dns(monkeypatch, secure_zone())
    r = checks.analyze("example.org")
    assert [c["name"] for c in r["checks"] if c["status"] == "fail"] == []
    assert r["score"] == 100 and r["grade"] == "A" and r["risk"]["level"] == "Low"


def test_unprotected_domain_is_high_risk(monkeypatch):
    z = {k: v for k, v in secure_zone().items() if "_dmarc" not in k[0] and k[1] not in ("DS", "DNSKEY", "CAA", "TXT")
         and "_domainkey" not in k[0] and "_mta" not in k[0] and "_smtp" not in k[0]}
    fake_dns(monkeypatch, z)
    r = checks.analyze("example.org")
    names = [c["name"] for c in r["checks"] if c["status"] == "fail"]
    assert "DMARC record missing" in names and "SPF record missing" in names
    assert r["risk"]["level"] == "High" and r["score"] < 60


@pytest.mark.parametrize("spf,expected", [
    ("v=spf1 +all", "SPF allows every sender (+all)"),
    ("v=spf1 all", "SPF allows every sender (+all)"),
    ("v=spf1 ?all", "SPF is neutral (?all)"),
    ("v=spf1 ~all", "SPF is soft-fail (~all)"),
    ("v=spf1 ip4:0.0.0.0/0 -all", "SPF authorises the entire internet"),
    ("v=spf1 mx", "SPF has no closing 'all' rule"),
])
def test_spf_findings(monkeypatch, spf, expected):
    fake_dns(monkeypatch, {("example.org", "TXT"): [spf]})
    res, _ = checks.check_spf("example.org")
    assert expected in [i["name"] for i in res.items if i["status"] == "fail"]


def test_spf_good_and_lookup_limit(monkeypatch):
    fake_dns(monkeypatch, {("example.org", "TXT"): ["v=spf1 -all"]})
    res, _ = checks.check_spf("example.org")
    assert not [i for i in res.items if i["status"] == "fail"]
    many = "v=spf1 " + " ".join(f"include:s{i}.test" for i in range(11)) + " -all"
    fake_dns(monkeypatch, {("example.org", "TXT"): [many]})
    res, _ = checks.check_spf("example.org")
    assert any("11 DNS lookups" in i["name"] for i in res.items)


def test_dmarc_variants(monkeypatch):
    def run(rec):
        fake_dns(monkeypatch, {("_dmarc.example.org", "TXT"): [rec]})
        return [i["name"] for i in checks.check_dmarc("example.org")[0].items if i["status"] == "fail"]
    assert "DMARC policy is p=none (monitor only)" in run("v=DMARC1; p=none; rua=mailto:a@b.c")
    assert any("sp=none" in n for n in run("v=DMARC1; p=reject; sp=none; rua=mailto:a@b.c"))
    assert any("50%" in n for n in run("v=DMARC1; p=quarantine; pct=50; rua=mailto:a@b.c"))
    assert run("v=DMARC1; p=reject; rua=mailto:a@b.c") == []


def test_dmarc_inherited_by_subdomain(monkeypatch):
    fake_dns(monkeypatch, {("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; rua=mailto:a@b.c"]})
    res, rec = checks.check_dmarc("www.example.org")
    assert rec and not [i for i in res.items if i["status"] == "fail"]


def test_timeouts_are_not_reported_as_failures(monkeypatch):
    monkeypatch.setattr(checks, "lookup", lambda n, t: None)
    res, _ = checks.check_dmarc("example.org")
    assert [i["status"] for i in res.items] == ["info"]
    with pytest.raises(checks.ResolverError):
        checks.analyze("example.org")


def test_unknown_domain(monkeypatch):
    fake_dns(monkeypatch, {})
    with pytest.raises(checks.DomainNotFound):
        checks.analyze("nonexistent-domain.test")


def test_csv_blocks_formula_injection():
    r = {"domain": "x.com", "scanned_at": "now", "score": 1, "grade": "F",
         "checks": [{"category": "c", "name": "=HYPERLINK(1)", "status": "fail", "severity": "low",
                     "detail": "+1", "fix": "@x", "evidence": "-1"}]}
    out = to_csv(r)
    assert "'=HYPERLINK(1)" in out and "'+1" in out and "'@x" in out


def test_web_flow(monkeypatch):
    fake_dns(monkeypatch, secure_zone())
    monkeypatch.setattr(net, "fetch_site", lambda d: net.Page(ok=False, error="no website"))
    app_module._hits.clear()
    c = app_module.app.test_client()
    assert c.get("/").status_code == 200
    assert c.post("/api/scan", json={"domain": "not a domain", "consent": True}).status_code == 400
    data = c.post("/api/scan", json={"domain": "example.org", "consent": True}).get_json()
    assert data["score"] == 100 and re.fullmatch(r"[0-9a-f]{32}", data["id"])
    html = c.get(f"/report/{data['id']}.html")
    assert html.status_code == 200 and "attachment" in html.headers["Content-Disposition"]
    assert b"example.org" in html.data and b"<circle" in html.data
    assert c.get(f"/report/{data['id']}.csv").status_code == 200
    assert c.get(f"/report/{data['id']}.json").get_json()["domain"] == "example.org"
    assert c.get("/report/" + "0" * 32 + ".html").status_code == 404


def test_rate_limit(monkeypatch):
    fake_dns(monkeypatch, secure_zone())
    monkeypatch.setattr(net, "fetch_site", lambda d: net.Page(ok=False, error="no website"))
    app_module._hits.clear()
    c = app_module.app.test_client()
    codes = [c.post("/api/scan", json={"domain": "bad", "consent": True}).status_code for _ in range(app_module.RATE_LIMIT + 1)]
    assert codes[-1] == 429


def test_summary_and_customer_impact(monkeypatch):
    z = {k: v for k, v in secure_zone().items() if "_dmarc" not in k[0]}
    fake_dns(monkeypatch, z)
    r = checks.analyze("example.org")
    assert r["verdict"] and r["catalog"] and r["checks_total"] == len(r["checks"])
    dm = next(c for c in r["checks"] if c["name"] == "DMARC record missing")
    assert "fake emails" in dm["customer"].lower()
    assert r["top_fixes"][0]["name"] == "DMARC record missing"
    assert all(c["customer"] == "" for c in r["checks"] if c["status"] != "fail")


# ------------------------------------------------------------------ website tests (no network)
from bs4 import BeautifulSoup

GOOD_HTML = """<!doctype html><html lang="en"><head><title>Acme Plumbing | Fast local plumbers</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Acme Plumbing offers emergency repairs, boiler installs and bathroom fitting across the city with same-day appointments.">
<style>body{color:#222;background:#fff;font-family:'Inter',sans-serif}.a{color:#0b5cab}.b{background:#e85d04}</style></head>
<body><header><nav><a href="/">Home</a><a href="/about">About</a><a href="/pricing">Pricing</a><a href="/contact">Contact</a></nav></header>
<h1>Fast plumbers</h1><p>""" + "We fix pipes and boilers quickly. " * 30 + """</p><a href="/quote">Get a quote</a>
<img src="a.jpg"><form><input type="email" name="e"><button>Subscribe</button></form>
<script src="https://embed.tawk.to/x"></script><footer><a href="/privacy">Privacy</a><a href="tel:+911234567890">Call</a></footer></body></html>"""
EX = {"robots": None, "sitemap": False, "security_txt": False, "css": []}


def mkpage(html=GOOD_HTML, **kw):
    d = dict(ok=True, host="acme.test", url="https://acme.test/", status=200, headers={"content-encoding": "gzip"},
             html=html, elapsed_ms=300, size=len(html), https=True)
    d.update(kw)
    return net.Page(**d)


def test_site_analysis_finds_real_features():
    page = mkpage()
    r = website.analyze_site(page, BeautifulSoup(page.html, "html.parser"), EX)
    feats = {f["name"]: f for f in r["features"]}
    assert feats["Live chat or AI chat assistant"]["status"] == "Found"
    assert feats["Contact form"]["status"] == "Missing"      # the email box is a newsletter form, not a contact form
    assert feats["Careers or jobs page"]["status"] == "Missing"
    assert feats["Pricing or plans"]["status"] == "Found"
    fails = [c["name"] for c in r["checks"] if c["status"] == "fail"]
    assert "No robots.txt file" in fails and "1 of 1 images have no alt text" in fails
    assert all(c["customer"] and c["where"] for c in r["checks"] if c["status"] == "fail")
    assert any(c["hex"] == "#0b5cab" for c in r["palette"]["colors"])
    assert r["ai"]["level"] == "none" and "%" not in r["ai"]["label"]


def test_ai_signals_are_evidence_not_percentages():
    html = '<html><head><title>Vite + React</title><meta name="generator" content="Lovable"></head><body>lorem ipsum</body></html>'
    page = mkpage(html, host="shop.lovable.app")
    ai = website.ai_signals(page, BeautifulSoup(html, "html.parser"), html.lower())
    assert ai["level"] == "strong" and len(ai["signals"]) >= 3
    assert all("%" not in s["signal"] for s in ai["signals"])


def test_site_missing_contact_is_flagged():
    html = "<html lang=en><head><title>Some long enough title here</title></head><body><h1>Hi</h1><p>" + "word " * 150 + "</p></body></html>"
    page = mkpage(html)
    r = website.analyze_site(page, BeautifulSoup(html, "html.parser"), EX)
    assert "No obvious way to contact you" in [c["name"] for c in r["checks"] if c["status"] == "fail"]
    assert r["queries"]["missing"] is True


def test_web_security_items():
    page = mkpage(headers={}, https=False, url="http://acme.test/")
    names = [i["name"] for i in website.security_items(page, BeautifulSoup(GOOD_HTML, "html.parser"), EX) if i["status"] == "fail"]
    assert "Website is not available over HTTPS" in names
    page = mkpage(headers={"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'",
                           "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"},
                  http_to_https=True, cert_days=90, cookies=["sid=1; Secure; HttpOnly; SameSite=Lax"])
    items = website.security_items(page, BeautifulSoup("<html></html>", "html.parser"), {**EX, "security_txt": True})
    assert [i["name"] for i in items if i["status"] == "fail"] == []
    page = mkpage(headers={}, tls_error="the certificate has expired")
    assert any("certificate is invalid" in i["name"] for i in website.security_items(page, BeautifulSoup("", "html.parser"), EX))


def test_unreachable_or_blocked_site_is_handled():
    assert website.analyze_site(net.Page(ok=False, error="down"))["reachable"] is False
    r = website.analyze_site(mkpage(status=403))
    assert r["reachable"] and not r["readable"] and "403" in r["error"]
    assert [i["status"] for i in website.security_items(mkpage(status=403), BeautifulSoup("", "html.parser"), EX)] == ["info"]


def test_ssrf_guard_blocks_private_addresses():
    for url in ("http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/", "http://10.0.0.1/", "http://[::1]/", "ftp://example.com/"):
        with pytest.raises(net.FetchError):
            net.safe_get(url)


def test_full_scan_merges_website_into_security(monkeypatch):
    fake_dns(monkeypatch, secure_zone())
    page = mkpage(headers={}, https=False, url="http://example.org/", host="example.org")
    monkeypatch.setattr(net, "fetch_site", lambda d: page)
    monkeypatch.setattr(website, "probe", lambda p, s: EX)
    monkeypatch.setattr(hardening, "_rdap", lambda d: None)
    monkeypatch.setattr(hardening, "_admin", lambda p: ([], 9))
    monkeypatch.setattr(verify, "is_verified", lambda d: False)
    r = scanner.scan("example.org")
    assert r["site"]["readable"] and r["site"]["features"]
    web = [c for c in r["checks"] if c["category"] == "Website security" and c["status"] == "fail"]
    assert any("HTTPS" in c["name"] for c in web) and r["score"] < 100
    app_module._hits.clear()
    c = app_module.app.test_client()
    monkeypatch.setattr(scanner, "scan", lambda d: {**r, "id": None})
    data = c.post("/api/scan", json={"domain": "example.org", "consent": True}).get_json()
    html = c.get(f"/report/{data['id']}.html").data
    assert b"1. How good is your website" in html and b"2. How safe is your website" in html
    assert b"Live chat or AI chat assistant" in html
    assert b"Website quality score" in c.get(f"/report/{data['id']}.csv").data


def _fake_get(pages):
    def get(url, **kw):
        path = "/" + url.split("/", 3)[-1] if url.count("/") >= 3 else "/"
        if path in pages:
            status, body, hdr = pages[path]
            return net.Fetched(url, status, hdr, body.encode(), 50)
        return net.Fetched(url, 404, {}, b"not found", 50)
    return get


def test_admin_portal_detection(monkeypatch):
    home = "<html>Welcome home</html>"
    monkeypatch.setattr(net, "safe_get", _fake_get({
        "/wp-login.php": (200, '<form><input type="password" name="pwd"></form>', {}),
        "/phpmyadmin/": (200, "phpMyAdmin login", {}),
        "/admin": (200, home, {}),                      # soft-404 identical to the homepage: must not count
        "/manager/html": (401, "", {"www-authenticate": 'Basic realm="x"'})}))
    page = mkpage(home, host="acme.test")
    found, tested = hardening._admin(page)
    monkeypatch.setattr(hardening, "_rdap", lambda d: None)
    assert "Admin portal check not run" in [i["name"] for i in hardening.items("acme.test", page, verified=False)]
    assert {p for p, _, _ in found} == {"/wp-login.php", "/phpmyadmin/", "/manager/html"} and tested == len(hardening.ADMIN_PATHS)
    monkeypatch.setattr(hardening, "_rdap", lambda d: None)
    names = {i["name"]: i for i in hardening.items("acme.test", page, verified=True)}
    assert names["Admin login page is reachable from the internet"]["severity"] == "high"
    monkeypatch.setattr(net, "safe_get", _fake_get({}))
    assert "No admin login page found on common paths" in [i["name"] for i in hardening.items("acme.test", page, verified=True)]


def test_registrar_lock_cdn_and_routine(monkeypatch):
    from datetime import datetime, timedelta, timezone
    monkeypatch.setattr(hardening, "_admin", lambda p: ([], 9))
    soon = datetime.now(timezone.utc) + timedelta(days=10)
    monkeypatch.setattr(hardening, "_rdap", lambda d: {"domain": d, "status": ["active"], "expires": soon})
    page = mkpage(headers={"cf-ray": "abc"})
    its = hardening.items("acme.com", page)
    bad = [i["name"] for i in its if i["status"] == "fail"]
    assert "Registrar transfer lock not enabled" in bad and "Domain registration expires in 9 days" in bad or "Domain registration expires in 10 days" in bad
    assert any(i["name"] == "CDN or WAF detected: Cloudflare" for i in its)
    monkeypatch.setattr(hardening, "_rdap", lambda d: {"domain": d, "status": ["client transfer prohibited"], "expires": None})
    assert any(i["name"] == "Registrar transfer lock enabled" for i in hardening.items("acme.com", page))
    rt = {x["title"]: x for x in hardening.routine(its)}
    assert rt["Registrar transfer lock"]["state"] == "issue" and rt["Origin IP protection (CDN or WAF)"]["state"] == "ok"
    assert rt["Registrar account 2FA"]["state"] == "manual" and rt["Backup job status"]["state"] == "manual"


def test_anyone_can_scan_but_government_domains_are_blocked(monkeypatch):
    fake_dns(monkeypatch, secure_zone())
    monkeypatch.setattr(net, "fetch_site", lambda d: net.Page(ok=False, error="no website"))
    monkeypatch.setattr(verify, "is_verified", lambda d: False)
    app_module._hits.clear()
    c = app_module.app.test_client()
    assert c.post("/api/scan", json={"domain": "example.org"}).status_code == 200      # no tick box needed
    for d in ("something.gov.in", "x.nic.in", "army.mil", "whitehouse.gov"):
        assert c.post("/api/scan", json={"domain": d}).status_code == 403


def test_zone_transfer_only_runs_when_owner_verified(monkeypatch):
    fake_dns(monkeypatch, secure_zone())
    res, _ = checks.check_ns("example.org")
    assert "Zone transfer test not run" in [i["name"] for i in res.items]
    monkeypatch.setattr(checks, "lookup", lambda n, t: {("ns1.dns.test", "A"): ["10.0.0.1"], ("ns2.dns.test", "A"): ["10.0.0.2"], ("example.org", "NS"): ["ns1.dns.test.", "ns2.dns.test."]}.get((n, t), []))
    res, _ = checks.check_ns("example.org", allow_axfr=lambda: True)
    assert "Zone transfer test not run" not in [i["name"] for i in res.items]


def test_ownership_verification(monkeypatch):
    t = verify.token("acme.test")
    assert t == verify.token("acme.test") and t != verify.token("other.test") and len(t) == 24
    fake_dns(monkeypatch, {("_sitecheck.acme.test", "TXT"): [f"sitecheck-verify={t}"]})
    assert verify.is_verified("acme.test") is True
    fake_dns(monkeypatch, {("_sitecheck.acme.test", "TXT"): ["sitecheck-verify=wrong"]})
    monkeypatch.setattr(net, "safe_get", lambda *a, **k: (_ for _ in ()).throw(net.FetchError("x")))
    assert verify.is_verified("acme.test") is False
    monkeypatch.setattr(net, "safe_get", lambda url, **k: net.Fetched(url, 200, {}, f"sitecheck-verify={t}".encode(), 5))
    assert verify.is_verified("acme.test") is True


def test_routine_locks_admin_item_until_verified():
    items = [{"name": "Admin portal check not run", "status": "info"}]
    r = {x["title"]: x for x in hardening.routine(items, verified=False)}
    assert r["Admin portal access"]["state"] == "locked"


def test_legal_pages_and_health():
    c = app_module.app.test_client()
    assert c.get("/healthz").data == b"ok"
    for path, word in (("/terms", b"permission"), ("/privacy", b"DPDP")):
        r = c.get(path)
        assert r.status_code == 200 and word in r.data
