"""Hardening checks (registrar lock and expiry, admin portal exposure, CDN/WAF, CMS version, uptime)
and the security-routine checklist built on top of all results."""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import net
from .checks import CAT_DNS, CAT_WEB, Results

ADMIN_PATHS = [  # (path, label, severity, page markers)
    ("/wp-login.php", "WordPress login", "medium", ("wp-login", "user_login")),
    ("/wp-admin/", "WordPress admin", "medium", ("wp-login", "wp-admin")),
    ("/administrator/", "Joomla administrator", "medium", ("joomla", "com_login")),
    ("/admin", "Admin area", "medium", ()), ("/admin/login", "Admin login", "medium", ()), ("/admin.php", "Admin area", "medium", ()),
    ("/phpmyadmin/", "phpMyAdmin (database admin)", "high", ("phpmyadmin", "pma_")),
    ("/adminer.php", "Adminer (database admin)", "high", ("adminer",)),
    ("/manager/html", "Tomcat manager", "high", ("tomcat",)),
]
PW = re.compile(r"type\s*=\s*[\"']?password", re.I)
CDNS = {"Cloudflare": ("cf-ray", None), "Amazon CloudFront": ("x-amz-cf-id", None), "Sucuri": ("x-sucuri-id", None),
        "Akamai": ("x-akamai-transformed", None), "Imperva": ("x-iinfo", None), "Fastly": ("x-served-by", "cache-"),
        "Vercel": ("x-vercel-id", None), "Netlify": ("x-nf-request-id", None), "Azure Front Door": ("x-azure-ref", None)}
LOCKABLE = {"com", "net", "org", "info", "biz", "io", "co", "app", "dev", "xyz", "online", "site", "tech", "store", "in"}


def _probe_admin(root, home, item):
    path, label, sev, marks = item
    try:
        f = net.safe_get(root + path, max_bytes=60_000)
    except net.FetchError:
        return None
    if urlsplit(f.url).path.rstrip("/") == "":
        return None  # bounced to the homepage
    if f.status == 401 and "www-authenticate" in f.headers:
        return path, label, "low"
    body = f.text
    if f.status == 200 and body[:2000] != home and (PW.search(body) or any(m in body.lower() for m in marks)):
        return path, label, sev
    return None


def _rdap(domain):
    labels = domain.split(".")
    for i in range(min(3, len(labels) - 1)):
        cand = ".".join(labels[i:])
        try:
            f = net.safe_get(f"https://rdap.org/domain/{cand}", max_bytes=400_000)
        except net.FetchError:
            return None
        if f.status == 200:
            try:
                j = json.loads(f.text)
            except ValueError:
                return None
            exp = next((e.get("eventDate") for e in j.get("events", []) if e.get("eventAction") == "expiration"), None)
            try:
                exp = datetime.fromisoformat(exp.replace("Z", "+00:00")) if exp else None
            except ValueError:
                exp = None
            return {"domain": cand, "status": j.get("status", []), "expires": exp}
    return None


def items(domain, page, verified=False):
    web, dns = Results(CAT_WEB), Results(CAT_DNS)
    with ThreadPoolExecutor(2) as ex:
        rd = ex.submit(_rdap, domain)
        ad = ex.submit(lambda: _admin(page)) if verified and page.ok and page.status < 400 else None
        info = rd.result()
        found, tested = ad.result() if ad else ([], 0)

    if not page.ok:
        web.info("Website uptime and status", page.error or "The website could not be reached.")
    elif page.status >= 500:
        web.bad("high", "Website uptime and status: server error", f"The homepage answered HTTP {page.status}.", "Check your server logs and hosting status.", where="Your hosting control panel and server error logs.",
                customer="Customers see an error page instead of your site.")
    elif page.status < 400:
        web.ok("Website uptime and status OK", f"HTTP {page.status}, {page.elapsed_ms} ms")
    if page.ok and page.status < 400:
        if not verified:
            web.info("Admin portal check not run", "This check makes extra requests to common admin addresses, so it only runs on domains you have proven you own. See 'Unlock the extra checks'.")
        elif found:
            sev = "high" if any(s == "high" for _, _, s in found) else "medium" if any(s == "medium" for _, _, s in found) else "low"
            ev = "; ".join(f"{p} ({l})" for p, l, _ in found)
            web.bad(sev, "Admin login page is reachable from the internet",
                    "Anyone can open this page and try passwords automatically. Being reachable is not the same as being vulnerable, but it is the most attacked part of most sites.",
                    "Restrict it to your own IP addresses or a VPN, require 2FA, limit login attempts, and keep the software updated. Database tools such as phpMyAdmin should never be public.",
                    ev, "Your CMS or hosting settings (IP allow-list, login protection plugin, or a Cloudflare Access rule), and your web server config.",
                    "Nothing visible, but attackers can try thousands of passwords against it every hour.")
        else:
            web.ok("No admin login page found on common paths", f"Checked {tested} common paths. A custom path would not be found.")
        h = page.headers
        cdn = next((n for n, (k, v) in CDNS.items() if k in h and (v is None or v in h[k].lower())), None) or ("Cloudflare" if h.get("server", "").lower() == "cloudflare" else None)
        if cdn:
            web.ok(f"CDN or WAF detected: {cdn}", "A CDN or WAF in front of the server helps hide the real server address and absorb attacks. This cannot confirm the origin IP is actually hidden.")
        else:
            web.bad("low", "No CDN or WAF detected", "The response carries no sign of a known CDN or firewall, so the server may face the internet directly. This is not conclusive.", "Put the site behind a CDN or WAF (for example Cloudflare) and allow only its addresses to reach your server.",
                    where="Your DNS host (switch on proxying) and your server firewall.", customer="Nothing visible. Attacks reach your server directly and can take the site down.")
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']*\d+\.\d+[^"\']*)', page.html, re.I)
        if m:
            web.bad("low", "CMS version is visible in the page source", "Attackers search for known flaws in the exact version. The scanner cannot tell whether it is up to date, so keep the CMS, plugins and themes updated.",
                    "Hide the version number and update regularly.", m.group(1), "Your theme's header or an SEO/security plugin.", "Nothing visible.")

    tld = domain.rsplit(".", 1)[-1]
    if info is None:
        dns.info("Registrar transfer lock and expiry", "The registry lookup (RDAP) was unavailable for this domain.")
    else:
        if tld not in LOCKABLE:
            dns.info("Registrar transfer lock", f".{tld} domains may not publish lock status. Check with your registrar.")
        elif any("transfer prohibited" in s.lower() for s in info["status"]):
            dns.ok("Registrar transfer lock enabled", "", ", ".join(info["status"]))
        else:
            dns.bad("medium", "Registrar transfer lock not enabled", "Without the lock, a stolen or tricked registrar account can move the domain away in minutes.",
                    "Turn on the transfer lock (clientTransferProhibited) and enable 2FA on the registrar account.", ", ".join(info["status"]) or "no status published",
                    "Your registrar account: Domain settings, Transfer lock or Domain lock.", "Nothing, until a hijack: the whole site and email could be taken over.")
        if info["expires"]:
            days = (info["expires"] - datetime.now(timezone.utc)).days
            if days < 30:
                dns.bad("high", f"Domain registration expires in {days} days", "An expired domain takes the website and email offline and can be bought by someone else.", "Renew now and turn on auto-renew.", where="Your registrar account.",
                        customer="The website and email stop working, and the name may be taken over.")
            else:
                dns.ok("Domain registration has time left", f"{days} days")
    return web.items + dns.items


def _admin(page):
    root = f"{'https' if page.https else 'http'}://{page.host}"
    home = page.html[:2000]
    with ThreadPoolExecutor(6) as ex:
        res = list(ex.map(lambda i: _probe_admin(root, home, i), ADMIN_PATHS))
    return [r for r in res if r], len(ADMIN_PATHS)


# ------------------------------------------------------------------ the routine checklist
ROUTINE = [  # (group, title, tip, kind, keywords that link it to scan results)
    ("Domain and DNS", "Registrar transfer lock", "Turn on the transfer lock at your registrar so nobody can move the domain away.", "auto", ("transfer lock",)),
    ("Domain and DNS", "Registrar account 2FA", "Use multi-factor sign-in on the registrar account. A scan can't see this, so check it yourself.", "manual", ()),
    ("Domain and DNS", "DNSSEC", "Sign your DNS so visitors can be protected from spoofed DNS answers.", "auto", ("dnssec",)),
    ("Domain and DNS", "CAA records", "Only the certificate authorities you approve can issue certificates for your domain.", "auto", ("caa",)),
    ("Domain and DNS", "SPF, DKIM and DMARC", "Stops attackers sending phishing email as your domain.", "auto", ("spf", "dkim", "dmarc")),
    ("Domain and DNS", "Origin IP protection (CDN or WAF)", "Keep the real server address behind a CDN or firewall, and keep mail on separate infrastructure where you can.", "auto", ("cdn or waf",)),
    ("Prevention before an attack", "HTTPS everywhere and HSTS", "Redirect all pages to HTTPS and send the HSTS header.", "auto", ("https", "hsts")),
    ("Prevention before an attack", "Patches and dependencies", "Keep the CMS, plugins, themes and server packages updated and delete unused ones. A scan can't see patch levels.", "manual", ("cms version",)),
    ("Prevention before an attack", "Admin portal access", "Keep admin pages off the open internet or behind IP limits, 2FA and login rate limits.", "auto", ("admin login",)),
    ("Prevention before an attack", "Strong passwords, 2FA and least privilege", "Unique credentials, 2FA on admin and hosting panels, and only the permissions each role needs.", "manual", ()),
    ("Prevention before an attack", "Input validation, WAF and rate limiting", "Validate user input against SQL injection and XSS, run a WAF, and rate limit bots and brute force.", "manual", ()),
    ("Prevention before an attack", "Off-site backups and restore tests", "Daily automated backups kept away from the live server, restored as a test regularly.", "manual", ()),
    ("Daily checks", "Uptime and response status", "The site loads cleanly and returns normal status codes without surprise redirects.", "auto", ("uptime and status",)),
    ("Daily checks", "SSL certificate health and mixed content", "Valid, not near expiry, and no insecure files on secure pages.", "auto", ("certificate", "mixed content")),
    ("Daily checks", "Login and admin alerts", "Watch for failed-login spikes, new admin accounts and odd login places or times.", "manual", ()),
    ("Daily checks", "Traffic and error logs", "Spot traffic surges, bot spikes and bursts of 4xx or 5xx errors early.", "manual", ()),
    ("Daily checks", "Malware and file integrity", "Look for unexpected file changes, new web shells and malware alerts.", "manual", ()),
    ("Daily checks", "Backup job status", "Confirm last night's backup finished cleanly.", "manual", ()),
]


def routine(items, verified=False):
    out = []
    for group, title, tip, kind, keys in ROUTINE:
        hits = [i for i in items if keys and any(k in i["name"].lower() for k in keys) and i["status"] in ("pass", "fail")]
        state = "issue" if any(i["status"] == "fail" for i in hits) else "ok" if hits and kind == "auto" else ("manual" if kind == "manual" else "unknown")
        if keys == ("admin login",) and not verified:
            state = "locked"
        out.append({"group": group, "title": title, "tip": tip, "kind": kind, "state": state, "found": [i["name"] for i in hits]})
    return out
