"""DNS and email-spoofing checks.

Every check reads PUBLIC DNS records only. Each finding is one of:
  pass - the control is in place
  fail - a problem, with a severity (critical/high/medium/low)
  info - not scored (could not be determined, or not applicable)
A lookup that times out is reported as "info", never as a failure.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.exception
import dns.query
import dns.resolver
import dns.zone

RESOLVERS = [r.strip() for r in os.environ.get("DNS_RESOLVERS", "1.1.1.1,8.8.8.8").split(",") if r.strip()]
WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3}
DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "mail", "dkim",
    "s1", "s2", "smtp", "mandrill", "zoho", "amazonses", "sendgrid", "mailgun",
    "protonmail", "cm", "mxvault", "everlytickey1", "scph1118", "mte1",
]
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

CAT_AUTH = "Email authentication"
CAT_MAIL = "Email delivery"
CAT_DNS = "DNS and domain"
CAT_WEB = "Website security"


class ScanError(Exception):
    pass


class DomainNotFound(ScanError):
    pass


class ResolverError(ScanError):
    pass


class BlockedDomain(ScanError):
    pass


# Government and defence domains are not scanned by this service (protected systems under Indian law).
BLOCKED_SUFFIXES = (".gov.in", ".nic.in", ".mil.in", ".gov", ".mil")


def clean_domain(raw: str) -> str | None:
    d = (raw or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = re.split(r"[/?#]", d, 1)[0].rsplit("@", 1)[-1].split(":")[0].rstrip(".")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return d if DOMAIN_RE.match(d) else None


def lookup(name: str, rtype: str):
    """List of text answers; [] = definitely none; None = lookup failed (timeout, SERVFAIL)."""
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = RESOLVERS
    r.timeout, r.lifetime = 3, 6
    try:
        ans = r.resolve(name, rtype, raise_on_no_answer=True)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException:
        return None
    if rtype == "TXT":
        return ["".join(s.decode("utf-8", "replace") for s in rd.strings) for rd in ans]
    return [rd.to_text() for rd in ans]


def _climb(domain: str):
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class Results:
    def __init__(self, category: str):
        self.category, self.items, self.meta = category, [], {}

    def _add(self, name, status, severity, detail, fix, evidence, where="", customer=""):
        self.items.append({"category": self.category, "name": name, "status": status,
                           "severity": severity, "detail": detail, "fix": fix, "evidence": evidence,
                           "where": where, "customer": customer})

    def ok(self, name, detail="", evidence=""):
        self._add(name, "pass", None, detail, "", evidence)

    def bad(self, sev, name, detail, fix, evidence="", where="", customer=""):
        self._add(name, "fail", sev, detail, fix, evidence, where, customer)

    def info(self, name, detail="", evidence=""):
        self._add(name, "info", None, detail, "", evidence)


# ---------------------------------------------------------------- email authentication
def _count_spf_lookups(record, seen, depth=0):
    if depth > 8:
        return 0
    n = 0
    for tok in record.split()[1:]:
        body = tok.lstrip("+-~?")
        mech = re.split(r"[:=/]", body.lower(), 1)[0]
        if mech in ("include", "redirect"):
            n += 1
            m = re.split(r"[:=]", body, 1)
            target = m[1].lower() if len(m) > 1 else ""
            if target and target not in seen:
                seen.add(target)
                sub = [t for t in (lookup(target, "TXT") or []) if t.lower().startswith("v=spf1")]
                if sub:
                    n += _count_spf_lookups(sub[0], seen, depth + 1)
        elif mech in ("a", "mx", "ptr", "exists"):
            n += 1
    return n


def check_spf(domain):
    res = Results(CAT_AUTH)
    txt = lookup(domain, "TXT")
    if txt is None:
        res.info("SPF", "TXT lookup failed, so SPF could not be checked.")
        res.meta["spf"] = "unknown"
        return res, None
    recs = [t for t in txt if t.lower().startswith("v=spf1")]
    if not recs:
        res.bad("high", "SPF record missing",
                "No SPF record. Receivers cannot check which servers may send mail for this domain.",
                f"Publish a TXT record, e.g.  v=spf1 include:<your mail provider> -all")
        res.meta["spf"] = "missing"
        return res, None
    if len(recs) > 1:
        res.bad("high", "Multiple SPF records",
                "More than one SPF record causes a permanent error (PermError), so SPF fails for every message.",
                "Merge all senders into one v=spf1 record.", " | ".join(recs))
    rec = recs[0]
    toks = rec.split()[1:]
    all_tok = next((t for t in toks if re.split(r"[:=/]", t.lstrip("+-~?").lower(), 1)[0] == "all"), None)
    has_redirect = any(t.lower().startswith("redirect=") for t in toks)
    wide = [t for t in toks if t.lower().lstrip("+-~?").startswith(("ip4:", "ip6:")) and t.endswith("/0")]
    if wide:
        res.bad("critical", "SPF authorises the entire internet",
                f"{wide[0]} allows every address to send as this domain.", "Remove it and list only your real sender IPs.", rec)
        res.meta["spf"] = "permissive"
    elif all_tok is None:
        if has_redirect:
            res.ok("SPF record present", "Policy is delegated with redirect=.", rec)
            res.meta["spf"] = "strict"
        else:
            res.bad("medium", "SPF has no closing 'all' rule",
                    "Without -all or ~all, senders not listed get a neutral result and are not rejected.",
                    "End the record with -all.", rec)
            res.meta["spf"] = "weak"
    else:
        q = all_tok[0] if all_tok[0] in "+-~?" else "+"
        if q == "+":
            res.bad("critical", "SPF allows every sender (+all)",
                    "Anyone on the internet passes SPF for this domain, which is the same as having no protection.",
                    "Change +all to -all.", rec)
            res.meta["spf"] = "permissive"
        elif q == "?":
            res.bad("high", "SPF is neutral (?all)", "Neutral tells receivers to take no action on forged mail.",
                    "Change ?all to -all (or ~all while testing).", rec)
            res.meta["spf"] = "permissive"
        elif q == "~":
            res.bad("low", "SPF is soft-fail (~all)",
                    "Forged mail is flagged but often still delivered. It is acceptable once DMARC enforces.",
                    "Move to -all when every legitimate sender is listed.", rec)
            res.meta["spf"] = "soft"
        else:
            res.ok("SPF record present with -all", "Unlisted servers are told to fail.", rec)
            res.meta["spf"] = "strict"
    if any(t.lstrip("+-~?").lower().split(":")[0] == "ptr" for t in toks):
        res.bad("low", "SPF uses the 'ptr' mechanism", "ptr is slow and discouraged by RFC 7208.", "Remove ptr.", rec)
    n = _count_spf_lookups(rec, set())
    if n > 10:
        res.bad("high", f"SPF needs {n} DNS lookups (limit is 10)",
                "Receivers stop at 10 and return PermError, so SPF fails even for legitimate mail.",
                "Remove unused includes or flatten the record.", rec)
    else:
        res.ok("SPF lookup count within limit", f"{n} of 10 DNS lookups used.")
    return res, rec


def check_dmarc(domain):
    res = Results(CAT_AUTH)
    rec, source, failed = [], None, False
    for cand in _climb(domain):
        txt = lookup("_dmarc." + cand, "TXT")
        if txt is None:
            failed = True
            continue
        rec = [t for t in txt if t.lower().startswith("v=dmarc1")]
        if rec:
            source = cand
            break
    if not rec:
        if failed:
            res.info("DMARC", "Lookup failed, so DMARC could not be checked.")
            res.meta["dmarc"] = "unknown"
        else:
            res.bad("critical", "DMARC record missing",
                    "Nothing tells receivers to reject mail that fails SPF/DKIM, so forged mail is delivered normally.",
                    f"Publish TXT at _dmarc.{domain}:  v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}")
            res.meta["dmarc"] = "missing"
        return res, None
    if len(rec) > 1:
        res.bad("high", "Multiple DMARC records", "Receivers ignore DMARC when more than one record exists.",
                "Keep exactly one record.", " | ".join(rec))
    d = rec[0]
    ev = d + (f"  (inherited from {source})" if source != domain else "")
    tags = {}
    for part in d.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    p = tags.get("p", "").lower()
    res.meta["dmarc"], res.meta["dmarc_issue"] = p or "invalid", False
    if p == "reject":
        res.ok("DMARC policy is reject", "Failing mail is rejected. This is the strongest setting.", ev)
    elif p == "quarantine":
        res.bad("low", "DMARC policy is quarantine", "Failing mail goes to spam. Reject gives full protection.",
                "Move to p=reject once reports look clean.", ev)
    elif p == "none":
        res.bad("high", "DMARC policy is p=none (monitor only)",
                "Spoofed mail is reported but still delivered. This does not stop spoofing.",
                "Move to p=quarantine, then p=reject.", ev)
    else:
        res.bad("high", "DMARC policy missing or invalid", "No valid p= value, so receivers ignore the record.",
                "Set p=reject (or quarantine).", ev)
    if p in ("quarantine", "reject"):
        if tags.get("sp", "").lower() == "none":
            res.bad("medium", "DMARC leaves subdomains unprotected (sp=none)",
                    "Attackers can spoof subdomains such as billing." + domain + ".",
                    "Remove sp= or set sp=reject.", ev)
            res.meta["dmarc_issue"] = True
        pct = tags.get("pct", "100")
        if pct.isdigit() and int(pct) < 100:
            res.bad("medium", f"DMARC applies to only {pct}% of mail",
                    "The remainder of failing mail is delivered without the policy.", "Raise pct to 100.", ev)
            res.meta["dmarc_issue"] = True
    if tags.get("rua"):
        res.ok("DMARC reporting enabled", "Aggregate reports are sent to " + tags["rua"].split(",")[0])
    else:
        res.bad("low", "DMARC has no reporting address (rua)", "You cannot see who sends mail as your domain.",
                f"Add rua=mailto:dmarc@{domain}", ev)
    return res, d


def _dkim_probe(domain, sel):
    name = f"{sel}._domainkey.{domain}"
    txt = lookup(name, "TXT")
    if txt is None:
        return sel, None
    keys = [t for t in txt if re.search(r"(^|;)\s*p=", t)]
    return sel, (keys[0] if keys else "")


def check_dkim(domain):
    res = Results(CAT_AUTH)
    with ThreadPoolExecutor(10) as ex:
        out = list(ex.map(lambda s: _dkim_probe(domain, s), DKIM_SELECTORS))
    found = [(s, k) for s, k in out if k]
    failed = sum(1 for _, k in out if k is None)
    found_sel = [s for s, _ in found]
    if not found:
        if failed > len(out) // 2:
            res.info("DKIM", "Most lookups failed, so DKIM could not be checked.")
        else:
            res.bad("low", "No DKIM key found on common selectors",
                    f"Checked {len(out)} common selector names. DKIM may still exist under a custom selector "
                    "that this tool cannot guess, so treat this as unconfirmed.",
                    "Enable DKIM signing at your mail provider and publish the key.")
        return res, found_sel
    weak = []
    for s, k in found:
        m = re.search(r"p=([A-Za-z0-9+/=\s]+)", k)
        kt = re.search(r"k=([a-z0-9]+)", k)
        if m and (not kt or kt.group(1) == "rsa"):
            try:
                if len(base64.b64decode("".join(m.group(1).split()), validate=False)) < 250:
                    weak.append(s)
            except (binascii.Error, ValueError):
                pass
    res.ok("DKIM key published", "Found on selector(s): " + ", ".join(found_sel))
    if weak:
        res.bad("medium", "DKIM key shorter than 2048 bits",
                "Selector(s) " + ", ".join(weak) + " use a short RSA key that is within reach of attackers.",
                "Rotate to a 2048-bit key.")
    return res, found_sel


# ---------------------------------------------------------------- mail delivery
def check_mx(domain):
    res = Results(CAT_MAIL)
    mx = lookup(domain, "MX")
    state = {"records": mx or [], "receives": False}
    if mx is None:
        res.info("Mail servers (MX)", "Lookup failed.")
        return res, state
    if not mx:
        res.info("No MX records", "This name does not receive email.")
        return res, state
    hosts = []
    for m in mx:
        pref, _, host = m.partition(" ")
        hosts.append(host.rstrip(".").lower())
    if hosts == [""]:
        res.ok("Null MX published", "The domain states it does not receive email.")
        return res, state
    state["receives"] = True
    bad = [h for h in hosts[:6] if lookup(h, "A") == [] and lookup(h, "AAAA") == []]
    if bad:
        res.bad("medium", "MX points to a host that does not resolve", ", ".join(bad) + " has no A/AAAA record.",
                "Fix or remove the MX entry. Attackers can also register dead mail hosts.")
    else:
        res.ok("MX hosts resolve", f"{len(hosts)} mail server(s).", ", ".join(hosts))
    if len(hosts) < 2:
        res.info("Single mail server", "Only one MX record, so there is no failover. This is a reliability note, not scored.")
    return res, state


def check_transport(domain, mx_state):
    res = Results(CAT_MAIL)
    if not mx_state["receives"]:
        res.info("MTA-STS / TLS-RPT", "Skipped because this name does not receive mail.")
        return res
    sts = lookup("_mta-sts." + domain, "TXT")
    if sts is None:
        res.info("MTA-STS", "Lookup failed.")
    elif any("v=stsv1" in t.lower() for t in sts):
        res.ok("MTA-STS published", "Senders are told to require TLS. The policy file itself is not fetched by this tool.")
    else:
        res.bad("low", "MTA-STS not published",
                "Mail sent to this domain can be downgraded to plaintext by a network attacker.",
                "Publish _mta-sts TXT and host /.well-known/mta-sts.txt.")
    rpt = lookup("_smtp._tls." + domain, "TXT")
    if rpt is None:
        res.info("TLS-RPT", "Lookup failed.")
    elif any("v=tlsrptv1" in t.lower() for t in rpt):
        res.ok("TLS-RPT published", "TLS failure reports are enabled.")
    else:
        res.bad("low", "TLS-RPT not published", "You will not hear about TLS delivery failures.",
                f"Publish _smtp._tls TXT:  v=TLSRPTv1; rua=mailto:tls@{domain}")
    return res


# ---------------------------------------------------------------- DNS and domain
def _axfr(ns):
    ips = [i for i in (lookup(ns, "A") or []) if _is_public(i)]
    if not ips:
        return ns, None, False
    return ns, ips[0], True


def check_ns(domain, allow_axfr=lambda: False):
    res = Results(CAT_DNS)
    ns = lookup(domain, "NS")
    if ns is None:
        res.info("Nameservers", "NS lookup failed.")
        return res, []
    ns = sorted({n.rstrip(".").lower() for n in ns})
    if not ns:
        res.info("No NS records at this exact name",
                 "This is probably a subdomain. Scan the registered domain (for example example.com) for nameserver, DNSSEC and zone-transfer checks.")
        return res, []
    if len(ns) < 2:
        res.bad("high", "Only one nameserver", "A single nameserver is a single point of failure.",
                "Use at least two nameservers on different networks.", ns[0])
    else:
        res.ok("Two or more nameservers", f"{len(ns)} nameservers.", ", ".join(ns))
    dead = [n for n in ns if lookup(n, "A") == [] and lookup(n, "AAAA") == []]
    if dead:
        res.bad("high", "Nameserver does not resolve", ", ".join(dead) + " has no address record.",
                "Fix or remove the NS entry.")

    def try_xfr(n):
        ips = [i for i in (lookup(n, "A") or []) if _is_public(i)]
        if not ips:
            return n, None
        try:
            z = dns.zone.from_xfr(dns.query.xfr(ips[0], domain, lifetime=6, timeout=3))
            return n, len(z.nodes)
        except Exception:
            return n, -1

    if not allow_axfr():
        res.info("Zone transfer test not run", "This test sends zone-transfer requests to your nameservers, so it only runs on domains you have proven you own. See 'Unlock the extra checks'.")
        return res, ns
    with ThreadPoolExecutor(4) as ex:
        tried = list(ex.map(try_xfr, ns[:4]))
    opened = [(n, c) for n, c in tried if c is not None and c >= 0]
    tested = [n for n, c in tried if c is not None]
    if opened:
        res.bad("critical", "Zone transfer (AXFR) is open",
                f"{opened[0][0]} handed over the entire zone ({opened[0][1]} names) to an anonymous request, exposing internal hostnames.",
                "Restrict AXFR to your secondary nameservers.")
    elif tested:
        res.ok("Zone transfer refused", f"Tested {len(tested)} nameserver(s); none allowed AXFR.")
    return res, ns


def check_dnssec(domain):
    res = Results(CAT_DNS)
    ds, key = lookup(domain, "DS"), lookup(domain, "DNSKEY")
    if ds is None or key is None:
        res.info("DNSSEC", "Lookup failed.")
    elif ds and key:
        res.ok("DNSSEC enabled", "DS record at the parent and DNSKEY at the zone. Signatures are not validated by this tool.")
    elif key and not ds:
        res.bad("medium", "DNSSEC chain broken: DNSKEY but no DS",
                "The zone is signed but the parent does not vouch for it, so validation gives no protection.",
                "Add the DS record at your registrar.")
    elif ds and not key:
        res.bad("medium", "DNSSEC chain broken: DS but no DNSKEY",
                "Validating resolvers may fail to resolve this domain.", "Re-sign the zone or remove the DS record.")
    else:
        res.bad("low", "DNSSEC not enabled", "DNS answers are not cryptographically signed, so forged answers are harder to detect.",
                "Enable DNSSEC at your DNS host and add the DS record at your registrar.")
    return res


def check_caa(domain):
    res = Results(CAT_DNS)
    out = None
    for cand in _climb(domain):
        out = lookup(cand, "CAA")
        if out:
            break
    if out is None:
        res.info("CAA", "Lookup failed.")
    elif out:
        res.ok("CAA record present", "Only listed certificate authorities may issue certificates.", "; ".join(out))
    else:
        res.bad("low", "No CAA record", "Any certificate authority may issue certificates for this domain.",
                'Add a CAA record, e.g.  0 issue "letsencrypt.org"')
    return res


def check_hosts(domain):
    res = Results(CAT_DNS)
    a, aaaa = lookup(domain, "A"), lookup(domain, "AAAA")
    if a is None and aaaa is None:
        res.info("Web address records", "Lookup failed.")
    elif not a and not aaaa:
        res.info("No A/AAAA record", "The name has no web address. Fine for an email-only domain.")
    else:
        res.ok("Address records present", "", ", ".join((a or []) + (aaaa or [])))
    if not domain.startswith("www."):
        cn = lookup("www." + domain, "CNAME")
        if cn:
            tgt = cn[0].rstrip(".")
            if lookup(tgt, "A") == [] and lookup(tgt, "AAAA") == []:
                res.bad("high", "Dangling CNAME on www",
                        f"www points to {tgt}, which does not resolve. If that is a cloud service name, someone else can claim it and serve content on your domain (subdomain takeover).",
                        "Delete the record or restore the target.")
            else:
                res.ok("www CNAME target resolves", "", f"www -> {tgt}")
    return res, {"A": a or [], "AAAA": aaaa or []}


# ---------------------------------------------------------------- orchestration
CUSTOMER_IMPACT = [
    ("dmarc record missing", "Customers can receive fake emails that look exactly like they came from you (fake invoices, password resets, urgent payment requests) and cannot tell them apart."),
    ("p=none", "Fake emails sent as your domain still reach customers' inboxes. Customers cannot tell them from the real thing."),
    ("dmarc policy is quarantine", "Most fake emails land in spam folders instead of being rejected, but some customers may still see them."),
    ("dmarc leaves subdomains", "Fake emails sent from a subdomain of yours can still reach customers."),
    ("dmarc applies to only", "Part of the fake email still gets through to customers."),
    ("dmarc has no reporting", "Nothing visible. You simply cannot see who is faking your domain."),
    ("dmarc policy missing", "Fake emails sent as your domain still reach customers' inboxes."),
    ("multiple dmarc", "Fake emails sent as your domain still reach customers' inboxes."),
    ("spf is soft-fail", "Mostly nothing visible. Fake mail is more likely to go to spam than be blocked outright."),
    ("spf needs", "Your own genuine emails can start landing in customers' spam folders or bouncing."),
    ("multiple spf", "Your own genuine emails can start landing in customers' spam folders or bouncing."),
    ("spf", "Fake emails are more likely to reach customers' inboxes, and some of your genuine emails may land in spam."),
    ("dkim", "Nothing visible directly. Without a strong DKIM key, your genuine emails are more likely to be treated as spam or forged."),
    ("zone transfer", "Customers see nothing, but attackers get a full map of your hostnames to plan attacks."),
    ("dangling cname", "If someone takes it over, customers could land on an attacker's page under your real domain name."),
    ("dnssec", "Nothing, until someone attacks. A tampered DNS answer could send customers to a fake copy of your site."),
    ("only one nameserver", "If that server goes down, customers see 'This site can't be reached' and your email stops."),
    ("nameserver does not resolve", "Some customers may see slow loading or 'site can't be reached' when that server is tried."),
    ("mx points", "Emails customers send you may bounce."),
    ("mta-sts", "Nothing visible. In rare attacks, emails sent to you could be read while travelling between servers."),
    ("tls-rpt", "Nothing visible. You just will not hear about email encryption failures."),
    ("caa", "Nothing visible. It makes it easier for someone to obtain a fake padlock certificate for your domain."),
]
DEFAULT_IMPACT = "Usually nothing visible. It is a hidden weakness that matters when someone tries to abuse it."

CHECK_CATALOG = [
    {"category": CAT_AUTH, "checks": ["SPF record, closing rule and lookup limit", "DMARC policy, subdomains, coverage and reporting", "DKIM key and key strength (23 common selectors)"]},
    {"category": CAT_MAIL, "checks": ["Mail servers (MX) resolve", "MTA-STS", "TLS-RPT"]},
    {"category": CAT_WEB, "checks": ["HTTPS and certificate", "HTTP to HTTPS redirect", "HSTS, CSP and other security headers", "Cookie flags", "Mixed content and third-party scripts", "security.txt"]},
    {"category": CAT_DNS, "checks": ["Nameserver count and health", "Open zone transfer (AXFR)", "DNSSEC", "CAA", "Web address and www record"]},
]

VERDICTS = {
    "A": "Excellent. Only small improvements are left.",
    "B": "Good. A few gaps are worth closing.",
    "C": "Fair. Closing a few gaps will make a real difference.",
    "D": "Needs work. Several important protections can be added.",
    "F": "Lots of room to improve. This page shows exactly where to start.",
}


WHERE_TO_FIX = [
    ("spf", "DNS settings: a TXT record on your root domain, at your domain registrar or DNS host (GoDaddy, Cloudflare, Namecheap, etc.)."),
    ("dmarc", "DNS settings: a TXT record named _dmarc on your domain, at your registrar or DNS host."),
    ("dkim", "Your email provider's admin console (turn DKIM on), then add the TXT record it gives you in your DNS settings."),
    ("mx", "DNS settings: the MX records, using the values from your email provider."),
    ("mta-sts", "DNS settings (TXT record) plus a small policy file hosted at mta-sts.<your domain>."),
    ("tls-rpt", "DNS settings: a TXT record named _smtp._tls on your domain."),
    ("zone transfer", "Your DNS host's control panel, in the zone transfer or secondary DNS settings."),
    ("nameserver", "Your registrar's nameserver settings, or your DNS host's control panel."),
    ("dnssec", "Turn on signing at your DNS host, then add the DS record at your registrar."),
    ("caa", "DNS settings: a CAA record on your root domain."),
    ("dangling cname", "DNS settings: the CNAME record for www."),
]
DEFAULT_WHERE = "DNS settings at your domain registrar or DNS host."


def where_for(name):
    low = name.lower()
    return next((t for k, t in WHERE_TO_FIX if k in low), DEFAULT_WHERE)


def customer_impact(name):
    low = name.lower()
    return next((text for key, text in CUSTOMER_IMPACT if key in low), DEFAULT_IMPACT)


def grade_for(score):
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def spoofing_risk(meta):
    dm, spf = meta.get("dmarc", "unknown"), meta.get("spf", "unknown")
    if dm == "unknown":
        return {"level": "Unknown", "reason": "DMARC could not be looked up, so spoofing risk could not be determined."}
    if dm in ("missing", "none", "invalid"):
        why = {"missing": "has no DMARC record", "none": "uses DMARC p=none (monitor only)", "invalid": "has an invalid DMARC policy"}[dm]
        return {"level": "High", "reason": f"The domain {why}, so receivers are not told to reject forged mail. Anyone can send email that appears to come from it."}
    if spf == "permissive" or meta.get("dmarc_issue"):
        return {"level": "Medium", "reason": "DMARC enforces a policy, but a gap remains (partial coverage, unprotected subdomains or a permissive SPF record)."}
    if dm == "quarantine":
        return {"level": "Low", "reason": "DMARC quarantines failing mail. Moving to reject would close the remaining gap."}
    return {"level": "Low", "reason": "DMARC rejects mail that fails authentication, so forged mail is blocked by receivers that honour DMARC."}


def analyze(raw_domain: str, extra_items=None, allow_active=None) -> dict:
    domain = clean_domain(raw_domain)
    if not domain:
        raise ValueError("Enter a valid domain name such as example.com")
    with ThreadPoolExecutor(5) as ex:
        probes = list(ex.map(lambda t: lookup(domain, t), ["NS", "A", "MX", "TXT", "SOA"]))
    if all(p is None for p in probes):
        raise ResolverError("The DNS resolvers could not be reached. Check the server's internet connection.")
    if not any(probes):
        raise DomainNotFound(f"No DNS records found for {domain}. Check the spelling.")

    mx_res, mx_state = check_mx(domain)
    jobs = {
        "ns": ex_submit(check_ns, domain, allow_active or (lambda: False)), "spf": ex_submit(check_spf, domain),
        "dmarc": ex_submit(check_dmarc, domain), "dkim": ex_submit(check_dkim, domain),
        "hosts": ex_submit(check_hosts, domain), "caa": ex_submit(check_caa, domain),
        "trans": ex_submit(check_transport, domain, mx_state),
    }
    ns_res, ns = jobs["ns"].result()
    spf_res, spf = jobs["spf"].result()
    dm_res, dmarc = jobs["dmarc"].result()
    dk_res, dkim = jobs["dkim"].result()
    host_res, addr = jobs["hosts"].result()
    caa_res, trans_res = jobs["caa"].result(), jobs["trans"].result()
    dnssec_res = check_dnssec(domain) if ns else None

    order = [spf_res, dm_res, dk_res, mx_res, trans_res, ns_res, dnssec_res, caa_res, host_res]
    order = [r for r in order if r]
    items = [i for r in order for i in r.items]
    if extra_items:
        try:
            items += list(extra_items())
        except Exception:  # a website problem must never break the DNS scan
            pass
    meta = {**spf_res.meta, **dm_res.meta}
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    items.sort(key=lambda i: rank.get(i["severity"], 9))  # stable: worst problems first

    for i in items:
        if i["status"] == "fail":
            i["customer"] = i.get("customer") or customer_impact(i["name"])
            i["where"] = i.get("where") or where_for(i["name"])
    counts = {"pass": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    cats = {}
    for i in items:
        key = i["severity"] if i["status"] == "fail" else i["status"]
        counts[key] += 1
        c = cats.setdefault(i["category"], {"category": i["category"], "passed": 0, "issues": 0})
        if i["status"] == "pass":
            c["passed"] += 1
        elif i["status"] == "fail":
            c["issues"] += 1
    score = max(0, 100 - sum(WEIGHTS[s] * counts[s] for s in WEIGHTS))
    return {
        "domain": domain, "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "score": score, "grade": grade_for(score), "risk": spoofing_risk(meta), "counts": counts,
        "categories": list(cats.values()), "checks": items,
        "verdict": VERDICTS[grade_for(score)], "catalog": CHECK_CATALOG, "checks_total": len(items),
        "top_fixes": [{"name": i["name"], "fix": i["fix"], "severity": i["severity"]} for i in items if i["status"] == "fail"][:3],
        "records": {"NS": ns, "A": addr["A"], "AAAA": addr["AAAA"], "MX": mx_state["records"],
                    "SPF": [spf] if spf else [], "DMARC": [dmarc] if dmarc else [],
                    "DKIM selectors found": dkim},
    }


_POOL = ThreadPoolExecutor(16)


def ex_submit(fn, *a):
    return _POOL.submit(fn, *a)
