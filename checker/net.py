"""Safe outbound HTTP for the website checks.

The scanner fetches a page chosen by an anonymous visitor, so it must never be tricked into
reaching internal addresses (SSRF). Every connection, including every redirect hop, is resolved
and refused unless ALL of its addresses are public. Proxies from the environment are ignored.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import requests
import urllib3.util.connection as _uc

ALLOW_PRIVATE = False  # only the test-suite switches this on
USER_AGENT = "DomainSecurityChecker/1.0 (+https://github.com/Anas01shaik/dns-security-checker)"
MAX_BYTES = 1_500_000
ALLOWED_PORTS = {None, 80, 443, 8080, 8443}
REDIRECTS = (301, 302, 303, 307, 308)


class FetchError(Exception):
    pass


class TLSError(FetchError):
    pass


class BlockedHost(FetchError):
    pass


def _ip_allowed(ip: str) -> bool:
    try:
        return ALLOW_PRIVATE or ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def resolve_public(host: str, port: int):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise FetchError("the website address could not be resolved") from e
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    if not ips or not all(_ip_allowed(ip) for ip in ips):
        raise BlockedHost("blocked: the address is not a public internet address")
    return ips


_original_create = _uc.create_connection


def _guarded_create(address, *args, **kwargs):
    host, port = address
    ips = resolve_public(str(host).strip("[]"), port)
    return _original_create((ips[0], port), *args, **kwargs)


_uc.create_connection = _guarded_create


@dataclass
class Fetched:
    url: str
    status: int
    headers: dict
    body: bytes
    elapsed_ms: int
    cookies: list = field(default_factory=list)
    redirects: list = field(default_factory=list)
    truncated: bool = False

    @property
    def text(self) -> str:
        enc = "utf-8"
        ctype = self.headers.get("content-type", "")
        if "charset=" in ctype.lower():
            enc = ctype.lower().split("charset=")[1].split(";")[0].strip(' "\'') or "utf-8"
        try:
            return self.body.decode(enc, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


def _short_tls(e) -> str:
    msg = str(e)
    for key, text in (("has expired", "the certificate has expired"), ("Hostname mismatch", "the certificate is for a different domain name"),
                      ("doesn't match", "the certificate is for a different domain name"),
                      ("self-signed", "the certificate is self-signed"), ("self signed", "the certificate is self-signed"),
                      ("unable to get local issuer", "the certificate is not from a trusted authority"),
                      ("unable to get issuer", "the certificate is not from a trusted authority")):
        if key in msg:
            return text
    return "the certificate could not be verified"


def safe_get(url: str, *, verify: bool = True, follow: bool = True, max_bytes: int = MAX_BYTES) -> Fetched:
    s = requests.Session()
    s.trust_env = False
    cur, hops = url, []
    try:
        for _ in range(6):
            p = urlsplit(cur)
            try:
                port = p.port
            except ValueError:
                raise FetchError("invalid address")
            if p.scheme not in ("http", "https") or not p.hostname or port not in ALLOWED_PORTS:
                raise BlockedHost("blocked: only normal web addresses are allowed")
            r = s.get(cur, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
                      timeout=(5, 10), verify=verify, allow_redirects=False, stream=True)
            ms = int(r.elapsed.total_seconds() * 1000)
            loc = r.headers.get("Location")
            if follow and r.status_code in REDIRECTS and loc:
                hops.append(cur)
                cur = urljoin(cur, loc)
                r.close()
                continue
            body, trunc = bytearray(), False
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) > max_bytes:
                    trunc = True
                    break
            cookies = list(getattr(r.raw.headers, "getlist", lambda k: [])("Set-Cookie"))
            out = Fetched(cur, r.status_code, {k.lower(): v for k, v in r.headers.items()}, bytes(body[:max_bytes]),
                          ms, cookies, hops, trunc)
            r.close()
            return out
        raise FetchError("too many redirects")
    except requests.exceptions.SSLError as e:
        raise TLSError(_short_tls(e))
    except FetchError:
        raise
    except requests.exceptions.Timeout:
        raise FetchError("the website took too long to respond")
    except requests.exceptions.RequestException:
        raise FetchError("could not connect to the website")


def cert_days_left(host: str, port: int = 443):
    ips = resolve_public(host, port)
    ctx = ssl.create_default_context()
    with socket.create_connection((ips[0], port), timeout=6) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
    return int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)


@dataclass
class Page:
    ok: bool = False
    error: str | None = None
    host: str = ""
    url: str = ""
    status: int = 0
    headers: dict = field(default_factory=dict)
    html: str = ""
    elapsed_ms: int = 0
    size: int = 0
    https: bool = False
    tls_error: str | None = None
    cookies: list = field(default_factory=list)
    truncated: bool = False
    http_to_https: bool | None = None
    cert_days: int | None = None


def fetch_site(domain: str) -> Page:
    hosts = [domain] + ([] if domain.startswith("www.") else ["www." + domain])
    last = "the website could not be reached"
    for scheme in ("https", "http"):
        for h in hosts:
            url = f"{scheme}://{h}/"
            tls = None
            try:
                f = safe_get(url)
            except TLSError as e:
                tls = str(e)
                try:
                    f = safe_get(url, verify=False)
                except FetchError as e2:
                    last = str(e2)
                    continue
            except FetchError as e:
                last = str(e)
                continue
            page = Page(ok=True, host=urlsplit(f.url).hostname or h, url=f.url, status=f.status, headers=f.headers,
                        html=f.text, elapsed_ms=f.elapsed_ms, size=len(f.body), https=f.url.startswith("https://"),
                        tls_error=tls, cookies=f.cookies, truncated=f.truncated)
            if page.https:
                try:
                    g = safe_get(f"http://{h}/", follow=False, max_bytes=2000)
                    loc = g.headers.get("location", "")
                    if g.status in REDIRECTS:
                        page.http_to_https = loc.lower().startswith("https://")
                    elif g.status == 200:
                        page.http_to_https = False
                except FetchError:
                    pass
                if not tls:
                    try:
                        page.cert_days = cert_days_left(page.host)
                    except Exception:
                        pass
            return page
    return Page(ok=False, error=last)
