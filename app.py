"""DNS & Email Spoofing Checker - web app.   Run:  python app.py   then open http://127.0.0.1:8000"""
import json
import os
import re
import threading
import time
from collections import defaultdict, deque

from flask import Flask, Response, jsonify, render_template, request

from checker import checks, scan as scanner
from checker.report import COLORS, ResultStore, donut_segments, to_csv

app = Flask(__name__)
if os.environ.get("TRUST_PROXY") == "1":  # only when running behind a reverse proxy you control
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

SITE = {
    "contact": os.environ.get("CONTACT_EMAIL", "owner@example.com"),   # <- set this (see README)
    "repo": os.environ.get("REPO_URL", "https://github.com/Anas01shaik/dns-security-checker"),
    "owner": os.environ.get("OWNER_NAME", "the site owner"),
    "city": os.environ.get("JURISDICTION", "your city"),
}
STORE = ResultStore()

RATE_LIMIT, RATE_WINDOW = int(os.environ.get("RATE_LIMIT", "10")), 60
_hits, _lock = defaultdict(deque), threading.Lock()


def rate_limited(ip):
    now = time.time()
    with _lock:
        q = _hits[ip]
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        q.append(now)
    return False


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
    return resp


@app.route("/")
def index():
    return render_template("index.html", site=SITE)


@app.get("/terms")
def terms():
    return render_template("terms.html", site=SITE)


@app.get("/privacy")
def privacy():
    return render_template("privacy.html", site=SITE)


@app.get("/healthz")
def healthz():
    return "ok"


@app.post("/api/scan")
def scan():
    if rate_limited(request.remote_addr or "?"):
        return jsonify(error="Too many scans. Wait a minute and try again."), 429
    body = request.get_json(silent=True) or {}
    try:
        result = scanner.scan(str(body.get("domain", "")))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except checks.BlockedDomain as e:
        return jsonify(error=str(e)), 403
    except checks.DomainNotFound as e:
        return jsonify(error=str(e)), 404
    except checks.ResolverError as e:
        return jsonify(error=str(e)), 503
    result["id"] = STORE.put(result)
    return jsonify(result)


@app.get("/report/<rid>.<fmt>")
def report(rid, fmt):
    r = STORE.get(rid) if re.fullmatch(r"[0-9a-f]{32}", rid) else None
    if r is None:
        return Response("Report expired or not found. Run the scan again.", status=404)
    name = f"{r['domain']}-security-report"
    if fmt == "html":
        site = r.get("site", {})
        html = render_template("report.html", r=r, segs=donut_segments(r["counts"]), colors=COLORS, site=SITE,
                               s=site, ssegs=donut_segments(site["counts"]) if site.get("readable") else [])
        body, mime = html, "text/html"
    elif fmt == "json":
        body, mime = json.dumps(r, indent=2), "application/json"
    elif fmt == "csv":
        body, mime = to_csv(r), "text/csv"
    else:
        return Response("Unknown format", status=404)
    return Response(body, mimetype=mime, headers={"Content-Disposition": f'attachment; filename="{name}.{fmt}"'})


if __name__ == "__main__":
    # Port 8000, not 5000: macOS AirPlay Receiver owns port 5000 and answers with "403 Access denied".
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "8000")))
