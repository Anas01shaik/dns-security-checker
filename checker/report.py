"""Result storage, CSV export and donut-chart geometry for downloadable reports."""
import csv
import io
import math
import threading
import time
import uuid
from collections import OrderedDict

COLORS = {"critical": "#b42318", "high": "#c4520a", "medium": "#946200", "low": "#3d6a99", "pass": "#1b7a4b"}
LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "pass": "Passed"}


class ResultStore:
    """Small in-memory cache so a scan can be downloaded without re-scanning."""

    def __init__(self, max_items=200, ttl=3600):
        self._d, self._lock, self.max_items, self.ttl = OrderedDict(), threading.Lock(), max_items, ttl

    def put(self, result):
        rid = uuid.uuid4().hex
        with self._lock:
            self._d[rid] = (time.time(), result)
            while len(self._d) > self.max_items:
                self._d.popitem(last=False)
        return rid

    def get(self, rid):
        with self._lock:
            item = self._d.get(rid)
        if not item or time.time() - item[0] > self.ttl:
            return None
        return item[1]


def donut_segments(counts, r=70):
    total = sum(counts[k] for k in COLORS) or 1
    circ, offset, segs = 2 * math.pi * r, 0.0, []
    for key in ("critical", "high", "medium", "low", "pass"):
        n = counts[key]
        if not n:
            continue
        length = n / total * circ
        segs.append({"key": key, "label": LABELS[key], "n": n, "color": COLORS[key],
                     "dash": f"{length:.2f} {circ - length:.2f}", "offset": f"{-offset:.2f}"})
        offset += length
    return segs


def _safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # block spreadsheet formula injection


def to_csv(result):
    buf = io.StringIO()
    w = csv.writer(buf)
    site = result.get("site", {})
    w.writerow(["Domain", result["domain"], "Scanned", result["scanned_at"]])
    w.writerow(["Website quality score", site.get("score", "n/a"), "Grade", site.get("grade", "n/a"),
                "Website safety score", result["score"], "Grade", result["grade"]])
    w.writerow([])
    w.writerow(["Section", "Area", "Check", "Result", "Severity", "What we found", "What customers see",
                "What to change", "Where to change it", "Evidence"])
    for section, items in (("1 How good is your website", site.get("checks", [])),
                           ("2 How safe is your website", result["checks"])):
        for c in items:
            w.writerow([section, _safe(c["category"]), _safe(c["name"]), c["status"], c["severity"] or "",
                        _safe(c["detail"]), _safe(c.get("customer", "")), _safe(c["fix"]),
                        _safe(c.get("where", "")), _safe(c["evidence"])])
    if site.get("features"):
        w.writerow([])
        w.writerow(["Recommended additions", "Feature", "Status", "Priority", "Why it matters", "What to add and where"])
        for f in site["features"]:
            w.writerow(["", _safe(f["name"]), f["status"], f["priority"], _safe(f["why"]), _safe(f["where"])])
    return buf.getvalue()
