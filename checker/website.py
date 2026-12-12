"""Website quality and web-security checks. Reads the homepage HTML only."""
from __future__ import annotations

import colorsys
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from . import net
from .checks import CAT_WEB, WEIGHTS, Results, grade_for

CAT_SEO = "Search and sharing"
CAT_A11Y = "Accessibility"
CAT_UX = "Customer experience"
CAT_SPEED = "Speed and size"

SCOPE = ("Based on the homepage HTML only. It does not see other pages, logged-in areas, "
         "or content that JavaScript adds after the page loads.")
VERDICTS = {
    "A": "Excellent. Customers will find it clear and easy to use.",
    "B": "Good, with a few things worth improving.",
    "C": "Fair. A few fixes will make it easier for customers and search engines.",
    "D": "Needs work. Several quick wins are listed below.",
    "F": "Lots of room to improve. The list below shows where to start.",
}


# ------------------------------------------------------------------ helpers
def _text(soup):
    t = BeautifulSoup(str(soup), "html.parser")
    for x in t(["script", "style", "noscript", "template"]):
        x.decompose()
    return t.get_text(" ", strip=True)


def _anchors(soup):
    out = []
    for a in soup.find_all("a"):
        txt = " ".join(filter(None, [a.get_text(" ", strip=True), a.get("aria-label", ""), a.get("title", "")])).lower()
        out.append((txt, (a.get("href") or "").strip().lower()))
    return out


def _meta(soup, **attrs):
    tag = soup.find("meta", attrs=attrs)
    return (tag.get("content") or "").strip() if tag else ""


def _same_site(host, base):
    base = base[4:] if base.startswith("www.") else base
    return bool(host) and (host == base or host.endswith("." + base))


def probe(page, soup):
    """Small extra fetches: robots.txt, sitemap, security.txt and same-site stylesheets."""
    root = f"{'https' if page.https else 'http'}://{page.host}"

    def get(path_or_url, limit=300_000):
        try:
            f = net.safe_get(path_or_url if path_or_url.startswith("http") else root + path_or_url, max_bytes=limit)
            return f if f.status == 200 else None
        except net.FetchError:
            return None

    css_urls = []
    for l in soup.find_all("link", rel=lambda v: v and "stylesheet" in (v if isinstance(v, str) else " ".join(v)).lower()):
        href = urljoin(page.url, l.get("href") or "")
        if urlsplit(href).scheme in ("http", "https") and _same_site(urlsplit(href).hostname, page.host):
            css_urls.append(href)
    with ThreadPoolExecutor(6) as ex:
        fr, fs, fsec = ex.submit(get, "/robots.txt", 100_000), ex.submit(get, "/sitemap.xml", 100_000), ex.submit(get, "/.well-known/security.txt", 50_000)
        css = [ex.submit(get, u) for u in css_urls[:4]]
        robots, sm, sec = fr.result(), fs.result(), fsec.result()
        css_texts = [c.result().text for c in css if c.result()]
    robots_txt = robots.text if robots and "<html" not in robots.text[:300].lower() else None
    sitemap = bool(sm and re.search(r"<(urlset|sitemapindex)", sm.text[:2000])) or bool(robots_txt and re.search(r"(?im)^\s*sitemap:", robots_txt))
    sec_txt = bool(sec and "contact:" in sec.text.lower())
    return {"robots": robots_txt, "sitemap": sitemap, "security_txt": sec_txt, "css": css_texts}


# ------------------------------------------------------------------ colours and fonts
HEX = re.compile(r"#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![0-9a-zA-Z_-])")
RGB = re.compile(r"rgba?\(\s*(\d{1,3})[\s,]+(\d{1,3})[\s,]+(\d{1,3})")
GENERIC = {"serif", "sans-serif", "monospace", "cursive", "fantasy", "system-ui", "ui-sans-serif", "ui-serif", "ui-monospace",
           "inherit", "initial", "unset", "-apple-system", "blinkmacsystemfont", "segoe ui", "roboto", "helvetica neue",
           "helvetica", "arial", "emoji", "ui-rounded"}


def palette(soup, css_texts):
    css = "\n".join(css_texts + [t.get_text() for t in soup.find_all("style")] +
                    [t.get("style", "") for t in soup.find_all(style=True)])
    counts = Counter()
    for m in HEX.finditer(css):
        h = m.group(1).lower()
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h[:3])
        counts["#" + h[:6]] += 1
    for m in RGB.finditer(css):
        r, g, b = (min(255, int(x)) for x in m.groups())
        counts[f"#{r:02x}{g:02x}{b:02x}"] += 1
    theme = _meta(soup, name="theme-color")
    colors, hues = [], Counter()
    for hx, n in counts.most_common():
        r, g, b = (int(hx[i:i + 2], 16) for i in (1, 3, 5))
        h, s_, v = colorsys.rgb_to_hsv(r / 255, g / 255, b / 255)
        neutral = (max(r, g, b) - min(r, g, b) < 30) or s_ < 0.15
        colors.append({"hex": hx, "count": n, "neutral": neutral})
        if not neutral and n >= 2:
            hues[int(h * 360 // 30) % 12] += n
    families = sum(1 for n in hues.values() if n >= 3)
    fonts = Counter()
    for m in re.finditer(r"font-family\s*:\s*([^;}{]+)", css, re.I):
        first = m.group(1).split(",")[0].strip().strip("'\"").lower()
        if first and first not in GENERIC and not first.startswith("var(") and not any(w in first for w in ("icon", "awesome", "glyph", "symbol")):
            fonts[first] += 1
    return {"colors": colors[:8], "distinct": len(counts), "families": families, "theme_color": theme,
            "fonts": [f for f, _ in fonts.most_common(6)], "font_count": len(fonts), "has_css": bool(css.strip())}


# ------------------------------------------------------------------ platform + AI-builder evidence
AI_HOSTS = {".lovable.app": "Lovable", ".lovableproject.com": "Lovable", ".gptengineer.app": "Lovable (GPT Engineer)",
            ".bolt.host": "Bolt", ".durable.co": "Durable", ".10web.site": "10Web"}
AI_GENERATORS = ("lovable", "gptengineer", "durable", "10web", "hostinger website builder", "zyro")
AI_MARKERS = (("cdn.gpteng.co", "Lovable (GPT Engineer)"), ("lovable.dev", "Lovable"))
STARTER_TITLES = ("vite + react", "vite app", "create next app", "react app", "vite + vue", "lovable app", "lovable generated project")
PLATFORMS = [  # (name, words in the generator tag, markers in the page source)
    ("WordPress", ("wordpress",), ("/wp-content/", "/wp-includes/")),
    ("Wix", ("wix.com",), ("wixstatic.com",)),
    ("Squarespace", ("squarespace",), ("static1.squarespace.com",)),
    ("Shopify", ("shopify",), ("cdn.shopify.com",)),
    ("Webflow", ("webflow",), ("data-wf-site", "website-files.com")),
    ("Framer", ("framer",), ("framerusercontent.com",)),
    ("Next.js", (), ("/_next/",)), ("Nuxt", (), ("/_nuxt/",)),
    ("Gatsby", ("gatsby",), ()), ("Drupal", ("drupal",), ()), ("Joomla", ("joomla",), ()),
    ("Ghost", ("ghost",), ()), ("Hugo", ("hugo",), ()),
]


def detect_platform(soup, html_low):
    gen = _meta(soup, name="generator").lower()
    for name, gens, marks in PLATFORMS:
        if any(g in gen for g in gens) or any(m in html_low for m in marks):
            return name
    return None


def ai_signals(page, soup, html_low):
    sig = []
    gen = _meta(soup, name="generator")
    host = (page.host or "").lower()
    for suffix, name in AI_HOSTS.items():
        if host.endswith(suffix):
            sig.append({"strength": "strong", "signal": f"Hosted on the {name} AI website builder", "evidence": host})
    if gen and any(k in gen.lower() for k in AI_GENERATORS):
        sig.append({"strength": "strong", "signal": "Page declares an AI website builder as its generator", "evidence": gen})
    for marker, name in AI_MARKERS:
        if marker in html_low:
            sig.append({"strength": "strong", "signal": f"Page loads a {name} script or asset", "evidence": marker})
    title = (soup.title.get_text().strip().lower() if soup.title else "")
    if title in STARTER_TITLES:
        sig.append({"strength": "weak", "signal": "Page title is a starter-template default that was never changed", "evidence": title})
    if "lorem ipsum" in html_low:
        sig.append({"strength": "weak", "signal": "Placeholder 'lorem ipsum' text is still on the page", "evidence": "lorem ipsum"})
    if len(re.findall(r"text-muted-foreground|bg-background|border-input|ring-offset-background", html_low)) >= 3:
        sig.append({"strength": "weak", "signal": "Uses the shadcn/ui + Tailwind class pattern that AI code tools often generate (human developers use it too)", "evidence": "shadcn/ui classes"})
    if any(x["strength"] == "strong" for x in sig):
        label, level = "Strong evidence: this site is built or hosted with an AI website builder", "strong"
    elif sig:
        label, level = "Some weak signals, not conclusive", "weak"
    else:
        label, level = "No AI-builder signals found", "none"
    return {"level": level, "label": label, "signals": sig,
            "note": ("A percentage such as '90% AI-made' cannot be measured from outside a website: AI-written and human-written "
                     "code look the same, and a number would be a guess. This section only lists evidence the page actually shows. "
                     "'None found' does not prove humans wrote it.")}


# ------------------------------------------------------------------ feature detection
CHAT_VENDORS = {"Intercom": ("widget.intercom.io", "intercomcdn.com"), "Drift": ("js.driftt.com", "drift.com/include"),
                "Crisp": ("client.crisp.chat",), "Tidio": ("code.tidio.co",), "Zendesk": ("static.zdassets.com", "v2.zopim.com"),
                "HubSpot chat": ("js.usemessages.com",), "Tawk.to": ("embed.tawk.to",), "LiveChat": ("cdn.livechatinc.com",),
                "Freshchat": ("wchat.freshchat.com",), "Olark": ("static.olark.com",), "Gorgias": ("config.gorgias.chat",),
                "Botpress": ("cdn.botpress.cloud",), "Voiceflow": ("cdn.voiceflow.com",), "Chatbase": ("chatbase.co/embed",),
                "Landbot": ("cdn.landbot.io",), "Smartsupp": ("smartsuppchat.com",), "Zoho SalesIQ": ("salesiq.zoho",),
                "Dialogflow": ("df-messenger",), "Kommunicate": ("widget.kommunicate.io",), "Chatwoot": ("chatwoot",)}
CONSENT = ("cookiebot", "cookielaw.org", "onetrust", "osano.com", "termly.io", "iubenda.com", "cookieyes.com", "complianz",
           "usercentrics", "trustarc", "cookie-law-info")
ANALYTICS = {"Google Analytics / Tag Manager": ("googletagmanager.com", "google-analytics.com", "gtag/js"),
             "Plausible": ("plausible.io",), "Matomo": ("matomo",), "Fathom": ("usefathom.com",), "Hotjar": ("hotjar.com",),
             "Microsoft Clarity": ("clarity.ms",), "Mixpanel": ("mixpanel",), "PostHog": ("posthog",), "Umami": ("umami",),
             "Segment": ("cdn.segment.com",)}
SOCIAL = ("facebook.com", "twitter.com", "x.com/", "linkedin.com", "instagram.com", "youtube.com", "tiktok.com", "github.com", "pinterest.com")
CTA = ("buy", "book", "get started", "sign up", "contact", "try", "demo", "quote", "order", "subscribe", "call", "shop", "start",
       "request", "download", "register", "apply", "enquire", "inquire", "get in touch", "pricing", "add to cart", "learn more")


CTA_RE = re.compile(r"\b(" + "|".join(re.escape(c) for c in CTA) + r")\b")


def _hit(anchors, keys):
    for t, h in anchors:
        if any(k in t or k in h for k in keys):
            return (t or h)[:60]
    return None


def features(soup, anchors, html_low, scripts_low, spa):
    forms = soup.find_all("form")
    news_re = re.compile(r"subscribe|newsletter|sign up|join")
    form_contact = any(f.find("textarea") or (f.find("input", attrs={"type": "email"}) and not news_re.search(str(f).lower())) for f in forms)
    chat = next((n for n, keys in CHAT_VENDORS.items() if any(k in scripts_low for k in keys)), None)
    wa = _hit(anchors, ("wa.me/", "api.whatsapp.com"))
    analytics = next((n for n, keys in ANALYTICS.items() if any(k in scripts_low for k in keys)), None)
    consent = next((k for k in CONSENT if k in scripts_low), None) or (
        "cookie banner" if soup.find(attrs={"id": re.compile("cookie|consent", re.I)}) or soup.find(attrs={"class": re.compile("cookie|consent", re.I)}) else None)
    social = _hit(anchors, SOCIAL)
    newsletter = any(f.find("input", attrs={"type": "email"}) and news_re.search(str(f).lower()) for f in forms)
    search = bool(soup.find("input", attrs={"type": "search"}) or soup.find(attrs={"role": "search"}) or soup.find("input", attrs={"name": re.compile(r"^(q|s|search|query)$", re.I)}))
    phone = _hit(anchors, ("tel:",)) or ("<address" in html_low and "address tag") or None

    def row(name, found, evidence, priority, why, where):
        status = "Can't tell" if (spa and not found) else ("Found" if found else "Missing")
        return {"name": name, "status": status, "evidence": evidence or "", "priority": priority, "why": why, "where": where}

    rows = [
        row("Live chat or AI chat assistant", chat or wa, (chat or "") + ("WhatsApp link" if wa and not chat else ""), "High",
            "Answers customers' questions at any hour. Visitors who can't get a quick answer usually leave, and a chat assistant (many vendors offer AI ones) can handle the repetitive questions.",
            "Add the vendor's chat script just before </body> in your site template (or install their plugin), so it appears on every page, bottom-right corner."),
        row("Contact form", form_contact, "Form with email or message field" if form_contact else "", "High",
            "The easiest way for customers to ask a question or request a quote without opening their email app.",
            "A dedicated /contact page, linked from the header menu and the footer."),
        row("Phone number or address", phone, phone if isinstance(phone, str) else "", "Medium",
            "Real contact details make a business look trustworthy, and many customers still prefer to call.",
            "Footer on every page, plus the contact page. Use a tel: link so phones can tap to call."),
        row("FAQ or help centre", _hit(anchors, ("faq", "help", "support", "knowledge base", "frequently asked")), "", "Medium",
            "Lets customers answer their own questions and cuts repeat enquiries to you.",
            "A /faq or /help page linked from the footer and from the contact page."),
        row("About page", _hit(anchors, ("about", "our story", "who we are", "our team")), "", "Medium",
            "Customers check who is behind a business before they buy or share details.",
            "An /about page linked from the header menu."),
        row("Customer proof (reviews, testimonials, case studies)", _hit(anchors, ("testimonial", "review", "case stud", "customers", "clients", "trusted by")) or ("testimonial" in html_low and "testimonial"), "", "Medium",
            "Social proof is one of the strongest reasons a new visitor decides to trust you.",
            "A testimonials block on the homepage, below the main call to action, plus a /case-studies page."),
        row("Careers or jobs page", _hit(anchors, ("career", "jobs", "we're hiring", "we are hiring", "join our team", "join us", "work with us", "vacanc", "openings")), "", "Optional",
            "Attracts applicants and signals that the business is real and growing. Only needed if you hire.",
            "A /careers page linked from the footer menu. Even 'no openings, send your CV' helps."),
        row("Pricing or plans", _hit(anchors, ("pricing", "plans", "price", "get a quote", "rates")), "", "Optional",
            "Customers who can't find a price often leave. If you sell, say how to buy or get a quote.",
            "A /pricing page in the header menu, or a 'Get a quote' button."),
        row("Blog, news or resources", _hit(anchors, ("blog", "news", "articles", "resources", "insights")), "", "Optional",
            "Fresh useful content brings visitors from search engines and shows you are active.",
            "A /blog section in the header or footer menu."),
        row("Privacy policy", _hit(anchors, ("privacy",)), "", "High",
            "Required by law in many places (for example GDPR in the EU and UK, and India's DPDP Act) whenever you collect personal data, including through a contact form.",
            "A /privacy page linked from the footer on every page and next to every form."),
        row("Terms of service", _hit(anchors, ("terms", "conditions")), "", "Medium",
            "Sets the rules for using your site or buying from you and protects you in a dispute.",
            "A /terms page linked from the footer."),
        row("Cookie consent banner", consent, consent or "", "Medium",
            "Needed in many regions when you use analytics or advertising cookies. Skip only if you set no non-essential cookies.",
            "Install a consent tool (CookieYes, Cookiebot, Termly) and add its script in the page <head>."),
        row("Visitor analytics", analytics, analytics or "", "Medium",
            "Without it you cannot see which pages customers use, where they leave, or whether changes help.",
            "Add the analytics snippet in the page <head> (a privacy-friendly option is Plausible or Matomo)."),
        row("Newsletter or lead capture", newsletter, "", "Optional",
            "Lets visitors who aren't ready to buy stay in touch with you.",
            "A short email sign-up form in the footer or at the end of blog posts."),
        row("Site search", search, "", "Optional",
            "Useful once a site has many pages or products, because customers find things faster.",
            "A search box in the header."),
        row("Social media links", social, social or "", "Optional",
            "Gives customers another way to reach you and to check you are active.",
            "Icons in the footer (and header, if you are active on social media)."),
    ]
    channels = [n for n, ok in (("contact form", form_contact), ("email address", bool(_hit(anchors, ("mailto:",)))),
                                ("phone number", bool(_hit(anchors, ("tel:",)))), ("live chat", bool(chat)), ("WhatsApp", bool(wa)),
                                ("FAQ or help page", bool(_hit(anchors, ("faq", "help", "support"))))) if ok]
    return rows, channels


# ------------------------------------------------------------------ the quality checks
def quality_checks(page, soup, ex, anchors, pal, spa, channels):
    html_low = page.html.lower()
    out = []

    # --- search and sharing
    r = Results(CAT_SEO)
    title = soup.title.get_text().strip() if soup.title else ""
    W = "The page <head>: in WordPress use an SEO plugin (Yoast, Rank Math); in Wix, Squarespace or Shopify use the page's SEO settings; in raw HTML edit the <title> tag."
    if not title:
        r.bad("high", "Page has no title", "The title is the headline in Google results and on the browser tab.", "Write a clear title of 15 to 65 characters that says what you offer.", where=W,
              customer="The browser tab shows only the web address, and Google shows a poor headline for your site.")
    elif not 15 <= len(title) <= 65:
        r.bad("low", f"Page title is {len(title)} characters", "Titles of about 15 to 65 characters show in full in Google results.", "Rewrite the title to fit.", title, W,
              "In Google results the headline is cut off or too vague to click.")
    else:
        r.ok("Page title is a good length", "", title)
    desc = _meta(soup, name="description")
    WD = 'The page <head>: the <meta name="description"> tag, or the SEO settings of your website builder.'
    if not desc:
        r.bad("medium", "No meta description", "Google uses it as the short text under your headline.", "Add a 70 to 160 character summary that makes people want to click.", where=WD,
              customer="Google picks random text from your page for the snippet, which is often unclear.")
    elif not 70 <= len(desc) <= 165:
        r.bad("low", f"Meta description is {len(desc)} characters", "About 70 to 160 characters display fully.", "Rewrite it to fit.", desc, WD, "The snippet in Google results is cut off or too thin.")
    else:
        r.ok("Meta description is a good length")
    vp = _meta(soup, name="viewport")
    if not vp:
        r.bad("high", "No mobile viewport setting", "Without it phones show the page zoomed out as if it were a desktop.", 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
              where="The page <head>, in your site template or theme header.", customer="On a phone the page looks tiny and customers must pinch and zoom to read it.")
    else:
        r.ok("Mobile viewport is set")
    if not (soup.html and soup.html.get("lang")):
        r.bad("low", "Page language is not declared", "Screen readers and translators need it.", 'Add lang="en" (or your language) to the <html> tag.', where="The opening <html> tag in your template.",
              customer="Screen readers may read the page with the wrong accent, and browsers may offer a needless translation.")
    else:
        r.ok("Page language is declared")
    if not spa:
        n_h1 = len(soup.find_all("h1"))
        if n_h1 == 0:
            r.bad("medium", "Page has no main heading (H1)", "The H1 tells customers and search engines what the page is about.", "Add one H1 with your main message.", where="The top of your homepage content.",
                  customer="Visitors have no clear headline telling them what you do.")
        elif n_h1 > 1:
            r.bad("low", f"Page has {n_h1} main headings (H1)", "One H1 per page keeps the structure clear.", "Keep one H1 and turn the rest into H2.", where="Your homepage content sections.",
                  customer="Mostly nothing visible. Search engines may be less sure what the page is about.")
        else:
            r.ok("One main heading (H1)")
    if not soup.find("link", rel="canonical"):
        r.bad("low", "No canonical link", "It stops search engines treating www and non-www versions as duplicates.", 'Add <link rel="canonical" href="https://yourdomain/">.', where="The page <head>.",
              customer="Nothing visible. Your search ranking can be split between duplicate addresses.")
    else:
        r.ok("Canonical link present")
    if not (_meta(soup, property="og:title") and _meta(soup, property="og:image")):
        r.bad("low", "Missing share preview (Open Graph title or image)", "These control how your link looks when shared.", "Add og:title, og:description and og:image tags.", where="The page <head>.",
              customer="When someone shares your link on WhatsApp, LinkedIn or Facebook it appears as a plain link with no picture or title.")
    else:
        r.ok("Share preview (Open Graph) present")
    if not soup.find("link", rel=lambda v: v and "icon" in (v if isinstance(v, str) else " ".join(v)).lower()):
        r.bad("low", "No favicon declared", "The small icon on the browser tab and bookmarks.", 'Add <link rel="icon" href="/favicon.ico">.', where="The page <head> and a favicon file at your site root.",
              customer="The browser tab shows a blank or default icon, which looks unfinished.")
    else:
        r.ok("Favicon declared")
    robots_meta = _meta(soup, name="robots").lower()
    if "noindex" in robots_meta:
        r.bad("high", "Page tells search engines not to index it", "A noindex tag removes the page from Google.", "Remove noindex unless the site is deliberately hidden.", robots_meta,
              'The page <head> (<meta name="robots">), or a "discourage search engines" setting in WordPress or your builder.', "Customers searching for you on Google will not find this page.")
    if ex["robots"] is None:
        r.bad("low", "No robots.txt file", "It tells search engines which pages to crawl.", "Create /robots.txt (and list your sitemap in it).", where="A file named robots.txt at your website's root folder.", customer="Nothing visible. Search engines just crawl without guidance.")
    else:
        r.ok("robots.txt present")
    if not ex["sitemap"]:
        r.bad("low", "No sitemap found", "A sitemap helps search engines discover all your pages.", "Create /sitemap.xml and reference it in robots.txt.", where="A file at your website's root: sitemap.xml (most builders and SEO plugins generate it).",
              customer="Nothing visible. New pages may take longer to appear in Google.")
    else:
        r.ok("Sitemap found")
    if not soup.find("script", type="application/ld+json"):
        r.bad("low", "No structured data (schema.org)", "It lets Google show rich results such as ratings, opening hours and logo.", "Add JSON-LD for your Organization or LocalBusiness.", where="A <script type=\"application/ld+json\"> block in the page <head>.",
              customer="Your Google listing looks plainer than competitors who show stars, hours or a logo.")
    else:
        r.ok("Structured data present")
    out.append(r)

    # --- accessibility
    r = Results(CAT_A11Y)
    imgs = [i for i in soup.find_all("img") if i.get("role") != "presentation" and i.get("aria-hidden") != "true" and not (i.get("width") == "1" and i.get("height") == "1")]
    missing = [i for i in imgs if i.get("alt") is None]
    if missing:
        sev = "medium" if len(missing) >= 5 or len(missing) / len(imgs) > 0.2 else "low"
        r.bad(sev, f"{len(missing)} of {len(imgs)} images have no alt text", "Alt text describes images to blind visitors and to Google.", 'Add alt="description" to each image (alt="" for pure decoration).',
              (missing[0].get("src") or "")[:80], "Each image's settings in your page editor ('Alt text' or 'Description' field), or the <img> tag in HTML.",
              "Blind and low-vision customers hear 'image' with no meaning, and the images cannot rank in Google Images.")
    elif imgs:
        r.ok("All images have alt text")
    ids_with_label = {l.get("for") for l in soup.find_all("label") if l.get("for")}
    unlabeled = 0
    for f in soup.find_all(["input", "select", "textarea"]):
        if f.name == "input" and (f.get("type") or "text").lower() in ("hidden", "submit", "button", "image", "reset"):
            continue
        if f.get("aria-label") or f.get("aria-labelledby") or f.get("title") or (f.get("id") in ids_with_label) or f.find_parent("label"):
            continue
        unlabeled += 1
    if unlabeled:
        r.bad("medium", f"{unlabeled} form field(s) have no label", "Placeholder text disappears once typing starts and isn't read by screen readers.", "Give every field a visible <label>.",
              where="Your contact or sign-up form settings (add a 'Label' to each field), or the <form> HTML.", customer="Customers using screen readers cannot tell what to type in the field, and others forget what the field was after they start typing.")
    elif soup.find("form"):
        r.ok("Form fields have labels")
    empty = 0
    for a in soup.find_all(["a", "button"]):
        if a.name == "a" and not a.get("href"):
            continue
        if not (a.get_text(strip=True) or a.get("aria-label") or a.get("aria-labelledby") or a.get("title") or (a.find("img", alt=True) and a.find("img").get("alt"))):
            empty += 1
    if empty:
        r.bad("medium" if empty >= 5 else "low", f"{empty} link(s) or button(s) have no readable text", "Icon-only links are announced as just 'link'.", "Add visible text or an aria-label such as aria-label=\"Open menu\".",
              where="Icon buttons in your header, footer and social links.", customer="Screen-reader users cannot tell where those links go.")
    else:
        r.ok("Links and buttons have readable text")
    levels = [int(h.name[1]) for h in soup.find_all(re.compile(r"^h[1-6]$"))]
    if any(b - a > 1 for a, b in zip(levels, levels[1:])):
        r.bad("low", "Heading levels skip (for example H1 to H3)", "A logical heading order helps screen readers and scanning.", "Use headings in order and style them with CSS.", where="Your page content headings.",
              customer="Mostly nothing visible. Screen-reader users find the page harder to navigate.")
    elif levels:
        r.ok("Heading order is logical")
    if re.search(r"user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0)?\b", vp.lower()):
        r.bad("medium", "Pinch-zoom is disabled", "Many visitors need to zoom to read.", "Remove user-scalable=no and maximum-scale=1.", vp, 'The viewport <meta> tag in the page <head>.', "Visitors with poor eyesight cannot enlarge the text on their phone.")
    out.append(r)

    # --- customer experience
    r = Results(CAT_UX)
    if spa:
        r.info("Content checks skipped", "This page builds its content with JavaScript, so the raw HTML has almost no text. Contact, navigation and call-to-action checks would be unreliable.")
    else:
        if channels:
            r.ok("Customers can reach you", "Found: " + ", ".join(channels))
        else:
            r.bad("high", "No obvious way to contact you", "No contact form, email, phone number or contact link was found on the homepage.", "Add a Contact link in the menu and your email or phone in the footer.",
                  where="Header menu and footer of every page, plus a /contact page.", customer="Customers with a question or a problem cannot find how to ask, so they leave or go to a competitor.")
        nav = soup.find("nav") or soup.find("header")
        if nav:
            n = len(nav.find_all("a"))
            if n > 15:
                r.bad("medium", f"Menu has {n} links", "Long menus overwhelm visitors.", "Keep the main menu to about 5 to 8 items and group the rest.", where="Your site's main menu (Appearance, Menus in WordPress; Navigation in builders).",
                      customer="Customers see a crowded menu and struggle to find what they came for.")
            elif n > 10:
                r.bad("low", f"Menu has {n} links", "More than about 8 items makes choosing harder.", "Group related pages under dropdowns.", where="Your site's main menu.", customer="The menu feels busy and slightly confusing.")
            else:
                r.ok("Menu size is manageable", f"{n} links")
        else:
            r.info("No menu element found", "No <nav> or <header> element, so the menu could not be measured.")
        if len(anchors) > 150:
            r.bad("low", f"Homepage has {len(anchors)} links", "Very link-heavy pages are hard to scan.", "Cut the homepage down to the few things most visitors need.", where="Homepage layout, especially mega-footers and long link lists.",
                  customer="The page feels cluttered and customers don't know where to click first.")
        words = len(re.findall(r"\w+", _text(soup)))
        if words < 100:
            r.bad("medium", f"Homepage has very little text ({words} words)", "Visitors and search engines can't tell what you offer.", "Add a clear headline, a short description of what you do, and who it is for.", where="The top section (hero) of your homepage.",
                  customer="Visitors land on the page and can't tell what you do.")
        elif words > 2500:
            r.bad("low", f"Homepage is very long ({words} words)", "Too much text hides the main message.", "Move detail to separate pages.", where="Homepage content.", customer="Customers have to scroll a long way to find what matters.")
        else:
            r.ok("Amount of text is reasonable", f"{words} words")
        ctas = [t for t, _ in anchors] + [b.get_text(" ", strip=True).lower() for b in soup.find_all("button")]
        if any(CTA_RE.search(t) for t in ctas):
            r.ok("A clear next step (call to action) exists")
        else:
            r.bad("medium", "No clear call to action", "No button or link such as 'Contact us', 'Get a quote' or 'Buy' was found.", "Add one prominent button for the main thing you want visitors to do.", where="The hero section at the top of the homepage.",
                  customer="Visitors read the page and don't know what to do next.")
        low = _text(soup).lower()
        ph = [p for p in ("lorem ipsum", "your company name", "company name here", "your text here", "sample text", "example@example.com") if p in low or p in html_low]
        if ph:
            r.bad("medium", "Placeholder text is still on the page", "Template text was never replaced.", "Replace it with real content.", ph[0], "Search your page editor for the text shown, or open the HTML file and search for it.",
                  "Customers see dummy text, which makes the business look unfinished or untrustworthy.")
    if pal["has_css"]:
        if pal["font_count"] > 3:
            r.bad("low", f"{pal['font_count']} different fonts used", "Many fonts make a site look inconsistent.", "Use one font for headings and one for body text.", ", ".join(pal["fonts"][:4]),
                  "Theme or site design settings (Typography), or the CSS font-family rules.", "The site feels messy and less professional.")
        else:
            r.ok("Font use is consistent", f"{pal['font_count']} font(s)")
        if pal["families"] > 6:
            r.bad("low", f"{pal['families']} different colour families used", "A site usually looks cohesive with one main colour, one accent, plus neutrals.", "Pick one brand colour and one accent and use shades of those.",
                  where="Theme or brand colour settings, or the CSS colour variables.", customer="The site looks busy and customers can't tell which items matter most.")
        elif pal["families"]:
            r.ok("Colour use is consistent", f"{pal['families']} colour families")
    out.append(r)

    # --- speed and size
    r = Results(CAT_SPEED)
    ms = page.elapsed_ms
    if ms > 2500:
        r.bad("medium", f"Server answers slowly ({ms} ms)", "Time until the server begins sending the page, measured from this scanner.", "Use better hosting, a CDN (for example Cloudflare), or caching.", where="Your hosting plan or CDN settings.",
              customer="Customers wait several seconds on a blank screen and many give up.")
    elif ms > 1200:
        r.bad("low", f"Server answers a little slowly ({ms} ms)", "Aim for under 1 second.", "Enable caching or a CDN.", where="Your hosting plan or CDN settings.", customer="The page feels sluggish when it starts to load.")
    else:
        r.ok("Server responds quickly", f"{ms} ms (measured from this scanner)")
    if page.size > 1_000_000:
        r.bad("medium", f"Homepage HTML is {page.size // 1024} KB", "Very large pages load slowly on mobile.", "Remove unneeded inline code and data.", where="Your page template or builder export.", customer="The page loads slowly on phones and mobile data.")
    elif page.size > 500_000:
        r.bad("low", f"Homepage HTML is {page.size // 1024} KB", "Larger than typical.", "Trim inline code.", where="Your page template.", customer="Slightly slower loading on mobile.")
    else:
        r.ok("Homepage HTML size is reasonable", f"{page.size // 1024} KB")
    if page.size > 10_000 and not page.headers.get("content-encoding"):
        r.bad("low", "Page is not compressed", "Compression (gzip or Brotli) makes pages 70 percent smaller.", "Turn on gzip or Brotli at your host or CDN.", where="Your web server or CDN settings (one tick-box on most hosts).",
              customer="The page takes longer to load, especially on slow connections.")
    elif page.size > 10_000:
        r.ok("Page is compressed", page.headers.get("content-encoding"))
    n_scripts = len(soup.find_all("script", src=True))
    if n_scripts > 25:
        r.bad("low", f"{n_scripts} separate script files", "Each script slows loading and can break the page.", "Remove scripts and plugins you don't use.", where="Your plugins or tag manager.", customer="The page feels heavy and can freeze on older phones.")
    else:
        r.ok("Script count is reasonable", f"{n_scripts} script files")
    out.append(r)
    return out


# ------------------------------------------------------------------ web security items (section 2)
def security_items(page, soup, ex):
    r = Results(CAT_WEB)
    if not page.ok:
        r.info("Website not reachable", page.error or "No website answered on this domain, so website security checks were skipped. This is normal for an email-only domain.")
        return r.items
    if page.status >= 400:
        r.info("Website security headers not checked", f"The website answered HTTP {page.status}, which may be an error or bot-blocking page, so its headers would not be representative.")
        return r.items
    h = page.headers
    if not page.https:
        r.bad("critical", "Website is not available over HTTPS", "Traffic can be read and changed on the way, and browsers label the site 'Not secure'.", "Install a certificate (free from Let's Encrypt, or one-click at most hosts) and redirect to HTTPS.",
              where="Your hosting control panel (SSL/TLS section) or your CDN settings.", customer="Browsers show a 'Not secure' warning in the address bar, and many customers will not enter details.")
    elif page.tls_error:
        r.bad("critical", "HTTPS certificate is invalid", f"Browsers reject the certificate: {page.tls_error}.", "Install a valid certificate that matches your domain and renew it before expiry.",
              where="Your hosting control panel (SSL/TLS section) or your CDN settings.", customer="Customers see a full-page red warning ('Your connection is not private') and most leave.")
    else:
        r.ok("HTTPS works with a valid certificate")
        if page.cert_days is not None:
            if page.cert_days < 14:
                r.bad("high", f"Certificate expires in {page.cert_days} days", "An expired certificate takes the site down for visitors.", "Renew now and turn on auto-renewal.", where="Your hosting control panel (SSL/TLS) or certificate provider.",
                      customer="When it expires customers see a full-page security warning and cannot reach your site.")
            elif page.cert_days < 30:
                r.bad("medium", f"Certificate expires in {page.cert_days} days", "Renewal should happen well before expiry.", "Check auto-renewal is working.", where="Your hosting control panel (SSL/TLS) or certificate provider.",
                      customer="Nothing yet. If renewal fails customers will see a security warning.")
            else:
                r.ok("Certificate has time left", f"{page.cert_days} days")
        if page.http_to_https is False:
            r.bad("medium", "HTTP does not redirect to HTTPS", "Someone typing the plain http:// address stays on the unprotected version.", "Add a permanent (301) redirect from http to https.", where="Your hosting control panel, .htaccess, nginx config or CDN 'Always use HTTPS' setting.",
                  customer="Customers who type or click an old http:// link land on a 'Not secure' version.")
        elif page.http_to_https:
            r.ok("HTTP redirects to HTTPS")
        hsts = h.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        if not hsts:
            r.bad("medium", "HSTS header missing", "HSTS makes browsers refuse insecure connections to your site.", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", where="Your web server, hosting or CDN settings (response headers).",
                  customer="Nothing visible, but a network attacker (for example on public Wi-Fi) can downgrade a customer to the insecure version.")
        elif m and int(m.group(1)) < 15_552_000:
            r.bad("low", "HSTS lifetime is short", "Under 6 months gives weak protection.", "Raise max-age to at least 15552000 (a year is common).", hsts, "Your web server, hosting or CDN settings (response headers).", "Nothing visible.")
        else:
            r.ok("HSTS enabled", "", hsts)
    csp = h.get("content-security-policy", "")
    if not csp:
        r.bad("medium", "Content-Security-Policy header missing", "CSP limits which scripts may run, reducing the damage of injected code.", "Start with a report-only policy, then enforce one.", where="Your web server, hosting or CDN settings (response headers).",
              customer="Nothing visible, until an attacker injects a script that steals customers' details.")
    else:
        r.ok("Content-Security-Policy present")
    if not ("x-frame-options" in h or "frame-ancestors" in csp.lower()):
        r.bad("low", "Clickjacking protection missing", "Another site could embed yours in a hidden frame and trick customers into clicking.", "Send X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.", where="Your web server, hosting or CDN settings (response headers).",
              customer="Nothing visible, until a fake overlay on another site tricks a customer into clicking something on yours.")
    else:
        r.ok("Clickjacking protection present")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        r.bad("low", "X-Content-Type-Options header missing", "It stops browsers guessing file types.", "Send X-Content-Type-Options: nosniff.", where="Your web server, hosting or CDN settings (response headers).", customer="Nothing visible.")
    else:
        r.ok("X-Content-Type-Options set")
    if "referrer-policy" not in h:
        r.bad("low", "Referrer-Policy header missing", "Controls how much of your URLs is shared with other sites.", "Send Referrer-Policy: strict-origin-when-cross-origin.", where="Your web server, hosting or CDN settings (response headers).", customer="Nothing visible. Page addresses may leak to other sites.")
    else:
        r.ok("Referrer-Policy set")
    for k, label in (("server", "Server"), ("x-powered-by", "X-Powered-By")):
        v = h.get(k, "")
        if re.search(r"\d+\.\d+", v):
            r.bad("low", f"{label} header reveals software version", "Attackers look up known flaws for that exact version.", "Hide version numbers in your server settings.", v, "Your web server configuration (for example ServerTokens in Apache, server_tokens in nginx).", "Nothing visible.")
    bad_cookies = []
    for c in page.cookies:
        low = c.lower()
        name = c.split("=", 1)[0].strip()
        issues = [f for f, ok in (("Secure", "secure" in low or not page.https), ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
        if issues:
            bad_cookies.append(f"{name}: missing {', '.join(issues)}")
    if bad_cookies:
        r.bad("medium", "Cookies are missing security flags", "Without Secure, HttpOnly and SameSite, cookies are easier to steal or misuse.", "Set Secure; HttpOnly; SameSite=Lax on cookies.", "; ".join(bad_cookies[:3]),
              "Your application or CMS session settings.", "Nothing visible, but a stolen session cookie lets an attacker act as the customer.")
    elif page.cookies:
        r.ok("Cookies have security flags")
    if page.https:
        insecure_active = [t.get("src") or t.get("href") for t in soup.find_all(["script", "iframe", "link"]) if (t.get("src") or t.get("href") or "").lower().startswith("http://") and (t.name != "link" or "stylesheet" in " ".join(t.get("rel", [])).lower())]
        insecure_img = [t.get("src") for t in soup.find_all("img") if (t.get("src") or "").lower().startswith("http://")]
        if insecure_active:
            r.bad("medium", f"{len(insecure_active)} insecure (http) script or style file(s) on an HTTPS page", "Browsers block these, which breaks features, and attackers can swap them.", "Change the addresses to https://.", insecure_active[0][:100],
                  "The page template or the plugin that adds that file.", "Parts of the page silently fail to work, such as menus or forms, and some browsers show a warning.")
        elif insecure_img:
            r.bad("low", f"{len(insecure_img)} image(s) loaded over http", "Mixed content weakens the padlock.", "Change image addresses to https://.", insecure_img[0][:100], "The page content or template that includes the image.", "Some browsers show a 'not fully secure' warning.")
        else:
            r.ok("No mixed content found")
    third = [t for t in soup.find_all("script", src=True) if urlsplit(urljoin(page.url, t["src"])).hostname and not _same_site(urlsplit(urljoin(page.url, t["src"])).hostname, page.host) and not t.get("integrity")]
    if len(third) >= 5:
        r.bad("low", f"{len(third)} third-party scripts without integrity checks", "If one of those providers is hacked, its script runs on your pages.", "Remove unneeded third-party scripts and add integrity= to the rest where possible.",
              urlsplit(urljoin(page.url, third[0]["src"])).hostname, "Your page template, tag manager and plugins.", "Nothing visible, until a provider is compromised and your customers' data is exposed.")
    for f in soup.find_all("form"):
        if (f.get("action") or "").lower().startswith("http://"):
            r.bad("high", "A form sends data over plain http", "Anything customers type can be read in transit.", "Change the form action to https://.", f.get("action"), "The form's settings or HTML.", "Customers' typed details travel unencrypted.")
            break
    if ex["security_txt"]:
        r.ok("security.txt published")
    else:
        r.bad("low", "No security.txt file", "It tells researchers how to report a vulnerability to you.", "Publish /.well-known/security.txt with a Contact: line.", where="A file at /.well-known/security.txt on your website.", customer="Nothing visible. Someone who finds a flaw has no clear way to tell you.")
    return r.items


# ------------------------------------------------------------------ main entry
def analyze_site(page, soup=None, ex=None):
    base = {"scope": SCOPE}
    if not page.ok:
        return {**base, "reachable": False, "readable": False, "error": page.error or "No website answered on this domain. This is normal for an email-only domain."}
    if page.status >= 400:
        return {**base, "reachable": True, "readable": False, "status": page.status, "final_url": page.url,
                "error": f"The website answered HTTP {page.status}, so its content could not be analysed. It may block automated tools."}
    soup = soup or BeautifulSoup(page.html, "html.parser")
    ex = ex or probe(page, soup)
    html_low = page.html.lower()
    anchors = _anchors(soup)
    scripts_low = " ".join((s.get("src") or "") for s in soup.find_all("script")).lower() + " " + " ".join(s.get_text() for s in soup.find_all("script", src=False)).lower()[:200_000]
    text_words = len(re.findall(r"\w+", _text(soup)))
    spa = text_words < 60 and bool(soup.find(id=re.compile(r"^(root|app|__next|__nuxt)$"))) and len(soup.find_all("script")) >= 1
    pal = palette(soup, ex["css"])
    rows, channels = features(soup, anchors, html_low, scripts_low, spa)
    results = quality_checks(page, soup, ex, anchors, pal, spa, channels)
    items = [i for r in results for i in r.items]
    counts = {"pass": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for i in items:
        counts[i["severity"] if i["status"] == "fail" else i["status"]] += 1
    score = max(0, 100 - sum(WEIGHTS[s] * counts[s] for s in WEIGHTS))
    grade = grade_for(score)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    items.sort(key=lambda i: rank.get(i["severity"], 9))
    ux_pen = sum(WEIGHTS[i["severity"]] for i in items if i["status"] == "fail" and i["category"] in (CAT_UX, CAT_A11Y))
    ux_label = "Easy to use" if ux_pen == 0 else "Mostly easy, small friction" if ux_pen <= 10 else "Some friction" if ux_pen <= 25 else "Likely confusing"
    return {**base, "reachable": True, "readable": True, "spa": spa, "final_url": page.url, "status": page.status, "response_ms": page.elapsed_ms,
            "platform": detect_platform(soup, html_low), "score": score, "grade": grade, "verdict": VERDICTS[grade], "counts": counts, "checks": items,
            "customer_experience": {"label": ux_label, "reasons": [i["name"] for i in items if i["status"] == "fail" and i["category"] in (CAT_UX, CAT_A11Y)][:5],
                                    "note": "Based on measurable signs of confusion (missing contact paths, clutter, unlabeled forms). It is not user testing: to learn how customers really feel, watch five people try to complete a task on the site."},
            "queries": {"channels": channels, "missing": not channels},
            "palette": pal, "ai": ai_signals(page, soup, html_low), "features": rows}
