# Website Checker: how good and how safe is your website?

Free, open-source web tool. Enter a domain, press **Scan your website**, and get two sections:

**1. How good is your website** (reads the homepage like a visitor's browser)
- a score and grade, and how customers will likely feel (clear, cluttered, confusing)
- whether customers can ask questions (contact form, email, phone, chat, WhatsApp, FAQ)
- colours and fonts actually used, with a warning if there are too many
- evidence of whether it was built with an AI website builder (see the note below)
- search and sharing basics, accessibility, speed and size
- a "what your website is missing" table: AI chat assistant, contact form, careers page, FAQ,
  customer proof, privacy policy, cookie consent, analytics and more, each with why it matters and where to add it

**2. How safe is your website**
- email spoofing protection: SPF, DKIM, DMARC
- email delivery: MX, MTA-STS, TLS-RPT
- DNS: nameservers, open zone transfer (AXFR), DNSSEC, CAA, dangling `www` record
- website security: HTTPS and certificate, HSTS, CSP and other headers, cookie flags, mixed content, `security.txt`

**3. Your security routine**: a checklist of domain and DNS security, prevention before an attack, and daily checks.
Items the scanner can verify show a live result (for example registrar transfer lock, admin portal exposure, CDN or WAF,
certificate health). The rest are marked "You check this", because they cannot be seen from outside
(registrar 2FA, patch levels, backups, logs, malware scans).

Newer checks: registrar transfer lock and domain expiry (via RDAP), **admin portal reachable from the internet**
(WordPress, Joomla, phpMyAdmin and other common paths), CDN or WAF detection, CMS version disclosure, uptime and status.

Every problem shows **why it matters**, **what customers see**, **what to change** and **where to change it**.
Download the full report as HTML, CSV or JSON.

> **Disclaimer.** Hobby project, not an official or commercial service. It checks public DNS and the
> homepage only. It is **not a full security audit or a user test**, and findings are measurable signals,
> not proof of how customers feel. Provided as-is without warranty. If you believe a result is wrong,
> or you have a complaint, please contact the owner (see [Contact](#contact)).

## About the "AI" section

The tool **does not give an "AI percentage"**. AI-written and human-written code look the same from outside,
so any number such as "90% AI-made" would be invented. Instead it lists evidence the page really shows:
hosting on an AI website builder (Lovable, Bolt, Durable, 10Web), a builder named in the page's generator tag,
unchanged starter-template titles, leftover placeholder text. "No signals found" does not prove humans wrote it.

## How scoring works

Start at 100 and subtract 25 per critical, 15 per high, 8 per medium and 3 per low issue, separately for each
section. Grades: A 90+, B 75+, C 60+, D 40+, F below. "What your website is missing" is not scored, because
what you need depends on your business. A DNS or website timeout is shown as "not scored", never as a failure.

## Security of the scanner itself

The website check makes outbound requests to addresses typed by visitors, so it is built to resist SSRF:
every connection and every redirect hop is resolved and refused unless **all** its addresses are public
(no localhost, private ranges or cloud metadata), only http/https on standard ports is allowed, proxies from the
environment are ignored, and responses are size-limited. Scans are rate limited per IP.

## Responsible and legal use (India)

*This is a plain-language summary, not legal advice. Have a lawyer review it before a wide public launch.*

- **Open to everyone, passive by default.** Anyone can check any public website. The default scan only reads public DNS,
  the homepage and its public files, as a browser does.
- **Ownership proof for active checks.** The admin-portal test and the zone-transfer test run only after the owner adds a
  token to DNS (`_sitecheck.<domain>`) or publishes `/.well-known/sitecheck.txt`.
- **Never** guesses passwords, exploits weaknesses, scans ports or changes anything.
- **Blocked:** government and defence domains (`.gov.in`, `.nic.in`, `.mil.in`, `.gov`, `.mil`).
- **Minimal data (DPDP Act, 2023 spirit):** no accounts, cookies or analytics. IPs are kept in memory for a minute for
  rate limiting, results for an hour. See `/privacy` and `/terms`, and set your real contact details (below).
- The scanner identifies itself with a `DomainSecurityChecker` User-Agent and you can add a block list on request.

## Deploy it as a service from GitHub

GitHub itself cannot run a Python server (GitHub Pages is static only), so GitHub holds the code and a free host runs it.

1. Push this folder to a **public GitHub repository**.
2. Go to **render.com**, choose **New, Blueprint**, and connect the repository. It reads `render.yaml`.
3. Fill in the prompted variables: `CONTACT_EMAIL`, `OWNER_NAME`, `JURISDICTION` (your city, for the Terms), `REPO_URL`.
   `SECRET_KEY` is generated for you.
4. Deploy. Your service gets a public `https://...onrender.com` address. Free instances sleep when idle, so the first scan
   after a quiet period is slower.

Other hosts work too: the `Dockerfile` runs anywhere (Fly.io, Railway, a VPS) and the `Procfile` suits Heroku-style hosts.
Keep **one worker** (already set), because results are held in memory.

## Run it

```bash
git clone https://github.com/Anas01shaik/dns-security-checker.git
cd dns-security-checker
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:8000**.

> The app uses port **8000**, not 5000. On macOS, AirPlay Receiver occupies port 5000 and answers
> "403 Access denied". Change the port with `PORT=9000 python app.py`.

### Docker

```bash
docker build -t dns-checker . && docker run -p 8000:8000 dns-checker
```

### Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `CONTACT_EMAIL` | `owner@example.com` | Shown in the footer and reports for complaints |
| `REPO_URL` | placeholder | "Source on GitHub" link |
| `PORT` | `8000` | Port |
| `SECRET_KEY` | random per start | Signs ownership tokens. Set it so tokens survive restarts |
| `OWNER_NAME`, `JURISDICTION` | placeholders | Shown in the Terms of use |
| `DNS_RESOLVERS` | `1.1.1.1,8.8.8.8` | Resolvers used for lookups |
| `RATE_LIMIT` | `10` | Scans per minute per IP |
| `TRUST_PROXY` | unset | Set to `1` behind a reverse proxy so rate limiting sees real client IPs |

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

Tests use faked DNS, so they run offline.

## Limitations

- Website checks read the homepage HTML only. Pages that build their content with JavaScript give limited results,
  and the tool says so. Sites that block automated tools are reported as unreadable, not as failures.
- Speed is measured from wherever the scanner runs, and is only server response time and page size, not a full browser test.
- DKIM is checked on common selector names, so custom selectors are not found.
- DNSSEC is checked by the presence of DS and DNSKEY records; signatures are not cryptographically validated.
- The MTA-STS policy file is not fetched; only the DNS record is checked.
- Reports are kept in server memory for one hour, so download them right after scanning.

## Contact

Questions, corrections or complaints about a result: **owner@example.com** (replace with your address, and set
`CONTACT_EMAIL`). Issues and pull requests are welcome.

## License

MIT, see [LICENSE](LICENSE).
