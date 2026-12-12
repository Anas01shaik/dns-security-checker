(() => {
  const $ = (s) => document.querySelector(s);
  const h = (t, a = {}, ...k) => { const e = document.createElement(t); for (const [x, v] of Object.entries(a)) x === "class" ? e.className = v : x === "text" ? e.textContent = v : e.setAttribute(x, v); k.flat().forEach((c) => c != null && c !== false && e.append(c)); return e; };
  const NS = "http://www.w3.org/2000/svg";
  const SEV = ["critical", "high", "medium", "low"], LAB = {critical: "Critical", high: "High", medium: "Medium", low: "Low", pass: "Passed"};
  const pill = (k, t) => h("span", {class: "pill " + k, text: t || LAB[k]});
  const col = (n) => n >= 75 ? "var(--pass)" : n >= 50 ? "var(--medium)" : "var(--critical)";

  const GROUPS = ["DNS records", "Email protection: SPF, DKIM, DMARC", "Nameservers and zone transfer", "HTTPS and certificate", "Security headers and cookies", "Homepage and customer experience"];
  const TIPS = [
    "SPF, DKIM and DMARC work together. DMARC tells receivers what to do when the other two fail.",
    "A DMARC policy of p=none only monitors. It doesn’t stop anyone sending fake email as your domain.",
    "SPF stops working when a record needs more than 10 DNS lookups.",
    "An expired certificate takes your site down for every visitor until it’s renewed. Auto-renewal prevents that.",
    "Most DNS and email problems are invisible to customers until someone abuses them.",
    "Search engines and screen readers rely on the same basics: a clear title, headings and image descriptions.",
    "A visible contact option is the cheapest way to keep a customer who has a question.",
    "Subdomains can be spoofed too, unless your DMARC policy covers them.",
    "DNS changes can take from a few minutes up to 48 hours to reach everyone."
  ];

  function alertBox(kind, title, text, close) {
    const a = h("div", {class: "alert " + kind, role: kind === "critical" || kind === "high" || kind === "error" ? "alert" : "status"},
      h("div", {}, h("b", {text: title}), text ? h("p", {text}) : null));
    if (close) { const x = h("button", {class: "x", "aria-label": "Dismiss", type: "button", text: "\u00d7"}); x.onclick = () => a.remove(); a.append(x); }
    return a;
  }
  function toast(msg) { const t = h("div", {class: "toast", role: "status", text: msg}); document.body.append(t); setTimeout(() => t.remove(), 3200); }

  // ---------- scanning view: real elapsed timer, checks run in parallel, rotating tips
  function scanView() {
    const out = h("output", {text: "00:00.0"}), bar = h("div", {class: "bar"}, h("i")), tipP = h("p", {text: TIPS[0]});
    const lis = GROUPS.map((g) => h("li", {}, h("i"), g));
    const note = h("p", {class: "note", text: "Usually 10 to 30 seconds. All checks run at the same time."});
    const t0 = performance.now(); let ti = 0;
    const tick = setInterval(() => { const s = (performance.now() - t0) / 1000; out.textContent = String(Math.floor(s / 60)).padStart(2, "0") + ":" + (s % 60).toFixed(1).padStart(4, "0");
      if (s > 30) note.textContent = "Taking longer than usual. Slow websites and DNS servers add time. The scan stops after 75 seconds."; }, 100);
    const tips = setInterval(() => { tipP.style.opacity = 0; setTimeout(() => { ti = (ti + 1) % TIPS.length; tipP.textContent = TIPS[ti]; tipP.style.opacity = 1; }, 350); }, 7000);
    const node = h("div", {class: "card scan"},
      h("div", {class: "timer"}, out, h("span", {text: "Scanning in progress"})), bar,
      h("ul", {class: "grp"}, lis), h("div", {class: "tip"}, h("small", {text: "Tip while you wait"}), tipP), note);
    return {node, finish() { clearInterval(tick); clearInterval(tips); bar.classList.add("done"); lis.forEach((l) => l.classList.add("ok")); return out.textContent; }, stop() { clearInterval(tick); clearInterval(tips); }};
  }

  // ---------- results
  function gauge(score, grade) {
    const r = 52, c = 2 * Math.PI * r, s = document.createElementNS(NS, "svg");
    s.setAttribute("viewBox", "0 0 128 128"); s.setAttribute("width", 128); s.setAttribute("height", 128); s.setAttribute("aria-hidden", "true");
    [["var(--line)", c], [col(score), c * score / 100]].forEach(([stroke, len]) => { const e = document.createElementNS(NS, "circle");
      for (const [k, v] of Object.entries({cx: 64, cy: 64, r, fill: "none", stroke, "stroke-width": 11, "stroke-linecap": "round", "stroke-dasharray": `${len} ${c}`, transform: "rotate(-90 64 64)"})) e.setAttribute(k, v); s.append(e); });
    return h("div", {class: "gauge"}, s, h("b", {style: "color:" + col(score), text: grade}));
  }
  const tally = (items, passed) => { const n = {critical: 0, high: 0, medium: 0, low: 0, pass: passed}; items.forEach((i) => n[i.severity]++); return n; };
  function scoreCard(title, d, id) {
    const n = tally(d.checks, d.passed);
    return h("div", {class: "card score", id}, gauge(d.score, d.grade),
      h("div", {}, h("p", {class: "big", text: `${title} ${d.score}%`}), h("p", {text: d.verdict}),
        h("div", {class: "cnt"}, [...SEV, "pass"].filter((k) => n[k]).map((k) => pill(k, `${LAB[k]}: ${n[k]}`)))));
  }
  function issues(items) {
    const wrap = h("div"), list = h("div"), f = h("div", {class: "filters", role: "group", "aria-label": "Filter by severity"});
    const rows = items.map((c) => h("details", {class: "is", "data-s": c.severity},
      h("summary", {}, pill(c.severity), h("b", {text: c.name}), h("span", {class: "cat", text: c.category})),
      h("dl", {}, [["Why it matters", c.detail], ["What customers see", c.customer], ["What to change", c.fix], ["Where to change it", c.where]].flatMap(([k, v]) => [h("div", {}, h("dt", {text: k}), h("dd", {text: v}))]))));
    rows.forEach((r) => list.append(r));
    ["all", ...SEV].forEach((k, i) => { const cnt = k === "all" ? items.length : items.filter((c) => c.severity === k).length; if (k !== "all" && !cnt) return;
      const b = h("button", {type: "button", "aria-pressed": i === 0 ? "true" : "false", text: `${k === "all" ? "All" : LAB[k]} (${cnt})`});
      b.onclick = () => { f.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", x === b)); rows.forEach((r) => r.hidden = k !== "all" && r.dataset.s !== k); };
      f.append(b); });
    wrap.append(f, list); return items.length ? wrap : h("p", {text: "No problems found."});
  }
  function routine(list) {
    const done = new Set(), sum = h("p", {class: "note"});
    const upd = () => { sum.textContent = `${list.filter((x) => x.state === "ok").length + done.size} of ${list.length} routine items covered`; }; upd();
    const L = {ok: ["pass", "Checked: OK"], issue: ["high", "Needs fixing"], unknown: ["low", "Couldn\u2019t check"], locked: ["low", "Verify to run"], manual: ["manual", "You check this"]};
    return h("div", {}, sum, [...new Set(list.map((x) => x.group))].map((g) => h("div", {class: "card", style: "margin-top:14px"}, h("h3", {text: g}),
      list.filter((x) => x.group === g).map((x) => { const box = h("input", {type: "checkbox", "aria-label": "Mark done: " + x.title});
        box.onchange = () => { box.checked ? done.add(x.title) : done.delete(x.title); upd(); };
        return h("div", {class: "rt"}, pill(L[x.state][0], L[x.state][1]), h("div", {}, h("b", {text: x.title}), h("p", {class: "note", text: x.tip})),
          x.kind === "manual" ? h("label", {}, box, "Done") : null); }))));
  }
  function verifyCard(r) {
    const v = r.verify;
    return h("div", {class: "card verify"}, h("h3", {text: "Unlock the extra checks"}),
      h("p", {class: "note", text: "A few checks (the admin login page test and the zone transfer test) send extra requests, so they only run for domains you own. Prove ownership with either option, then scan again."}),
      h("p", {}, h("b", {text: "Option 1, DNS: "}), `add a TXT record named `, h("code", {text: v.txt_name}), " with the value ", h("code", {text: v.txt_value})),
      h("p", {}, h("b", {text: "Option 2, file: "}), "publish this text at ", h("code", {text: v.file_url}), ": ", h("code", {text: v.file_text})));
  }
  const table = (head, rows) => h("div", {class: "scroll"}, h("table", {}, h("thead", {}, h("tr", {}, head.map((x) => h("th", {text: x})))), h("tbody", {}, rows)));
  const extra = (all) => [
    h("details", {class: "more"}, h("summary", {text: `Checks that passed (${all.filter((c) => c.status === "pass").length})`}),
      table(["Area", "Check", "Detail"], all.filter((c) => c.status === "pass").map((c) => h("tr", {}, h("td", {text: c.category}), h("td", {text: c.name}), h("td", {text: c.detail || ""}, c.evidence ? h("code", {text: c.evidence}) : null))))),
    all.some((c) => c.status === "info") ? h("details", {class: "more"}, h("summary", {text: `Not scored (${all.filter((c) => c.status === "info").length})`}),
      table(["Check", "Note"], all.filter((c) => c.status === "info").map((c) => h("tr", {}, h("td", {text: c.name}), h("td", {text: c.detail || ""}))))) : null];
  function featuresTable(list) {
    const ord = {High: 0, Medium: 1, Optional: 2};
    const f = list.slice().sort((a, b) => (a.status === "Missing" ? 0 : 1) - (b.status === "Missing" ? 0 : 1) || ord[a.priority] - ord[b.priority]);
    return table(["Feature", "Status", "Priority", "Why it matters", "What to add, and where"], f.map((x) => h("tr", {},
      h("td", {}, h("strong", {text: x.name}), x.evidence ? h("code", {text: x.evidence}) : null),
      h("td", {}, pill(x.status === "Found" ? "pass" : x.status === "Missing" ? "high" : "low", x.status)),
      h("td", {text: x.priority}), h("td", {text: x.why}), h("td", {text: x.where}))));
  }
  function render(r, elapsed) {
    const n1 = tally(r.site.checks, 0), n2 = tally(r.checks, 0), crit = r.checks.concat(r.site.checks).filter((c) => c.severity === "critical" || c.severity === "high");
    const top = crit.some((c) => c.severity === "critical") ? "critical" : crit.length ? "high" : "pass";
    const msg = top === "pass" ? ["Great news: no critical or high issues found", "What remains are improvements, not emergencies."]
      : [`Start here: ${crit.length} important fix${crit.length > 1 ? "es" : ""}`, crit.slice(0, 3).map((c) => c.name).join("; ") + (crit.length > 3 ? " and more." : ".")];
    const dl = ["html", "csv", "json"].map((x, i) => h("a", {class: "btn" + (i ? " o" : ""), href: `/report/${r.id}.${x}`, download: ""}, {html: "Report (HTML)", csv: "Spreadsheet (CSV)", json: "Raw data (JSON)"}[x]));
    const s = r.site;
    $("#main").replaceChildren(
      alertBox(top, msg[0], msg[1]),
      h("p", {class: "note", text: `Scan finished in ${elapsed.replace(/^00:/, "")} s`}),
      h("div", {class: "nav"}, h("a", {href: "#scores", text: "Overview"}), h("a", {href: "#q", text: "1. How good"}), h("a", {href: "#s", text: "2. How safe"}), h("a", {href: "#r", text: "3. Routine"}), h("a", {href: "#dl", text: "Download"})),
      h("div", {class: "two", id: "scores"}, scoreCard("Your website is", s, ""), scoreCard(`${r.domain} is`, r, "")),
      h("h2", {id: "q", text: "1. How good is your website"}),
      h("div", {class: "three"},
        h("div", {class: "card"}, h("h3", {text: "How customers will feel"}), h("p", {}, h("strong", {text: s.feel + ". "}), s.feelWhy)),
        h("div", {class: "card"}, h("h3", {text: "Can customers ask questions?"}), h("p", {}, h("strong", {text: "Yes: "}), s.channels.join(", ") + ".")),
        h("div", {class: "card"}, h("h3", {text: "Colours used"}), h("div", {class: "sw"}, s.colors.map((c) => h("span", {style: "background:" + c, title: c}))), h("p", {text: "Controlled palette. Fonts: " + s.fonts + "."}))),
      h("div", {class: "card", style: "margin-top:16px"}, h("h3", {text: "Was it built with AI?"}),
        h("p", {}, h("strong", {text: s.ai.label + ". "}), s.platform ? `Platform detected: ${s.platform}.` : ""),
        s.ai.signals.length ? h("ul", {}, s.ai.signals.map((g) => h("li", {text: `${g.signal} (${g.strength})`}))) : null, h("p", {class: "note", text: s.ai.note})),
      h("h3", {style: "margin:22px 0 10px", text: `What to fix (${s.checks.length})`}), issues(s.checks),
      h("h3", {style: "margin:26px 0 6px", text: "What your website is missing"}),
      h("p", {class: "note", text: "Not scored, because what you need depends on your business. Start with the High priority items."}), featuresTable(s.features),
      extra(s.all),
      h("h2", {id: "s", text: "2. How safe is your website"}),
      h("div", {class: "two"},
        h("div", {class: "card"}, h("h3", {text: `Email spoofing risk: ${r.risk.level}`}), h("p", {class: "note", text: r.risk.reason}),
          h("h3", {style: "margin-top:14px", text: "Fix these first"}), r.top_fixes.length ? h("ol", {}, r.top_fixes.map((f) => h("li", {}, h("strong", {text: f.name + ". "}), f.fix))) : h("p", {text: "Nothing urgent."})),
        h("div", {class: "card"}, h("h3", {text: `Checks used (${r.checks_total})`}), h("ul", {}, r.catalog.map((g) => h("li", {}, h("strong", {text: g.category + ": "}), g.checks.join(", ")))),
          h("p", {class: "note", text: "Most issues are invisible to customers until someone abuses them. The list below says what customers would actually notice."}))),
      h("div", {class: "card", style: "margin-top:16px"}, h("h3", {text: "Checks by area"}), r.areas.map((a) => h("div", {class: "area"}, h("span", {text: a[0]}), h("div", {}, h("i", {style: `width:${a[1] / (a[1] + a[2]) * 100}%`})), h("span", {class: "cat", text: `${a[1]} passed, ${a[2]} to fix`})))),
      h("h3", {style: "margin:22px 0 10px", text: `What to fix (${r.checks.length})`}), issues(r.checks), extra(r.all),
      h("h3", {style: "margin:26px 0 8px", text: "DNS records found"}),
      table(["Type", "Value"], Object.entries(r.records).map(([k, v]) => h("tr", {}, h("td", {text: k}), h("td", {}, v.length ? v.map((x) => h("div", {text: x})) : h("em", {text: "none"}))))),
      h("h2", {id: "r", text: "3. Your security routine"}), routine(r.routine || []),
      r.verified ? alertBox("pass", "Ownership verified", "The extra checks (such as admin portal exposure) were included.") : verifyCard(r),
      h("h2", {id: "dl", text: "Download your report"}), h("div", {class: "dl"}, dl));
    $("#scores").scrollIntoView({block: "start"});
  }

  // ---------- run a scan
  async function run(domain) {
    const view = scanView(), btn = $("#b"); btn.disabled = true;
    $("#main").replaceChildren(view.node); view.node.scrollIntoView({block: "center", behavior: "smooth"});
    let data;
    try {
      const ctl = new AbortController(), kill = setTimeout(() => ctl.abort(), 75000);
      const resp = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({domain}), signal: ctl.signal});
      clearTimeout(kill);
      if (resp.status === 404 || resp.status === 405) throw new TypeError("no api");
      data = await resp.json();
      if (!resp.ok) { view.stop(); $("#main").replaceChildren(alertBox("error", resp.status === 429 ? "Slow down a little" : "We couldn’t scan that domain", data.error || "Something went wrong.", true)); return; }
      // adapt the live API shape to the interface
      const s = data.site; if (s && s.readable) { const ce = s.customer_experience; s.passed = s.counts.pass; s.feel = ce.label; s.feelWhy = ce.reasons.length ? "Main causes: " + ce.reasons.join("; ") + "." : "No friction signs found.";
        s.channels = s.queries.channels.length ? s.queries.channels : ["no clear way found"]; s.colors = s.palette.colors.slice(0, 6).map((c) => c.hex); s.fonts = s.palette.fonts.join(", ") || "none found"; }
      data.passed = data.counts.pass; data.areas = data.categories.map((c) => [c.category, c.passed, c.issues]);
      data.all = data.checks; data.checks = data.checks.filter((c) => c.status === "fail"); if (s && s.checks) { s.all = s.checks; s.checks = s.checks.filter((c) => c.status === "fail"); }
      if (!s || !s.readable) { view.stop(); $("#main").replaceChildren(alertBox("low", "Part 1 could not be checked", (s && s.error) || "The website could not be read.", true)); return; }
    } catch (e) {
      view.stop(); btn.disabled = false;
      $("#main").replaceChildren(alertBox("error", e.name === "AbortError" ? "The scan took too long" : "We couldn\u2019t reach the scanner",
        e.name === "AbortError" ? "The website or DNS servers didn\u2019t answer within 75 seconds. Try again in a minute." : "Check your connection and try again.", true)); return;
    }
    const el = view.finish(); await new Promise((r) => setTimeout(r, 700)); render(data, el); btn.disabled = false;
  }
  $("#f").addEventListener("submit", (e) => { e.preventDefault(); const d = $("#d").value.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    if (!/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(d)) { $("#main").replaceChildren(alertBox("error", "That doesn’t look like a domain", "Enter something like yourdomain.com.", true)); return; } run(d); });
})();