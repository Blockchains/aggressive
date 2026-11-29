/* Aggressive.ai client-side passive scan. No secrets. No exploit payloads. */
(function (global) {
  const AGG = (global.AGG = global.AGG || {});

  AGG.root = (function () {
    const p = location.pathname;
    if (location.hostname.endsWith("github.io") && /\/aggressive(\/|$)/.test(p)) {
      return "/aggressive/";
    }
    return "/";
  })();
  AGG.href = function (p) {
    return AGG.root + String(p).replace(/^\//, "");
  };
  AGG.SITE = "https://aggressive.ai";
  AGG.PAGES = "https://blockchains.github.io/aggressive/";
  AGG.TXT_PREFIX = "aggressive-verify=";
  AGG.WELL_KNOWN = "/.well-known/aggressive-verify.txt";
  AGG.DOH = "https://cloudflare-dns.com/dns-query";
  AGG.DOH_FB = "https://dns.google/resolve";
  AGG.OBS = "https://observatory-api.mdn.mozilla.net/api/v2/analyze";
  AGG.OSV = "https://api.osv.dev/v1/query";
  AGG.CRT = "https://crt.sh/";
  AGG.CERTSPOTTER = "https://api.certspotter.com/v1/issuances";
  AGG.KEV = AGG.href("data/kev.min.json");
  AGG.DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "s1", "s2",
    "dkim", "mail", "x", "smtp", "k2", "cm", "sig1"
  ];

  const PRIVATE_NETS = [
    [/^localhost$/i, true],
    [/\.(local|localhost|internal|lan|home|corp)$/i, true]
  ];

  function ipv4Private(h) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (!m) return false;
    const o = m.slice(1).map(Number);
    if (o.some((n) => n > 255)) return true;
    const n = (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
    const u = n >>> 0;
    const ranges = [
      [0x00000000, 0xff000000], // 0.0.0.0/8
      [0x0a000000, 0xff000000], // 10/8
      [0x7f000000, 0xff000000], // 127/8
      [0xa9fe0000, 0xffff0000], // 169.254/16
      [0xac100000, 0xfff00000], // 172.16/12
      [0xc0a80000, 0xffff0000], // 192.168/16
      [0xc0000000, 0xffffff00], // 192.0.0/24
      [0xe0000000, 0xf0000000]  // 224/4
    ];
    return ranges.some(([base, mask]) => (u & mask) === base);
  }
  function ipv6Private(h) {
    const s = h.replace(/^\[|\]$/g, "").toLowerCase();
    if (!s.includes(":")) return false;
    return s === "::1" || s === "::" || s.startsWith("fc") || s.startsWith("fd") ||
      s.startsWith("fe80") || s.startsWith("::ffff:127.") || s.startsWith("::ffff:10.") ||
      s.startsWith("::ffff:192.168.") || /^::ffff:172\.(1[6-9]|2\d|3[0-1])\./.test(s);
  }

  AGG.parseTarget = function (input) {
    let s = String(input || "").trim();
    if (!s) throw new Error("Enter a hostname or URL.");
    if (/\s/.test(s)) throw new Error("The target cannot contain spaces.");
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = "https://" + s;
    let u;
    try { u = new URL(s); } catch (e) { throw new Error("That is not a valid hostname or URL."); }
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      throw new Error("Only http and https targets are accepted.");
    }
    const host = u.hostname.replace(/\.$/, "").toLowerCase();
    if (!host) throw new Error("That is not a valid hostname.");
    if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
        host.endsWith(".internal") || host.endsWith(".lan")) {
      throw new Error("Private and local names are refused.");
    }
    if (ipv4Private(host) || ipv6Private(host)) {
      throw new Error("Private, loopback, and link-local addresses are refused.");
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      throw new Error("Enter a public hostname, not a raw IP.");
    }
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) {
      throw new Error("Enter a public DNS hostname.");
    }
    return { host, url: "https://" + host, origin: "https://" + host };
  };

  AGG.registrable = function (host) {
    const p = host.split(".");
    if (p.length <= 2) return host;
    const two = p.slice(-2).join(".");
    const cc = new Set(["co.uk","org.uk","ac.uk","gov.uk","com.au","net.au","co.nz","co.jp","com.br","co.in"]);
    if (cc.has(two) && p.length >= 3) return p.slice(-3).join(".");
    return two;
  };

  AGG.escape = function (s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  };
  AGG.text = function (el, s) { el.textContent = s == null ? "" : String(s); };

  async function fetchJson(url, opts, timeoutMs) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs || 20000);
    try {
      const res = await fetch(url, Object.assign({ signal: ctrl.signal }, opts || {}));
      if (!res.ok) throw new Error("HTTP " + res.status + " from " + url);
      return await res.json();
    } finally { clearTimeout(t); }
  }

  AGG.doh = async function (name, type) {
    const q = "?name=" + encodeURIComponent(name) + "&type=" + encodeURIComponent(type);
    const opts = { headers: { accept: "application/dns-json" } };
    try { return await fetchJson(AGG.DOH + q, opts, 15000); }
    catch (e) { return await fetchJson(AGG.DOH_FB + q, {}, 15000); }
  };

  AGG.dohTxt = function (data) {
    const ans = (data && data.Answer) || [];
    const out = [];
    for (const a of ans) {
      if (a.type !== 16 && String(a.type).toUpperCase() !== "TXT") continue;
      let d = String(a.data || "").trim();
      if (d.startsWith('"')) d = d.replace(/^"|"$/g, "").replace(/"\s*"/g, "");
      out.push(d);
    }
    return out;
  };

  AGG.makeVerifyToken = function () {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  };

  AGG.tokenStore = {
    get: function (host) {
      try { return localStorage.getItem("agg.verify." + host) || ""; } catch (e) { return ""; }
    },
    set: function (host, token) {
      try { localStorage.setItem("agg.verify." + host, token); } catch (e) {}
    }
  };

  AGG.checkTxtProof = async function (host, token) {
    const data = await AGG.doh(host, "TXT");
    const recs = AGG.dohTxt(data);
    const want = AGG.TXT_PREFIX + token;
    return recs.some((r) => r.trim() === want || r.includes(want));
  };

  function parseSpf(recs) {
    const spf = recs.filter((r) => /^v=spf1(?:\s|$)/i.test(r));
    if (!spf.length) return { present: false, records: [], note: "No SPF TXT record." };
    return { present: true, records: spf, note: spf.length > 1 ? "Multiple SPF records (invalid)." : "SPF present." };
  }
  function parseDmarc(recs) {
    const d = recs.filter((r) => /^v=DMARC1(?:\s|;|$)/i.test(r));
    if (!d.length) return { present: false, policy: null, records: [], note: "No DMARC record at _dmarc." };
    const rec = d[0];
    const m = /(?:^|;)\s*p\s*=\s*([a-z]+)/i.exec(rec);
    const policy = (m ? m[1] : "none").toLowerCase();
    let note = "DMARC p=" + policy + ".";
    if (policy === "none") note = "DMARC is present but p=none, so mail is not quarantined or rejected.";
    return { present: true, policy, records: d, note };
  }

  AGG.dnsPosture = async function (host, onTick) {
    const root = AGG.registrable(host);
    const tick = onTick || function () {};
    const out = { host, root, spf: null, dmarc: null, dkim: [], caa: [], dnssec: {}, mx: [], ns: [], ad: false, errors: [] };
    async function one(label, fn) {
      tick(label);
      try { return await fn(); }
      catch (e) { out.errors.push(label + ": " + (e.message || e)); return null; }
    }
    const txt = await one("SPF", () => AGG.doh(root, "TXT"));
    out.spf = parseSpf(txt ? AGG.dohTxt(txt) : []);
    const dmarcTxt = await one("DMARC", () => AGG.doh("_dmarc." + root, "TXT"));
    out.dmarc = parseDmarc(dmarcTxt ? AGG.dohTxt(dmarcTxt) : []);
    const found = [];
    for (const sel of AGG.DKIM_SELECTORS) {
      const r = await one("DKIM " + sel, () => AGG.doh(sel + "._domainkey." + root, "TXT"));
      const recs = r ? AGG.dohTxt(r) : [];
      if (recs.some((x) => /v=DKIM1|p=/i.test(x))) found.push({ selector: sel, records: recs });
    }
    out.dkim = found;
    const caa = await one("CAA", () => AGG.doh(host, "CAA"));
    out.caa = ((caa && caa.Answer) || []).map((a) => a.data);
    const ds = await one("DNSSEC", () => AGG.doh(root, "DS"));
    const a = await one("A", () => AGG.doh(host, "A"));
    out.dnssec = {
      ds: ((ds && ds.Answer) || []).map((x) => x.data),
      ad: !!(a && (a.AD === true || a.AD === "true")),
      status: a && a.Status
    };
    out.ad = out.dnssec.ad;
    const mx = await one("MX", () => AGG.doh(root, "MX"));
    out.mx = ((mx && mx.Answer) || []).map((x) => x.data);
    const ns = await one("NS", () => AGG.doh(root, "NS"));
    out.ns = ((ns && ns.Answer) || []).map((x) => x.data);
    return out;
  };

  function uniq(arr) { return Array.from(new Set(arr.filter(Boolean))); }

  AGG.certificateTransparency = async function (host) {
    const root = AGG.registrable(host);
    let rows = [];
    let source = "crt.sh";
    try {
      rows = await fetchJson(AGG.CRT + "?q=" + encodeURIComponent("%." + root) + "&output=json", {}, 25000);
      if (!Array.isArray(rows)) rows = [];
    } catch (e) {
      source = "certspotter";
      const cs = await fetchJson(
        AGG.CERTSPOTTER + "?domain=" + encodeURIComponent(root) + "&include_subdomains=true&expand=dns_names",
        {}, 20000
      );
      rows = (cs || []).map((i) => ({
        name_value: (i.dns_names || []).join("\n"),
        not_before: i.not_before,
        not_after: i.not_after,
        issuer_name: (i.issuer && (i.issuer.name || i.issuer.friendly_name)) || ""
      }));
    }
    const names = [];
    const certs = [];
    for (const r of rows) {
      const nv = String(r.name_value || r.common_name || "");
      nv.split(/\n+/).forEach((n) => names.push(n.trim().toLowerCase().replace(/^\*\./, "")));
      if (r.not_after || r.issuer_name) {
        certs.push({
          notBefore: r.not_before || r.not_before_iso || "",
          notAfter: r.not_after || "",
          issuer: r.issuer_name || r.issuer || ""
        });
      }
    }
    const subs = uniq(names)
      .filter((n) => n === root || n.endsWith("." + root))
      .sort();
    return { source, root, subdomains: subs, count: subs.length, certs: certs.slice(0, 25), rawCount: rows.length };
  };

  AGG.observatory = async function (host) {
    const url = AGG.OBS + "?host=" + encodeURIComponent(host);
    let data;
    try { data = await fetchJson(url, {}, 20000); }
    catch (e) { data = null; }
    const stale = function (d) {
      const ts = d && d.scan && d.scan.scanned_at;
      if (!ts) return true;
      return (Date.now() - new Date(ts).getTime()) > 36 * 3600 * 1000;
    };
    if (!data || stale(data) || !data.scan) {
      try {
        data = await fetchJson(url, { method: "POST" }, 45000);
      } catch (e) {
        if (!data) throw new Error("MDN HTTP Observatory is unavailable (" + (e.message || e) + ").");
      }
    }
    return data;
  };

  AGG.rdap = async function (host) {
    const root = AGG.registrable(host);
    try {
      const d = await fetchJson("https://rdap.org/domain/" + encodeURIComponent(root), { headers: { accept: "application/rdap+json, application/json" } }, 15000);
      const ev = (d.events || []).map((e) => ({ action: e.eventAction, date: e.eventDate }));
      const ents = (d.entities || []).map((e) => (e.vcardArray && JSON.stringify(e.roles || e.handle)) || e.handle).filter(Boolean);
      return { ldhName: d.ldhName, status: d.status, events: ev, entities: ents, secureDNS: d.secureDNS || null, source: "rdap.org" };
    } catch (e) {
      return { skipped: true, reason: "RDAP is not readable from the browser for this TLD (CORS or redirect)." };
    }
  };

  let kevCache = null;
  AGG.loadKev = async function () {
    if (kevCache) return kevCache;
    kevCache = await fetchJson(AGG.KEV, {}, 20000);
    return kevCache;
  };

  function hay(v) { return String(v || "").toLowerCase(); }

  AGG.fingerprint = function (headers) {
    const h = {};
    Object.keys(headers || {}).forEach((k) => { h[k.toLowerCase()] = String(headers[k]); });
    const products = [];
    const server = h["server"] || "";
    const powered = h["x-powered-by"] || "";
    const gen = h["x-generator"] || h["x-drupal-cache"] || "";
    const push = (product, version, via) => {
      if (!product) return;
      products.push({ product, version: version || "", via });
    };
    const parseSv = (s, via) => {
      const m = /^([A-Za-z0-9._+-]+)(?:\/?\s*([0-9][0-9A-Za-z._+-]*))?/.exec(s);
      if (m) push(m[1], m[2] || "", via);
      else if (s) push(s, "", via);
    };
    if (server) server.split(/[,]+/).forEach((p) => parseSv(p.trim(), "Server"));
    if (powered) powered.split(/[,]+/).forEach((p) => parseSv(p.trim(), "X-Powered-By"));
    if (/cloudflare/i.test(server) || h["cf-ray"]) push("cloudflare", "", "headers");
    if (h["x-drupal-cache"] || h["x-generator"] && /drupal/i.test(h["x-generator"])) push("Drupal", "", "headers");
    if (h["x-aspnet-version"]) push("ASP.NET", h["x-aspnet-version"], "headers");
    if (gen && !products.length) parseSv(gen, "generator");
    return { headers: h, products };
  };

  AGG.matchKev = function (kev, products, extraText) {
    const items = (kev && kev.items) || [];
    const hits = [];
    const needles = (products || []).map((p) => ({
      p: hay(p.product),
      v: hay(p.version),
      label: (p.product + " " + (p.version || "")).trim()
    }));
    const extra = hay(extraText || "");
    for (const it of items) {
      const prod = hay(it.product);
      const ven = hay(it.vendor);
      if (!prod && !ven) continue;
      for (const n of needles) {
        if (!n.p) continue;
        if (prod === n.p || prod.includes(n.p) || n.p.includes(prod) || ven === n.p) {
          hits.push(Object.assign({ matched: n.label }, it));
          break;
        }
      }
    }
    if (extra && extra.length >= 3) {
      for (const it of items) {
        if (hay(it.product) && extra.includes(hay(it.product))) {
          if (!hits.some((h) => h.id === it.id)) hits.push(Object.assign({ matched: extra }, it));
        }
      }
    }
    return hits.slice(0, 40);
  };

  AGG.osvQuery = async function (name, version) {
    if (!name) return { vulns: [] };
    const body = { package: { name: name } };
    if (version) body.version = version;
    try {
      const d = await fetchJson(AGG.OSV, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body)
      }, 15000);
      return { vulns: d.vulns || d.vulnerabilities || [] };
    } catch (e) {
      return { vulns: [], error: e.message || String(e) };
    }
  };

  AGG.intelPointers = function (host) {
    return {
      urlhaus: "https://urlhaus.abuse.ch/browse.php?search=" + encodeURIComponent(host),
      threatfox: "https://threatfox.abuse.ch/browse.php?search=" + encodeURIComponent(host),
      hibp: "https://haveibeenpwned.com/DomainSearch",
      note: "URLhaus and ThreatFox require an auth key for automated lookups since October 2026, so this report links to their public search instead of shipping a key. Have I Been Pwned domain search needs verification on their side."
    };
  };

  function sevRank(s) { return ({ crit: 0, high: 1, med: 2, low: 3, info: 4 })[s] ?? 5; }

  AGG.buildFixes = function (result) {
    const fixes = [];
    const add = (sev, title, why, snippet, id) => {
      fixes.push({ id: id || title, sev, title, why, snippet: snippet || "" });
    };
    const dns = result.dns || {};
    if (dns.spf && !dns.spf.present) {
      add("high", "Publish an SPF record",
        "Without SPF, inbox providers cannot tell which servers may send mail as this domain.",
        "v=spf1 include:YOUR-MAIL-HOST -all");
    } else if (dns.spf && /Multiple/.test(dns.spf.note || "")) {
      add("high", "Keep a single SPF TXT record",
        "More than one SPF record is invalid and often ignored.",
        "Merge mechanisms into one TXT record starting with v=spf1.");
    }
    if (dns.dmarc && !dns.dmarc.present) {
      add("high", "Publish a DMARC record",
        "DMARC tells receivers what to do with mail that fails SPF or DKIM.",
        "_dmarc." + (dns.root || "") + " TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc@" + (dns.root || "example.com") + "\"");
    } else if (dns.dmarc && dns.dmarc.policy === "none") {
      add("med", "Raise DMARC from p=none",
        "p=none only monitors. Quarantine or reject once you have a clean report stream.",
        "v=DMARC1; p=quarantine; rua=mailto:dmarc@" + (dns.root || "example.com"));
    }
    if (dns.dkim && dns.dkim.length === 0 && (dns.mx || []).length) {
      add("med", "Publish DKIM for your mail host",
        "MX records exist but no common DKIM selector answered. Add the selector your provider specifies.",
        "selector._domainkey TXT \"v=DKIM1; k=rsa; p=YOUR_PUBLIC_KEY\"");
    }
    if (dns.caa && dns.caa.length === 0) {
      add("low", "Add a CAA record",
        "CAA names the certificate authorities allowed to issue for this host.",
        hostnameCaa(result.host));
    }
    if (dns.dnssec && !dns.dnssec.ad && !(dns.dnssec.ds || []).length) {
      add("low", "Consider DNSSEC",
        "No DS record was visible and the resolver did not authenticate the answer. DNSSEC is optional but stops some spoofing.",
        "");
    }
    const obs = result.observatory || {};
    const tests = obs.tests || {};
    const headerFixes = {
      "content-security-policy": ["high", "Set a Content-Security-Policy",
        "A CSP reduces the impact of injected script.",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"],
      "strict-transport-security": ["high", "Set HTTP Strict Transport Security",
        "HSTS stops browsers from being downgraded to http after the first HTTPS visit.",
        "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"],
      "x-content-type-options": ["med", "Set X-Content-Type-Options",
        "Stops browsers from MIME-sniffing responses away from the declared type.",
        "X-Content-Type-Options: nosniff"],
      "x-frame-options": ["med", "Set a frame restriction",
        "Clickjacking is harder when the host cannot be framed by other sites. Prefer CSP frame-ancestors if you already have a CSP.",
        "Content-Security-Policy: frame-ancestors 'none'"],
      "referrer-policy": ["low", "Set Referrer-Policy",
        "Stops path and query data leaking to other origins via the Referer header.",
        "Referrer-Policy: strict-origin-when-cross-origin"],
      "redirection": ["high", "Redirect HTTP to HTTPS",
        "The Observatory recorded a missing or incomplete HTTPS redirect.",
        "Redirect all http:// requests to https:// with a 301 and do not serve the site on port 80."]
    };
    Object.keys(headerFixes).forEach((k) => {
      const t = tests[k];
      if (t && t.pass === false) {
        const f = headerFixes[k];
        add(f[0], f[1], f[2], f[3], k);
      }
    });
    const cookies = tests.cookies;
    if (cookies && cookies.pass === false) {
      add("high", "Harden cookie flags",
        "Session cookies should be Secure and HttpOnly, and should use SameSite.",
        "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax; Path=/");
    }
    if ((result.kevHits || []).length) {
      add("crit", "Review CISA KEV matches for detected software",
        "The Known Exploited Vulnerabilities catalog lists issues already used in the wild. Confirm the product and version before you change anything.",
        "Patch or upgrade the matched product, or confirm the fingerprint is a false positive.");
    }
    fixes.sort((a, b) => sevRank(a.sev) - sevRank(b.sev));
    return fixes;
  };

  function hostnameCaa(host) {
    return (host || "example.com") + " CAA 0 issue \"letsencrypt.org\"\n" +
      (host || "example.com") + " CAA 0 issuewild \";\"";
  }

  AGG.runPassive = async function (input, hooks) {
    const h = hooks || {};
    const tick = h.agent || function () {};
    const target = AGG.parseTarget(input);
    const result = {
      started: new Date().toISOString(),
      host: target.host,
      url: target.url,
      agents: {},
      errors: []
    };
    function mark(id, state, note) {
      result.agents[id] = { state, note: note || "" };
      tick(id, state, note || "");
    }
    const agents = ["recon", "transport", "headers", "session", "surface", "exposure", "validator"];
    agents.forEach((id) => mark(id, "run"));

    const jobs = {
      recon: (async () => {
        const [ct, rdap] = await Promise.all([
          AGG.certificateTransparency(target.host),
          AGG.rdap(target.host)
        ]);
        result.ct = ct;
        result.rdap = rdap;
        mark("recon", "ok", ct.count + " names in CT");
      })(),
      transport: (async () => {
        /* Live TLS handshake is not readable from a static page. Cert data comes from public CT logs. */
        const ct = result.ct || await AGG.certificateTransparency(target.host);
        result.ct = ct;
        const soon = (ct.certs || []).filter((c) => {
          if (!c.notAfter) return false;
          const t = Date.parse(c.notAfter);
          return t && t - Date.now() < 30 * 86400000;
        });
        result.transport = {
          mode: "ct-logs",
          note: "Live TLS handshakes need a server. This section lists certificates recently published in Certificate Transparency logs.",
          expiringSoon: soon.length,
          sample: (ct.certs || []).slice(0, 5)
        };
        mark("transport", soon.length ? "warn" : "ok", soon.length ? soon.length + " certs nearing expiry in CT" : "CT cert inventory");
      })(),
      headers: (async () => {
        const obs = await AGG.observatory(target.host);
        result.observatory = {
          grade: obs.scan && obs.scan.grade,
          score: obs.scan && obs.scan.score,
          scannedAt: obs.scan && obs.scan.scanned_at,
          headers: (obs.scan && obs.scan.response_headers) || {},
          tests: obs.tests || {},
          attribution: "Header grade from MDN HTTP Observatory."
        };
        const g = result.observatory.grade || "?";
        mark("headers", /[AB]/.test(g) ? "ok" : "warn", "Observatory " + g);
      })(),
      session: (async () => {
        /* filled after headers */
      })(),
      surface: (async () => {}),
      exposure: (async () => {}),
      validator: (async () => {
        result.dns = await AGG.dnsPosture(target.host);
        const token = AGG.tokenStore.get(target.host);
        result.owner = { tokenPresent: !!token, verified: false, method: "txt" };
        if (token) {
          try { result.owner.verified = await AGG.checkTxtProof(target.host, token); }
          catch (e) { result.owner.error = e.message || String(e); }
        }
        mark("validator", result.dns.errors && result.dns.errors.length ? "warn" : "ok", "DNS / mail posture");
      })()
    };

    /* headers must finish before session/surface */
    try { await jobs.headers; } catch (e) { result.errors.push("headers: " + (e.message || e)); mark("headers", "err", e.message || "failed"); }
    const headers = (result.observatory && result.observatory.headers) || {};
    const fp = AGG.fingerprint(headers);
    result.fingerprint = fp;
    const cookieTest = result.observatory && result.observatory.tests && result.observatory.tests.cookies;
    result.session = {
      cookieTest: cookieTest || null,
      setCookie: headers["set-cookie"] || headers["Set-Cookie"] || ""
    };
    mark("session", cookieTest && cookieTest.pass === false ? "warn" : "ok",
      cookieTest && cookieTest.result ? cookieTest.result : "cookie check");

    try { await jobs.recon; } catch (e) { result.errors.push("recon: " + (e.message || e)); mark("recon", "err", e.message || "failed"); }
    try { await jobs.transport; } catch (e) { result.errors.push("transport: " + (e.message || e)); mark("transport", "err", e.message || "failed"); }
    try { await jobs.validator; } catch (e) { result.errors.push("validator: " + (e.message || e)); mark("validator", "err", e.message || "failed"); }

    try {
      const kev = await AGG.loadKev();
      const known = (h.knownSoftware || "").trim();
      if (known) {
        const m = /^([A-Za-z0-9._+-]+)(?:\s+|\/)?([0-9][0-9A-Za-z._+-]*)?/.exec(known);
        if (m) fp.products.push({ product: m[1], version: m[2] || "", via: "operator" });
      }
      result.kevHits = AGG.matchKev(kev, fp.products, known);
      result.osv = [];
      for (const p of fp.products.slice(0, 4)) {
        if (!p.version) continue;
        const q = await AGG.osvQuery(p.product, p.version);
        result.osv.push({ product: p.product, version: p.version, vulns: (q.vulns || []).slice(0, 15), error: q.error || null });
      }
      mark("surface", (result.kevHits.length || result.osv.some((x) => x.vulns && x.vulns.length)) ? "warn" : "ok",
        fp.products.length ? fp.products.map((p) => p.product).join(", ") : "no versioned stack from headers");
    } catch (e) {
      result.errors.push("surface: " + (e.message || e));
      mark("surface", "err", e.message || "failed");
    }

    result.intel = AGG.intelPointers(target.host);
    mark("exposure", "ok", "public intel pointers");

    result.fixes = AGG.buildFixes(result);
    result.finished = new Date().toISOString();
    return result;
  };

  AGG.reportMarkdown = function (r) {
    const L = [];
    L.push("# Aggressive.ai report for " + r.host);
    L.push("");
    L.push("Generated " + r.finished + ".");
    L.push("This is a public-surface posture and intelligence report. It is not a penetration test, not exploit validation, and not a guarantee the host is safe.");
    L.push("");
    if (r.observatory) L.push("- Header grade (MDN HTTP Observatory): " + (r.observatory.grade || "n/a") + " (" + (r.observatory.score ?? "") + ")");
    if (r.ct) L.push("- Certificate Transparency names: " + r.ct.count + " (via " + r.ct.source + ")");
    if (r.dns) {
      L.push("- SPF: " + (r.dns.spf && r.dns.spf.note));
      L.push("- DMARC: " + (r.dns.dmarc && r.dns.dmarc.note));
      L.push("- DKIM selectors seen: " + ((r.dns.dkim || []).map((d) => d.selector).join(", ") || "none of the common selectors"));
      L.push("- CAA: " + ((r.dns.caa || []).join("; ") || "none"));
      L.push("- DNSSEC AD flag: " + !!r.dns.ad);
    }
    if (r.owner) L.push("- Owner TXT verified: " + !!r.owner.verified);
    L.push("");
    L.push("## Prioritised fixes");
    (r.fixes || []).forEach((f, i) => {
      L.push("");
      L.push("### " + (i + 1) + ". [" + f.sev + "] " + f.title);
      L.push(f.why);
      if (f.snippet) { L.push(""); L.push("```"); L.push(f.snippet); L.push("```"); }
    });
    if (r.kevHits && r.kevHits.length) {
      L.push("");
      L.push("## CISA KEV matches");
      r.kevHits.forEach((k) => L.push("- " + k.id + " — " + k.name + " (" + k.vendor + " " + k.product + ")"));
    }
    if (r.intel) {
      L.push("");
      L.push("## Threat intel pointers");
      L.push("- URLhaus: " + r.intel.urlhaus);
      L.push("- ThreatFox: " + r.intel.threatfox);
      L.push("- Have I Been Pwned domain search: " + r.intel.hibp);
      L.push(r.intel.note);
    }
    L.push("");
    L.push("Subdomains from public CT logs are listed for awareness. Do not scan a name you do not operate.");
    return L.join("\n");
  };

  AGG.download = function (filename, text, mime) {
    const blob = new Blob([text], { type: mime || "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  };

  global.AGG = AGG;
})(window);
