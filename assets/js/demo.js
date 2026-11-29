/* Internal demo player. All data is labelled sample data. No dispatch tokens. */
(function () {
  const AGG = window.AGG;
  if (!AGG) return;

  const HOST = "atlas-health.example";
  const GRAPH = {
    subdomains: ["www.atlas-health.example","api.atlas-health.example","mail.atlas-health.example","staging.atlas-health.example","cdn.atlas-health.example","vpn.atlas-health.example","img.atlas-health.example"],
    ports: ["443","80","8080"],
    services: ["nginx","openssh","postfix","cloudflare"]
  };

  const STEPS = [
    { id: "subfinder", name: "subfinder", category: "subdomain", input: "passive sources for atlas-health.example", output: "7 names from public sources", status: "ok",
      findings: [{ sev: "info", title: "7 Certificate-adjacent names listed. Not probed." }] },
    { id: "dnsx", name: "dnsx", category: "dns", input: "A, AAAA, MX, NS, TXT for atlas-health.example", output: "A 203.0.113.10 · MX mail · TXT spf+dmarc", status: "ok" },
    { id: "checkdmarc", name: "checkdmarc", category: "email", input: "SPF / DMARC / DKIM / CAA / DNSSEC", output: "SPF present · DMARC p=none · no CAA", status: "warn",
      findings: [{ sev: "med", title: "DMARC is p=none" }, { sev: "low", title: "No CAA record" }] },
    { id: "tlsx", name: "tlsx", category: "tls", input: "TLS handshake https://atlas-health.example", output: "TLS 1.2 · cert expires in 18 days · issuer Let's Encrypt", status: "warn",
      findings: [{ sev: "high", title: "Certificate expires in 18 days" }] },
    { id: "testssl", name: "testssl.sh", category: "tls", input: "non-destructive cipher and protocol check", output: "TLS 1.0 still offered · HSTS missing on redirect chain", status: "warn",
      findings: [{ sev: "high", title: "TLS 1.0 is still offered" }] },
    { id: "observatory", name: "MDN Observatory", category: "web-dast", input: "GET https://atlas-health.example/", output: "Grade D · CSP missing · HSTS missing", status: "warn",
      findings: [{ sev: "high", title: "No Content-Security-Policy" }, { sev: "high", title: "HSTS not implemented" }] },
    { id: "httpx", name: "httpx", category: "web-dast", input: "headers and tech on the verified host", output: "200 · server nginx 1.18 · x-powered-by Express", status: "ok",
      findings: [{ sev: "info", title: "Fingerprinted nginx 1.18 and Express" }] },
    { id: "nuclei", name: "nuclei", category: "web-dast", input: "passive templates only, verified host", output: "3 info findings, 0 exploit templates loaded", status: "ok",
      findings: [{ sev: "low", title: "security.txt is missing" }] },
    { id: "zap", name: "ZAP baseline", category: "web-dast", input: "time-capped baseline, non-destructive policy", output: "cookie without Secure · X-Frame-Options missing", status: "warn",
      findings: [{ sev: "med", title: "Session cookie missing the Secure flag" }] },
    { id: "katana", name: "katana", category: "crawling", input: "same-origin depth 1, no forms", output: "24 URLs, 6 JS assets", status: "ok" },
    { id: "gau", name: "gau", category: "crawling", input: "passive archive URLs", output: "41 historical paths, none fetched out of scope", status: "ok" },
    { id: "wafw00f", name: "wafw00f", category: "web-dast", input: "WAF fingerprint", output: "Cloudflare detected", status: "ok" },
    { id: "osv", name: "osv-scanner", category: "cve-kev", input: "nginx 1.18 advisory lookup", output: "KEV overlap flagged — confirm version before patching", status: "warn",
      findings: [{ sev: "crit", title: "CISA KEV product match for nginx — confirm the version" }] },
    { id: "trivy", name: "trivy", category: "container-iac", input: "no image or IaC in scope", output: "skipped — no linked repo, image, or IaC", status: "skip", reason: "no IaC or image in scope" },
    { id: "prowler", name: "prowler", category: "cloud", input: "no cloud role", output: "skipped — no verified-owner cloud credentials", status: "skip", reason: "no cloud role" },
    { id: "kube-bench", name: "kube-bench", category: "cloud", input: "no kubeconfig", output: "skipped — no Kubernetes context", status: "skip", reason: "no k8s" },
    { id: "cmseek", name: "CMSeeK", category: "cms", input: "CMS fingerprint", output: "skipped — no WordPress, Joomla or Drupal fingerprint", status: "skip", reason: "no CMS" },
    { id: "sqlmap", name: "sqlmap", category: "web-dast", input: "not executed", output: "skipped — gated Advanced Pentest tool, never auto-executed", status: "skip", reason: "requires signed authorization" },
    { id: "gitleaks", name: "gitleaks", category: "secrets", input: "public JS and HTML already fetched", output: "1 suspected token pattern in /static/app.js (demo data)", status: "warn",
      findings: [{ sev: "high", title: "Likely API key pattern in a public JavaScript file" }] },
    { id: "naabu", name: "naabu", category: "network-port", input: "verified host ports 80,443,8080,8443", output: "80 and 443 open · 8080 filtered", status: "ok" }
  ];

  function sleep(ms, reduced) {
    if (reduced) return Promise.resolve();
    return new Promise((r) => setTimeout(r, ms));
  }

  async function play(viz, opts) {
    const reduced = !!(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches);
    const act = (opts && opts.act) || "play";
    const more = (window.__aggDemoTools || []).slice(0, 90);
    const queue = STEPS.concat(more);
    viz.setTarget(HOST);
    viz.setGraph(GRAPH);
    viz.setScore(8);
    viz.addTerminal("DEMO DATA — not a live scan of a real host", "skip");
    if (act === "finish") {
      queue.forEach((s) => { viz.ensureLane(s.id, s.name); viz.toolDone(s); });
      viz.setScore(58);
      viz.finish();
      renderDemoReport();
      return;
    }
    const midStop = act === "running" ? 8 : queue.length;
    for (let i = 0; i < midStop; i++) {
      const s = queue[i];
      viz.toolStart(s);
      await sleep(act === "running" ? 30 : (reduced ? 0 : 180), reduced);
      viz.toolOutput(s);
      await sleep(act === "running" ? 20 : (reduced ? 0 : 160), reduced);
      viz.toolDone(s);
    }
    if (act === "running") {
      viz.addTerminal("demo frozen mid-scan for preview", "in");
      return;
    }
    await sleep(reduced ? 0 : 400);
    viz.setScore(58);
    viz.finish();
    renderDemoReport();
  }

  function renderDemoReport() {
    const mount = document.getElementById("results");
    if (!mount || !AGG.renderReport) return;
    const findings = [
      { sev: "crit", title: "CISA KEV product match for nginx — confirm the version", why: "A Known Exploited Vulnerability is listed against this product family. Confirm the version before you change anything.", snippet: "" },
      { sev: "high", title: "Certificate expires in 18 days", why: "Browsers will fail the host when the certificate lapses. Renew now and turn on automated renewal.", snippet: "certbot renew --dry-run" },
      { sev: "high", title: "TLS 1.0 is still offered", why: "Old protocols are deprecated and weaken the handshake.", snippet: "ssl_protocols TLSv1.2 TLSv1.3;" },
      { sev: "high", title: "No Content-Security-Policy", why: "A CSP reduces the impact of injected script.", snippet: "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'" },
      { sev: "high", title: "Likely API key pattern in a public JavaScript file", why: "Rotate the credential and stop shipping secrets in front-end assets.", snippet: "" },
      { sev: "med", title: "DMARC is p=none", why: "p=none only monitors. Raise to quarantine once reports look clean.", snippet: "v=DMARC1; p=quarantine; rua=mailto:dmarc@atlas-health.example" }
    ];
    AGG.renderReport(mount, {
      host: HOST,
      finished: new Date().toISOString(),
      owner: { verified: true },
      observatory: { grade: "D", score: 30, attribution: "DEMO DATA — sample Observatory-style grade.", tests: {
        "content-security-policy": { pass: false, result: "csp-not-implemented" },
        "strict-transport-security": { pass: false, result: "hsts-not-implemented" }
      }},
      dns: { spf: { note: "SPF present." }, dmarc: { note: "DMARC p=none." }, dkim: [{ selector: "google" }], caa: [], ad: false, mx: ["10 mail.atlas-health.example"] },
      ct: { root: HOST, source: "demo", count: 7, subdomains: GRAPH.subdomains },
      transport: { note: "DEMO DATA. Sample TLS inventory, not a live handshake.", expiringSoon: 1 },
      fingerprint: { products: [{ product: "nginx", version: "1.18", via: "Server" }] },
      kevHits: [{ id: "CVE-DEMO-0001", name: "Demo KEV match (not a real CVE id)", vendor: "nginx", product: "nginx", added: "2026-01-01" }],
      intel: { urlhaus: "#", threatfox: "#", hibp: "#", note: "DEMO DATA. Intel pointers are placeholders." },
      fixes: findings,
      errors: []
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const stage = document.getElementById("viz-stage");
    if (!stage) return;
    const params = new URLSearchParams(location.search);
    if ((params.get("mode") || "scan") === "pentest") return;
    if (!window.AGG || !AGG.Visualiser) {
      await new Promise((res) => window.addEventListener("agg-viz-ready", res, { once: true }));
    }
    const act = params.get("act") || "play";
    const viz = AGG.Visualiser.mount(stage, { demo: true });
    window.__aggViz = viz;
    /* Expand the lane list with catalogue names so “every tool” appears, quickly skipped in demo. */
    try {
      const r = await fetch("../data/tools.json");
      if (r.ok) {
        const data = await r.json();
        const used = new Set(STEPS.map((s) => s.id));
        window.__aggDemoTools = (data.tools || []).filter((t) => !used.has(t.id)).map((t) => ({
          id: t.id,
          name: t.name,
          category: t.category,
          input: t.safe_defaults,
          output: t.execution && t.execution.indexOf("skip") === 0 ? "skipped in this demo context" : "demo sample complete",
          status: t.execution && t.execution.indexOf("skip") === 0 ? "skip" : "ok",
          reason: t.execution && t.execution.indexOf("skip") === 0 ? "does not apply or no safe mode in this demo host" : ""
        }));
      }
    } catch (e) {}
    const start = document.getElementById("demo-start");
    async function runFlow() {
      document.getElementById("demo-login") && (document.getElementById("demo-login").hidden = true);
      document.getElementById("demo-proof") && (document.getElementById("demo-proof").hidden = false);
      await sleep(params.get("act") ? 0 : 600);
      const st = document.getElementById("demo-proof-state");
      if (st) st.textContent = "TXT proof accepted (demo). Ownership would be re-checked on the server before every real full scan.";
      await play(viz, { act: act });
    }
    if (act === "running" || act === "finish" || params.get("auto") === "1") runFlow();
    if (start) start.addEventListener("click", () => runFlow());
  });
})();
