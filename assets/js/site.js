/* Aggressive.ai UI. No secrets in this bundle. */
(function () {
  const AGG = window.AGG;
  if (!AGG) return;

  AGG.session = {
    /* Real sessions are httpOnly cookies set by the Build backend. This key is only a UI flag. */
    peek: function () {
      try { return JSON.parse(sessionStorage.getItem("agg.uiSession") || "null"); } catch (e) { return null; }
    },
    isPreview: function () {
      return new URLSearchParams(location.search).get("preview") === "1";
    }
  };

  AGG.counter = async function (el) {
    if (!el) return;
    /* Hide rather than invent a number if no backend is available. */
    const endpoints = [
      AGG.href("api/visits"),
      "/api/visits"
    ];
    for (const url of endpoints) {
      try {
        const r = await fetch(url, { credentials: "include" });
        if (!r.ok) continue;
        const d = await r.json();
        if (d && typeof d.visits === "number" && d.visits >= 0) {
          el.hidden = false;
          el.textContent = "Visitors: " + d.visits;
          return;
        }
      } catch (e) {}
    }
    el.hidden = true;
  };

  function agentEl(id) {
    return document.querySelector('[data-agent="' + id + '"]');
  }
  AGG.setAgent = function (id, state, note) {
    const li = agentEl(id);
    if (!li) return;
    li.classList.remove("run", "ok", "warn", "err");
    if (state) li.classList.add(state);
    const st = li.querySelector(".st");
    if (st) st.textContent = (note || state || "idle").toString().slice(0, 48);
  };

  function el(tag, attrs, kids) {
    const n = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.indexOf("on") === 0 && typeof v === "function") n.addEventListener(k.slice(2), v);
      else if (v === true) n.setAttribute(k, "");
      else if (v !== false && v != null) n.setAttribute(k, v);
    });
    (kids || []).forEach((c) => n.appendChild(typeof c === "string" ? document.createTextNode(c) : c));
    return n;
  }

  function kv(rows) {
    const box = el("div", { class: "kv" });
    rows.forEach(([k, v]) => {
      const row = el("div", {});
      row.appendChild(el("dt", { class: "lbl", text: k }));
      const dd = el("dd", { class: "val" });
      if (v && v.nodeType) dd.appendChild(v);
      else dd.textContent = v == null ? "—" : String(v);
      row.appendChild(dd);
      box.appendChild(row);
    });
    return box;
  }

  function copyBtn(text) {
    return el("button", {
      class: "btn ghost", type: "button", text: "Copy",
      onclick: function () {
        navigator.clipboard.writeText(text).then(() => {
          this.textContent = "Copied";
          const t = this;
          setTimeout(() => { t.textContent = "Copy"; }, 1200);
        });
      }
    });
  }

  AGG.renderReport = function (mount, result) {
    mount.replaceChildren();
    const r = result;
    const tools = el("div", { class: "actions" }, [
      el("button", { class: "btn", type: "button", text: "Download Markdown", onclick: () => {
        AGG.download(r.host + "-aggressive-report.md", AGG.reportMarkdown(r), "text/markdown");
      }}),
      el("button", { class: "btn ghost", type: "button", text: "Download JSON", onclick: () => {
        AGG.download(r.host + "-aggressive-report.json", JSON.stringify(r, null, 2), "application/json");
      }}),
      el("button", { class: "btn ghost", type: "button", text: "Print / Save PDF", onclick: () => window.print() })
    ]);

    const head = el("section", { class: "section bracket" }, [
      el("p", { class: "kicker", text: "Report" }),
      el("h2", { text: r.host }),
      el("p", { class: "meta", text: "Finished " + r.finished + (r.owner && r.owner.verified ? " · owner verified" : " · unverified public scan") }),
      tools
    ]);
    mount.appendChild(head);

    if (r.observatory) {
      const g = r.observatory.grade || "?";
      const tests = r.observatory.tests || {};
      const list = el("div", { class: "kv" });
      Object.keys(tests).sort().forEach((k) => {
        const t = tests[k];
        const row = el("div", {});
        row.appendChild(el("dt", { class: "lbl", text: k }));
        const dd = el("dd", { class: "val" });
        const flag = t.pass === false ? "FAIL" : t.pass === true ? "PASS" : "INFO";
        dd.textContent = flag + " — " + (t.result || t.score_description || "");
        row.appendChild(dd);
        list.appendChild(row);
      });
      const grade = el("div", { class: "grade" + (/[AB]/.test(g) ? "" : " bad"), text: g });
      const sec = el("section", { class: "section bracket" }, [
        el("p", { class: "kicker", text: "03 / Headers" }),
        el("h2", { text: "Security headers" }),
        grade,
        el("p", { class: "meta", text: "Score " + (r.observatory.score ?? "n/a") + ". " + (r.observatory.attribution || "") }),
        list
      ]);
      mount.appendChild(sec);
    }

    if (r.dns) {
      const d = r.dns;
      mount.appendChild(el("section", { class: "section bracket" }, [
        el("p", { class: "kicker", text: "07 / Validator" }),
        el("h2", { text: "DNS and mail posture" }),
        kv([
          ["SPF", d.spf && d.spf.note],
          ["DMARC", d.dmarc && d.dmarc.note],
          ["DKIM", (d.dkim || []).length ? (d.dkim.map((x) => x.selector).join(", ")) : "No common selector answered"],
          ["CAA", (d.caa || []).length ? d.caa.join("; ") : "None"],
          ["DNSSEC AD", d.ad ? "Authenticated" : "Not authenticated"],
          ["MX", (d.mx || []).join("; ") || "None"]
        ])
      ]));
    }

    if (r.ct) {
      const chips = el("div", { class: "subhosts" });
      r.ct.subdomains.slice(0, 80).forEach((s) => {
        chips.appendChild(el("button", {
          type: "button", text: s, title: "Run a public scan of this hostname only if you operate it",
          onclick: function () {
            const input = document.getElementById("target");
            if (input) { input.value = s; input.form && input.form.requestSubmit(); }
          }
        }));
      });
      mount.appendChild(el("section", { class: "section bracket" }, [
        el("p", { class: "kicker", text: "01 / Recon" }),
        el("h2", { text: "Names in Certificate Transparency" }),
        el("p", { class: "meta", text: r.ct.count + " unique names for " + r.ct.root + " from " + r.ct.source + ". This is a public log listing, not a probe of those hosts. Only scan names you operate." }),
        chips,
        r.ct.count > 80 ? el("p", { class: "meta", text: "Showing 80 of " + r.ct.count + "." }) : el("span", {})
      ]));
    }

    if (r.transport) {
      mount.appendChild(el("section", { class: "section bracket" }, [
        el("p", { class: "kicker", text: "02 / Transport" }),
        el("h2", { text: "Certificates in public logs" }),
        el("p", { class: "disclaimer", text: r.transport.note }),
        kv([
          ["Near-expiry in sample", String(r.transport.expiringSoon || 0)],
          ["Live handshake", "Not available from this static page. After owner verification, the signed-in Active suite runs a live TLS check on the server."]
        ])
      ]));
    }

    if (r.fingerprint) {
      const prod = (r.fingerprint.products || []).map((p) => (p.product + (p.version ? " " + p.version : "") + " (" + p.via + ")")).join(", ") || "No product/version in headers";
      const kevBox = el("div", {});
      (r.kevHits || []).forEach((k) => {
        kevBox.appendChild(el("p", { text: k.id + " — " + k.name + " · " + k.vendor + " " + k.product + (k.added ? " · added " + k.added : "") }));
      });
      if (!(r.kevHits || []).length) kevBox.appendChild(el("p", { class: "meta", text: "No CISA KEV product match for the detected names. Version-unknown fingerprints are not treated as confirmed vulns." }));
      mount.appendChild(el("section", { class: "section bracket" }, [
        el("p", { class: "kicker", text: "05 / Surface" }),
        el("h2", { text: "Stack fingerprint and known exploited vulns" }),
        kv([["From headers", prod]]),
        el("h3", { text: "CISA KEV" }),
        kevBox
      ]));
    }

    if (r.intel) {
      const links = el("p", { class: "disclaimer" });
      links.appendChild(document.createTextNode("Public search: "));
      [["URLhaus", r.intel.urlhaus], ["ThreatFox", r.intel.threatfox], ["HIBP domain search", r.intel.hibp]].forEach((pair, i) => {
        if (i) links.appendChild(document.createTextNode(" · "));
        const a = el("a", { href: pair[1], rel: "noopener noreferrer", target: "_blank", text: pair[0] });
        links.appendChild(a);
      });
      mount.appendChild(el("section", { class: "section bracket" }, [
        el("p", { class: "kicker", text: "06 / Exposure" }),
        el("h2", { text: "Threat intel and breach pointers" }),
        el("p", { class: "disclaimer", text: r.intel.note }),
        links
      ]));
    }

    const fixSec = el("section", { class: "section bracket", id: "fixes" }, [
      el("p", { class: "kicker", text: "Fixes" }),
      el("h2", { text: "Prioritised fix list" })
    ]);
    (r.fixes || []).forEach((f) => {
      const block = el("div", { class: "fix" }, [
        el("span", { class: "sev sev-" + f.sev, text: f.sev }),
        el("h3", { text: f.title }),
        el("p", { text: f.why })
      ]);
      if (f.snippet) {
        const pre = el("pre", { class: "snippet" });
        pre.textContent = f.snippet;
        block.appendChild(pre);
        block.appendChild(el("div", { class: "copy-row" }, [copyBtn(f.snippet)]));
      }
      fixSec.appendChild(block);
    });
    if (!(r.fixes || []).length) fixSec.appendChild(el("p", { class: "disclaimer", text: "No automated fixes were generated. A quiet result is not proof the host is safe." }));
    mount.appendChild(fixSec);

    if (r.errors && r.errors.length) {
      mount.appendChild(el("section", { class: "section bracket" }, [
        el("h2", { text: "Errors" }),
        el("p", { class: "disclaimer", text: r.errors.join(" · ") })
      ]));
    }
  };

  AGG.bindScanForm = function () {
    const form = document.getElementById("scan-form");
    if (!form) return;
    const input = document.getElementById("target");
    const err = document.getElementById("scan-error");
    const results = document.getElementById("results");
    const known = document.getElementById("known-software");
    const btn = form.querySelector('button[type="submit"]');

    function setErr(m) {
      if (!err) return;
      err.hidden = !m;
      err.textContent = m || "";
    }

    document.querySelectorAll("[data-fill-target]").forEach((b) => {
      b.addEventListener("click", () => {
        input.value = b.getAttribute("data-fill-target") || "";
        input.focus();
      });
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      setErr("");
      let target;
      try { target = AGG.parseTarget(input.value); }
      catch (ex) { setErr(ex.message || String(ex)); return; }
      if (btn) btn.disabled = true;
      ["recon","transport","headers","session","surface","exposure","validator"].forEach((id) => AGG.setAgent(id, "run", "running"));
      if (results) results.replaceChildren();
      try {
        const r = await AGG.runPassive(target.host, {
          knownSoftware: known ? known.value : "",
          agent: AGG.setAgent
        });
        window.__aggLast = r;
        if (results) AGG.renderReport(results, r);
        results && results.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (ex) {
        setErr(ex.message || String(ex));
        ["recon","transport","headers","session","surface","exposure","validator"].forEach((id) => {
          const li = agentEl(id);
          if (li && li.classList.contains("run")) AGG.setAgent(id, "err", "stopped");
        });
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  };

  AGG.bindOwnerGate = function () {
    const form = document.getElementById("owner-form");
    if (!form) return;
    const input = document.getElementById("target");
    const out = document.getElementById("owner-panel");
    const err = document.getElementById("owner-error");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (err) { err.hidden = true; err.textContent = ""; }
      let target;
      try { target = AGG.parseTarget((input && input.value) || form.dataset.host || ""); }
      catch (ex) { if (err) { err.hidden = false; err.textContent = ex.message; } return; }
      let token = AGG.tokenStore.get(target.host);
      if (!token) {
        token = AGG.makeVerifyToken();
        AGG.tokenStore.set(target.host, token);
      }
      if (out) {
        out.hidden = false;
        const rec = AGG.TXT_PREFIX + token;
        const file = rec;
        out.querySelector("[data-txt]") && (out.querySelector("[data-txt]").textContent = rec);
        out.querySelector("[data-host]") && (out.querySelector("[data-host]").textContent = target.host);
        out.querySelector("[data-file]") && (out.querySelector("[data-file]").textContent = "https://" + target.host + AGG.WELL_KNOWN);
        out.querySelector("[data-file-body]") && (out.querySelector("[data-file-body]").textContent = file);
      }
    });
    const check = document.getElementById("owner-check");
    if (check) {
      check.addEventListener("click", async () => {
        const target = AGG.parseTarget((input && input.value) || "");
        const token = AGG.tokenStore.get(target.host);
        const status = document.getElementById("owner-status");
        if (!token) { if (status) status.textContent = "Issue a proof first."; return; }
        if (status) status.textContent = "Checking TXT…";
        try {
          const ok = await AGG.checkTxtProof(target.host, token);
          if (status) status.textContent = ok
            ? "TXT proof accepted. The well-known file is re-checked on the server before any Active suite run."
            : "TXT proof not found yet. Publish the record, wait for DNS, then check again.";
        } catch (ex) {
          if (status) status.textContent = ex.message || String(ex);
        }
      });
    }
  };

  /* Login: POST to /api/* ; this bundle never holds client secrets or dispatch tokens. */
  AGG.bindLogin = function () {
    const gh = document.getElementById("login-github");
    const magic = document.getElementById("login-magic");
    const msg = document.getElementById("login-msg");
    function explain(extra) {
      if (!msg) return;
      msg.hidden = false;
      msg.textContent = extra || "Sign-in needs the Build backend. GitHub OAuth and email magic links are not completed on this static GitHub Pages demo, and no tokens are stored in the page.";
    }
    if (gh) gh.addEventListener("click", async (e) => {
      e.preventDefault();
      try {
        const r = await fetch("/api/auth/github", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
        if (r.ok) {
          const d = await r.json();
          if (d.redirect) { location.href = d.redirect; return; }
        }
      } catch (err) {}
      explain();
    });
    if (magic) magic.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = (document.getElementById("magic-email") || {}).value || "";
      try {
        const r = await fetch("/api/auth/magic", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email })
        });
        if (r.ok) {
          explain("If that address is accepted, the backend will send a magic link. This Pages demo cannot send mail.");
          return;
        }
      } catch (err) {}
      explain();
    });
  };

  AGG.bindDashboard = function () {
    const root = document.getElementById("dashboard");
    if (!root) return;
    if (document.getElementById("viz-stage") && !AGG.Visualiser) {
      window.addEventListener("agg-viz-ready", () => {}, { once: true });
    }
    const preview = AGG.session.isPreview();
    const session = AGG.session.peek();
    const banner = document.getElementById("dash-banner");
    if (!session && !preview) {
      if (banner) {
        banner.classList.add("warn");
        banner.hidden = false;
        banner.innerHTML = "";
        banner.appendChild(document.createTextNode("Sign in to run the Active suite. This static demo has no auth backend. You can "));
        const a = document.createElement("a");
        a.href = AGG.href("app.html?preview=1");
        a.textContent = "open a labelled UI preview";
        banner.appendChild(a);
        banner.appendChild(document.createTextNode(" or "));
        const b = document.createElement("a");
        b.href = AGG.href("login.html");
        b.textContent = "go to sign in";
        banner.appendChild(b);
        banner.appendChild(document.createTextNode("."));
      }
      document.getElementById("dash-main") && (document.getElementById("dash-main").hidden = true);
      return;
    }
    if (preview && banner) {
      banner.hidden = false;
      banner.classList.add("warn");
      banner.innerHTML = "<strong>UI preview.</strong> You are not signed in. Active scans cannot be dispatched from GitHub Pages. The dispatch token is never shipped in this bundle.";
    }
    const hostInput = document.getElementById("dash-host");
    const issue = document.getElementById("dash-issue");
    const check = document.getElementById("dash-check");
    const proof = document.getElementById("dash-proof");
    const runActive = document.getElementById("dash-active");
    const runPassive = document.getElementById("dash-passive");
    const consent = document.getElementById("dash-consent");
    const status = document.getElementById("dash-status");
    const results = document.getElementById("results");

    function say(m) { if (status) status.textContent = m; }

    if (issue) issue.addEventListener("click", () => {
      try {
        const t = AGG.parseTarget(hostInput.value);
        let token = AGG.tokenStore.get(t.host);
        if (!token) { token = AGG.makeVerifyToken(); AGG.tokenStore.set(t.host, token); }
        proof.hidden = false;
        proof.querySelector("[data-txt]").textContent = AGG.TXT_PREFIX + token;
        proof.querySelector("[data-file]").textContent = "https://" + t.host + AGG.WELL_KNOWN;
        proof.querySelector("[data-file-body]").textContent = AGG.TXT_PREFIX + token;
        say("Publish the TXT record or the well-known file, then re-check. The Active suite re-verifies on the server before every run.");
      } catch (e) { say(e.message || String(e)); }
    });

    if (check) check.addEventListener("click", async () => {
      try {
        const t = AGG.parseTarget(hostInput.value);
        const token = AGG.tokenStore.get(t.host);
        if (!token) { say("Issue a proof first."); return; }
        say("Checking TXT via DNS-over-HTTPS…");
        const ok = await AGG.checkTxtProof(t.host, token);
        say(ok
          ? "TXT proof visible. File checks and the Active suite still need the Build backend or a signed repository_dispatch."
          : "TXT proof not visible yet.");
      } catch (e) { say(e.message || String(e)); }
    });

    if (runPassive) runPassive.addEventListener("click", async () => {
      try {
        const t = AGG.parseTarget(hostInput.value);
        say("Running the public passive scan…");
        const r = await AGG.runPassive(t.host, { agent: AGG.setAgent });
        window.__aggLast = r;
        if (results) AGG.renderReport(results, r);
        say("Passive scan finished.");
      } catch (e) { say(e.message || String(e)); }
    });

    if (runActive) runActive.addEventListener("click", async () => {
      if (!consent || !consent.checked) {
        say("Accept the consent terms before requesting a full scan.");
        return;
      }
      let t;
      try { t = AGG.parseTarget(hostInput.value); }
      catch (e) { say(e.message || String(e)); return; }
      const token = AGG.tokenStore.get(t.host);
      if (!token) { say("Issue and publish a proof first."); return; }
      /* The browser never sees the dispatch secret. It can only call the backend. */
      try {
        const r = await fetch("/api/active/scan", {
          method: "POST",
          credentials: "include",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            domain: t.host,
            token: token,
            consent: true,
            method: "txt"
          })
        });
        if (r.ok) {
          const d = await r.json().catch(() => ({}));
          say(d.message || "Full scan requested. The server will re-verify ownership, apply the rate limit, and dispatch the catalogue workflow.");
          return;
        }
      } catch (e) {}
      
        try {
          if (window.AGG && AGG.Visualiser && document.getElementById("viz-stage") && !window.__aggViz) {
            window.__aggViz = AGG.Visualiser.mount(document.getElementById("viz-stage"));
            window.__aggViz.setTarget((document.getElementById("dash-host") || {}).value || "target");
            window.__aggViz.addTerminal("Waiting for the Build backend to stream job progress.", "in");
          }
        } catch (vizErr) {}

      say("Full-scan dispatch needs the Build backend. This Pages demo will not send a repository_dispatch, and it does not contain a dispatch token.");
    });
  };


  AGG.bindCoveragePage = async function () {
    const cards = document.getElementById("coverage-cards");
    const mount = document.getElementById("coverage-mount");
    if (!cards || !mount) return;
    const note = document.getElementById("coverage-summary-note");
    try {
      const res = await fetch("data/coverage.json", { credentials: "omit" });
      if (!res.ok) throw new Error("coverage.json " + res.status);
      const data = await res.json();
      const frameworks = data.frameworks || [];
      if (note) {
        note.textContent = "Catalogue: " + (data.catalogue_tools || "—") + " tools. Generated " + (data.generated || "") + ". " + (data.note || "");
      }
      cards.replaceChildren();
      frameworks.forEach((fw) => {
        const s = fw.stats || {};
        const art = document.createElement("article");
        art.className = "pillar coverage-card";
        const h = document.createElement("h2");
        h.textContent = fw.name;
        const pct = document.createElement("p");
        pct.className = "pct";
        pct.textContent = (s.pct_of_external != null ? s.pct_of_external : s.pct_of_all) + "%";
        const sub = document.createElement("p");
        sub.className = "kicker";
        sub.textContent = "of externally testable controls (covered + partial)";
        const meta = document.createElement("p");
        meta.className = "meta";
        meta.textContent = "Fully covered " + (s.pct_fully_covered_of_external || 0) + "% of external. Of all official controls in this matrix: " + (s.pct_of_all || 0) + "%. " +
          (s.covered || 0) + " covered, " + (s.partial || 0) + " partial, " + (s.unsafe || 0) + " unsafe, " + (s.not_external || 0) + " not external.";
        if (s.pct_of_official_l1 != null) {
          meta.textContent += " Versus official ASVS L1 (" + fw.official_l1_total + "): " + s.pct_of_official_l1 + "%. Versus official L2 (" + fw.official_l2_total + "): " + s.pct_of_official_l2 + "%.";
        }
        const src = document.createElement("p");
        src.className = "disclaimer";
        if (fw.source) {
          const a = document.createElement("a");
          a.href = fw.source;
          a.textContent = "Official source";
          src.appendChild(a);
        }
        art.appendChild(h);
        art.appendChild(pct);
        art.appendChild(sub);
        art.appendChild(meta);
        if (fw.note) {
          const n = document.createElement("p");
          n.className = "disclaimer";
          n.textContent = fw.note;
          art.appendChild(n);
        }
        art.appendChild(src);
        cards.appendChild(art);
      });
      mount.replaceChildren();
      frameworks.forEach((fw) => {
        const sec = document.createElement("section");
        sec.className = "section-block";
        const h = document.createElement("h2");
        h.id = "fw-" + fw.id;
        h.textContent = fw.name;
        sec.appendChild(h);
        const table = document.createElement("table");
        table.className = "coverage-table";
        const thead = document.createElement("thead");
        const hr = document.createElement("tr");
        ["Control", "Status", "Tools", "Note"].forEach((lab) => {
          const th = document.createElement("th");
          th.textContent = lab;
          hr.appendChild(th);
        });
        thead.appendChild(hr);
        table.appendChild(thead);
        const tb = document.createElement("tbody");
        (fw.controls || []).forEach((c) => {
          const tr = document.createElement("tr");
          const td1 = document.createElement("td");
          const id = document.createElement("strong");
          id.textContent = c.id;
          td1.appendChild(id);
          td1.appendChild(document.createTextNode(" " + (c.name || "")));
          const td2 = document.createElement("td");
          const pill = document.createElement("span");
          const st = c.status || "";
          pill.className = "status-pill status-" + st;
          pill.textContent = st.replace("-", " ");
          td2.appendChild(pill);
          const td3 = document.createElement("td");
          td3.className = "tools";
          td3.textContent = (c.tools || []).join(", ") || "—";
          const td4 = document.createElement("td");
          td4.textContent = c.note || "";
          tr.appendChild(td1); tr.appendChild(td2); tr.appendChild(td3); tr.appendChild(td4);
          tb.appendChild(tr);
        });
        table.appendChild(tb);
        sec.appendChild(table);
        mount.appendChild(sec);
      });
      const cannot = document.getElementById("cannot-list");
      if (cannot) {
        cannot.replaceChildren();
        (data.cannot_do_safely || []).forEach((item) => {
          const li = document.createElement("li");
          const s = document.createElement("strong");
          s.textContent = item.item || "";
          li.appendChild(s);
          li.appendChild(document.createTextNode(" — " + (item.reason || "")));
          cannot.appendChild(li);
        });
      }
      const pentestNote = document.getElementById("coverage-pentest-note");
      if (pentestNote && data.pentest_note) {
        pentestNote.hidden = false;
        pentestNote.textContent = data.pentest_note;
      }
    } catch (err) {
      if (note) note.textContent = "The coverage matrix could not be loaded.";
    }
  };

  AGG.bindToolsPage = async function () {
    const mount = document.getElementById("tools-mount");
    const summary = document.getElementById("tools-summary");
    if (!mount) return;
    try {
      const r = await fetch(AGG.href("data/tools.json"));
      if (!r.ok) throw new Error("Could not load tools.json");
      const data = await r.json();
      const tools = data.tools || [];
      const skipped = data.skipped || [];
      const byCat = {};
      tools.forEach((tool) => {
        const c = tool.category || "other";
        (byCat[c] = byCat[c] || []).push(tool);
      });
      const gated = tools.filter((tool) => tool.gated || tool.requires_authorization || tool.tier === "pentest");
      const gatedIds = new Set(gated.map((tool) => tool.id));
      if (summary) {
        const autoCount = data.automatic_scan_count != null ? data.automatic_scan_count : (tools.length - gated.length);
        const platformCount = data.platform_count != null ? data.platform_count : tools.filter((tool) => tool.auto_execute === false && !gatedIds.has(tool.id)).length;
        summary.textContent = (data.count || tools.length) + " tools catalogued, across " +
          Object.keys(byCat).length + " categories. " +
          autoCount + " run or skip in the automatic full scan. " +
          gated.length + " are gated Advanced Pentest tools and are never auto-executed. " +
          (platformCount ? platformCount + " orchestration, alerting or vulnerability-management platforms are catalogued but not auto-executed. " : "") +
          (skipped.length ? skipped.length + " candidates were not forked (see the skipped list at the bottom). " : "") +
          "This page is informational — there is nothing to select.";
      }
      mount.replaceChildren();
      Object.keys(byCat).sort().forEach((cat) => {
        const sec = document.createElement("section");
        sec.className = "section bracket";
        sec.style.marginTop = "0.75rem";
        const h = document.createElement("h2");
        h.textContent = cat + " (" + byCat[cat].length + ")";
        sec.appendChild(h);
        const tableWrap = document.createElement("div");
        tableWrap.className = "table-wrap";
        const table = document.createElement("table");
        table.className = "compare";
        const thead = document.createElement("thead");
        thead.innerHTML = "<tr><th>Tool</th><th>Licence</th><th>Safe default in the full scan</th></tr>";
        table.appendChild(thead);
        const tb = document.createElement("tbody");
        byCat[cat].forEach((tool) => {
          const tr = document.createElement("tr");
          const td1 = document.createElement("td");
          td1.setAttribute("data-label", "Tool");
          const a = document.createElement("a");
          a.href = tool.upstream || tool.fork || "#";
          a.rel = "noopener noreferrer";
          a.target = "_blank";
          a.textContent = tool.name || tool.id;
          td1.appendChild(a);
          if (gatedIds.has(tool.id)) {
            const pill = document.createElement("span");
            pill.className = "tier-pill";
            pill.textContent = "Pentest only";
            td1.appendChild(pill);
          } else if (tool.auto_execute === false) {
            const pill = document.createElement("span");
            pill.className = "tier-pill";
            pill.textContent = "Not automatic";
            td1.appendChild(pill);
          }
          const td2 = document.createElement("td");
          td2.setAttribute("data-label", "Licence");
          td2.textContent = tool.license || "—";
          const td3 = document.createElement("td");
          td3.setAttribute("data-label", "Safe default in the full scan");
          td3.textContent = tool.safe_defaults || "";
          tr.appendChild(td1); tr.appendChild(td2); tr.appendChild(td3);
          tb.appendChild(tr);
        });
        table.appendChild(tb);
        tableWrap.appendChild(table);
        sec.appendChild(tableWrap);
        mount.appendChild(sec);
      });
      if (skipped.length) {
        const sec = document.createElement("section");
        sec.className = "section bracket";
        sec.style.marginTop = "0.75rem";
        const h = document.createElement("h2");
        h.textContent = "Not forked (" + skipped.length + ")";
        sec.appendChild(h);
        skipped.forEach((s) => {
          const p = document.createElement("p");
          p.className = "disclaimer";
          p.textContent = (s.repo || s.name || "unknown") + " — " + (s.reason || s.skip_reason || "");
          sec.appendChild(p);
        });
        mount.appendChild(sec);
      }
    } catch (e) {
      if (summary) summary.textContent = e.message || String(e);
    }
  };

  
  AGG.bindPentestPage = async function () {
    const body = document.getElementById("pentest-tools-body");
    const summary = document.getElementById("pentest-tools-summary");
    if (!body) return;
    function isGated(tool) {
      return !!(tool.gated || tool.requires_authorization || tool.tier === "pentest");
    }
    try {
      const r = await fetch(AGG.href("data/tools.json"));
      if (!r.ok) throw new Error("Could not load tools.json");
      const data = await r.json();
      const gated = (data.tools || []).filter(isGated);
      if (summary) {
        const autoCount = data.automatic_scan_count != null ? data.automatic_scan_count : ((data.tools || []).length - gated.length);
        summary.textContent = gated.length + " gated tools. They are never queued by the automatic verified-owner scan (" + autoCount + " checks).";
      }
      body.replaceChildren();
      gated.forEach((tool) => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        td1.setAttribute("data-label", "Tool");
        const a = document.createElement("a");
        a.href = tool.upstream || tool.fork || "#";
        a.rel = "noopener noreferrer";
        a.target = "_blank";
        a.textContent = tool.name || tool.id;
        td1.appendChild(a);
        const td2 = document.createElement("td");
        td2.setAttribute("data-label", "Licence");
        td2.textContent = tool.license || "—";
        const td3 = document.createElement("td");
        td3.setAttribute("data-label", "Why it is gated");
        td3.textContent = tool.safe_defaults || "";
        tr.appendChild(td1); tr.appendChild(td2); tr.appendChild(td3);
        body.appendChild(tr);
      });
    } catch (e) {
      if (summary) summary.textContent = e.message || String(e);
    }
  };

  AGG.bindHomePreview = function () {
    const stage = document.getElementById("home-viz");
    if (!stage) return;
    if (!AGG.Visualiser) { window.addEventListener("agg-viz-ready", () => AGG.bindHomePreview(), { once: true }); return; }
    const viz = AGG.Visualiser.mount(stage, { preview: true });
    window.__aggHomeViz = viz;
    viz.setTarget("atlas-health.example");
    viz.setGraph({
      subdomains: ["www", "api", "mail", "staging", "cdn"],
      ports: ["443", "80"],
      services: ["nginx", "cloudflare"]
    });
    viz.setScore(12);
    viz.addTerminal("Preview only — sample animation, not a live scan", "skip");
    const steps = [
      { id: "dnsx", name: "dnsx", input: "A / MX / TXT", output: "records collected", status: "ok" },
      { id: "tlsx", name: "tlsx", input: "TLS handshake", output: "TLS 1.2 · 18 days to expiry", status: "warn", findings: [{ sev: "high", title: "Certificate expires in 18 days" }] },
      { id: "headers", name: "Observatory", input: "security headers", output: "Grade D · CSP missing", status: "warn", findings: [{ sev: "high", title: "No Content-Security-Policy" }] },
      { id: "nuclei", name: "nuclei", input: "passive templates", output: "3 info findings", status: "ok" },
      { id: "kev", name: "KEV", input: "nginx 1.18", output: "product-family match — confirm version", status: "warn", findings: [{ sev: "med", title: "KEV product match — confirm version" }] }
    ];
    const reduced = !!(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches);
    let i = 0;
    function tick() {
      if (i >= steps.length) return;
      const s = steps[i++];
      viz.toolStart(s);
      const later = reduced ? 0 : 700;
      setTimeout(() => { viz.toolOutput(s); viz.toolDone(s); if (i < steps.length) setTimeout(tick, reduced ? 0 : 550); }, later);
    }
    tick();
  };

  document.addEventListener("DOMContentLoaded", () => {
    AGG.counter(document.getElementById("visitors"));
    AGG.bindScanForm();
    AGG.bindOwnerGate();
    AGG.bindLogin();
    AGG.bindDashboard();
    AGG.bindToolsPage();
    AGG.bindCoveragePage();
    AGG.bindPentestPage();
    AGG.bindHomePreview();
    const y = document.getElementById("year");
    if (y) y.textContent = String(new Date().getUTCFullYear());
  });
})();
