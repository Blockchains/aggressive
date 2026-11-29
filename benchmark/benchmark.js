(function () {
  const STATUS_LABEL = { yes: "Yes", partial: "Partial", no: "No", unknown: "Unknown" };

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, text) {
    const n = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (v === null || v === false || v === undefined) return;
        if (k === "class") n.className = v;
        else n.setAttribute(k, v);
      });
    }
    if (text != null) n.textContent = text;
    return n;
  }

  function pill(status) {
    const s = el("i", { class: "st st-" + status }, STATUS_LABEL[status] || status);
    return s;
  }

  function renderDetail(product, cap, cell) {
    const box = $("bench-detail");
    box.hidden = false;
    box.replaceChildren();
    const h = el("h2", null, product.name + " — " + cap.name);
    const statusP = el("p");
    statusP.append(pill(cell.status), document.createTextNode("  " + (cap.description || "")));
    const note = el("p", null, cell.note || "");
    box.append(h, statusP, note);
    const sources = cell.sources || product.sources || [];
    if (sources.length) {
      const ul = el("ul");
      sources.forEach((href) => {
        const li = el("li");
        if (/^https?:/.test(href)) {
          const a = el("a", { href: href, rel: "noopener noreferrer" }, href);
          li.append(a);
        } else {
          const a = el("a", { href: "../" + href }, href);
          li.append(a);
        }
        ul.append(li);
      });
      box.append(ul);
    }
  }

  function renderTable(data) {
    const caps = data.capabilities;
    const products = [
      Object.assign({ isOurs: true, sources: ["data/tools.json", "data/coverage.json", "docs/pentest-authorization.md"] }, data.aggressive_ai),
    ].concat(data.competitors);

    const table = $("bench-table");
    const thead = table.querySelector("thead");
    const tbody = table.querySelector("tbody");
    thead.replaceChildren();
    tbody.replaceChildren();

    const hr = el("tr");
    hr.append(el("th", { class: "cap", scope: "col" }, "Capability"));
    products.forEach((p) => {
      const th = el("th", { class: "product" + (p.isOurs ? " ours" : ""), scope: "col" }, p.short_name || p.name);
      if (p.url) {
        th.title = p.name + (p.kind ? " · " + p.kind : "");
      }
      hr.append(th);
    });
    thead.append(hr);

    caps.forEach((cap) => {
      const tr = el("tr");
      const capCell = el("th", { class: "cap", scope: "row" }, cap.name);
      capCell.title = cap.description || "";
      tr.append(capCell);
      products.forEach((p) => {
        const cell = (p.capabilities || {})[cap.id];
        const td = el("td", { class: p.isOurs ? "ours" : "" });
        if (!cell) {
          td.append(pill("unknown"));
          tr.append(td);
          return;
        }
        const btn = el("button", {
          class: "cell",
          type: "button",
          "aria-label": (p.short_name || p.name) + ", " + cap.name + ": " + (STATUS_LABEL[cell.status] || cell.status),
        });
        btn.append(pill(cell.status));
        btn.addEventListener("click", () => renderDetail(p, cap, cell));
        td.append(btn);
        tr.append(td);
      });
      tbody.append(tr);
    });

    $("bench-scroll").hidden = false;
  }

  function renderMethod(data) {
    const m = data.methodology || {};
    $("method-summary").textContent = m.summary || "";
    const ul = $("method-limits");
    ul.replaceChildren();
    (m.limitations || []).forEach((line) => ul.append(el("li", null, line)));

    const src = $("source-list");
    src.replaceChildren();
    (data.competitors || []).forEach((p) => {
      (p.sources || []).forEach((href) => {
        const li = el("li");
        li.append(el("strong", null, p.short_name + ": "), el("a", { href: href, rel: "noopener noreferrer" }, href));
        src.append(li);
      });
    });
  }

  function renderObservations(data) {
    const obs = data.observations;
    if (!obs) return;
    const box = $("observations");
    box.hidden = false;
    box.replaceChildren();
    const blocks = [
      ["Where the open-source catalogue is broader", obs.where_catalogue_is_broader],
      ["Where other platforms still lead", obs.where_competitors_lead],
    ];
    blocks.forEach(([title, items]) => {
      const art = el("article");
      art.append(el("h2", null, title));
      const ul = el("ul");
      (items || []).forEach((t) => ul.append(el("li", null, t)));
      art.append(ul);
      box.append(art);
    });
  }

  function renderCatalogue(snapshot, liveTools, liveCoverage) {
    const note = $("catalogue-note");
    const counts = $("catalogue-counts");
    const cat = (snapshot && snapshot.catalogue) || {};
    let total = cat.total;
    let automatic = cat.automatic_scan;
    let gated = cat.pentest_gated;
    let extra = "";

    if (liveTools && typeof liveTools.count === "number") {
      total = liveTools.count;
      automatic = liveTools.automatic_scan_count;
      gated = liveTools.pentest_gated_count;
      if (liveTools.count !== cat.total) {
        extra = " The live catalogue count differs from the matrix snapshot of " + cat.total + " tools dated " + (cat.generated || snapshot.generated) + ".";
      }
    }

    const covDate = liveCoverage && liveCoverage.generated;
    note.textContent =
      "Aggressive.ai cells use the existing catalogue: " +
      total +
      " tools, of which " +
      automatic +
      " run in the automatic verified-owner full scan and " +
      gated +
      " are gated behind a signed Advanced Pentest engagement." +
      extra +
      (covDate ? " Coverage matrix generated " + covDate + "." : "");

    counts.hidden = false;
    counts.replaceChildren();
    const cats = (snapshot && snapshot.category_tool_counts) || {};
    Object.keys(cats).forEach((k) => {
      counts.append(el("span", null, k + " " + cats[k]));
    });
  }

  async function main() {
    let data;
    try {
      const res = await fetch("competitors.json", { credentials: "same-origin" });
      if (!res.ok) throw new Error("Could not load competitors.json (" + res.status + ").");
      data = await res.json();
    } catch (err) {
      const box = $("bench-error");
      box.hidden = false;
      box.textContent = err.message || String(err);
      $("catalogue-note").textContent = "The comparison data failed to load.";
      return;
    }

    renderTable(data);
    renderMethod(data);
    renderObservations(data.aggressive_ai ? data : data);

    let liveTools = null;
    let liveCoverage = null;
    try {
      const [tRes, cRes] = await Promise.all([
        fetch("../data/tools.json", { credentials: "same-origin" }),
        fetch("../data/coverage.json", { credentials: "same-origin" }),
      ]);
      if (tRes.ok) liveTools = await tRes.json();
      if (cRes.ok) liveCoverage = await cRes.json();
    } catch (_) {
      /* snapshot counts still apply */
    }
    renderCatalogue(data.aggressive_ai, liveTools, liveCoverage);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", main);
  else main();
})();
