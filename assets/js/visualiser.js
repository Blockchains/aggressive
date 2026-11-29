/* Aggressive.ai live scan visualiser. No secrets. Graceful 2D fallback. */
(function (global) {
  const AGG = (global.AGG = global.AGG || {});
  const reduce = !!(global.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches);
  const mobile = Math.min(screen.width, document.documentElement.clientWidth || 800) < 720;

  function el(tag, attrs, kids) {
    const n = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (v != null) n.setAttribute(k, v);
    });
    (kids || []).forEach((c) => n.appendChild(typeof c === "string" ? document.createTextNode(c) : c));
    return n;
  }

  function Visualiser(stage, opts) {
    this.opts = opts || {};
    this.stage = stage;
    this.score = 0;
    this.target = "target";
    this.tools = {};
    this.nodes = [];
    this.running = false;
    this._raf = 0;
    this._t0 = performance.now();
    this._flares = [];
    this._finished = false;
    this._build();
    this._initGfx();
    this._loop = this._loop.bind(this);
    this._raf = requestAnimationFrame(this._loop);
  }

  Visualiser.prototype._build = function () {
    const s = this.stage;
    s.classList.add("viz-shell", "bracket");
    s.replaceChildren();
    const layout = el("div", { class: "viz-layout" });
    this.canvasWrap = el("div", { class: "viz-stage", "aria-hidden": "true" });
    this.canvas = el("canvas");
    this.canvasWrap.appendChild(this.canvas);
    this.finishEl = el("div", { class: "finish-flare" }, [
      el("div", {}, [
        el("p", { class: "eyebrow", text: "Scan complete" }),
        el("h2", { class: "glow", text: "Report ready." })
      ])
    ]);
    this.canvasWrap.appendChild(this.finishEl);
    layout.appendChild(this.canvasWrap);

    const hud = el("div", { class: "viz-hud" });
    this.scoreEl = el("div", { class: "score-num", text: "00" });
    this.scoreLabel = el("div", { class: "score-label", text: "Risk" });
    hud.appendChild(el("div", { class: "score-wrap" }, [
      this.scoreEl,
      el("div", {}, [
        this.scoreLabel,
        el("p", { class: "meta", text: "Live merge of every tool that applies" })
      ])
    ]));
    this.toolName = el("p", { class: "kicker", text: "Idle" });
    this.ioIn = el("div", { class: "io-box" }, [el("p", { class: "kicker", text: "Input" }), el("p", { "data-io": "in", text: "—" })]);
    this.ioOut = el("div", { class: "io-box" }, [el("p", { class: "kicker", text: "Output" }), el("p", { "data-io": "out", text: "—" })]);
    hud.appendChild(this.toolName);
    hud.appendChild(el("div", { class: "io-grid" }, [this.ioIn, this.ioOut]));
    this.lanesEl = el("div", { class: "lanes viz-lanes" });
    hud.appendChild(this.lanesEl);
    this.term = el("div", { class: "viz-term", "aria-live": "polite" });
    hud.appendChild(this.term);
    layout.appendChild(hud);
    s.appendChild(layout);
    this._onResize = this._resize.bind(this);
    addEventListener("resize", this._onResize, { passive: true });
  };

  Visualiser.prototype._resize = function () {
    const r = this.canvasWrap.getBoundingClientRect();
    const dpr = mobile ? 1 : Math.min(1.5, devicePixelRatio || 1);
    this.w = Math.max(1, r.width);
    this.h = Math.max(1, r.height);
    this.canvas.width = Math.floor(this.w * dpr);
    this.canvas.height = Math.floor(this.h * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (this._threeRenderer) {
      this._threeRenderer.setPixelRatio(dpr);
      this._threeRenderer.setSize(this.w, this.h, false);
    }
  };

  Visualiser.prototype._initGfx = function () {
    this.ctx = this.canvas.getContext("2d");
    this.use3d = false;
    this._resize();
    const THREE = global.THREE;
    if (THREE && !mobile && !reduce) {
      try {
        const renderer = new THREE.WebGLRenderer({ canvas: this.canvas, antialias: !mobile, alpha: true, powerPreference: "high-performance" });
        renderer.setClearColor(0x05060a, 1);
        const scene = new THREE.Scene();
        const camera = new THREE.PerspectiveCamera(42, this.w / Math.max(1, this.h), 0.1, 80);
        camera.position.set(0, 0.35, 6.2);
        scene.add(new THREE.AmbientLight(0x9af6ff, 0.35));
        const key = new THREE.PointLight(0xfcee0a, 1.4, 20);
        key.position.set(3, 3, 4);
        scene.add(key);
        const globe = new THREE.Mesh(
          new THREE.IcosahedronGeometry(1.15, 2),
          new THREE.MeshBasicMaterial({ color: 0x9af6ff, wireframe: true, transparent: true, opacity: 0.55 })
        );
        scene.add(globe);
        const core = new THREE.Mesh(
          new THREE.SphereGeometry(0.22, 16, 16),
          new THREE.MeshBasicMaterial({ color: 0xfcee0a })
        );
        scene.add(core);
        const rings = [];
        const cats = 8;
        for (let i = 0; i < cats; i++) {
          const t = new THREE.Mesh(
            new THREE.TorusGeometry(1.45 + i * 0.22, 0.012, 8, 80),
            new THREE.MeshBasicMaterial({ color: i % 2 ? 0x9af6ff : 0xfcee0a, transparent: true, opacity: 0.35 })
          );
          t.rotation.x = Math.PI / 2.4 + i * 0.08;
          t.rotation.y = i * 0.2;
          scene.add(t);
          rings.push(t);
        }
        const nodeGroup = new THREE.Group();
        scene.add(nodeGroup);
        this._three = { THREE, renderer, scene, camera, globe, core, rings, nodeGroup, nodeMeshes: [] };
        this._threeRenderer = renderer;
        this.use3d = true;
        this._resize();
      } catch (e) {
        this.use3d = false;
      }
    }
  };

  Visualiser.prototype.setTarget = function (host) {
    this.target = host || "target";
    this.addTerminal("target " + this.target, "in");
  };

  Visualiser.prototype.setGraph = function (graph) {
    const g = graph || {};
    const subs = (g.subdomains || []).slice(0, mobile ? 24 : 80);
    const ports = (g.ports || []).slice(0, 12);
    const services = (g.services || []).slice(0, 16);
    this.nodes = [];
    let i = 0;
    function push(kind, label) {
      const a = (i * 2.399) % (Math.PI * 2);
      const r = 1.7 + (i % 5) * 0.28;
      this.nodes.push({ kind, label, a, r, pulse: 0, sev: null });
      i++;
    }
    push.call(this, "core", this.target);
    subs.forEach((s) => push.call(this, "sub", s));
    ports.forEach((p) => push.call(this, "port", String(p)));
    services.forEach((s) => push.call(this, "svc", s));
    if (this.use3d) this._sync3dNodes();
  };

  Visualiser.prototype._sync3dNodes = function () {
    const T = this._three;
    if (!T) return;
    T.nodeMeshes.forEach((m) => T.nodeGroup.remove(m));
    T.nodeMeshes = [];
    const geo = new T.THREE.SphereGeometry(0.045, 8, 8);
    this.nodes.forEach((n, i) => {
      if (n.kind === "core") return;
      const mat = new T.THREE.MeshBasicMaterial({ color: n.kind === "sub" ? 0x9af6ff : n.kind === "port" ? 0xfcee0a : 0xd4e2b8 });
      const m = new T.THREE.Mesh(geo, mat);
      const phi = n.a;
      const th = 0.4 + (i % 7) * 0.18;
      m.position.set(Math.cos(phi) * n.r, Math.sin(th) * 0.7, Math.sin(phi) * n.r);
      T.nodeGroup.add(m);
      T.nodeMeshes.push(m);
      n._mesh = m;
    });
  };

  Visualiser.prototype.ensureLane = function (id, name) {
    if (this.tools[id]) return this.tools[id];
    const lane = el("span", { class: "lane", text: name || id });
    this.lanesEl.appendChild(lane);
    this.tools[id] = { id, name: name || id, state: "idle", lane };
    return this.tools[id];
  };

  Visualiser.prototype.toolStart = function (t) {
    const rec = this.ensureLane(t.id, t.name);
    rec.state = "run";
    rec.lane.className = "lane run";
    this.toolName.textContent = (t.name || t.id) + (t.category ? " · " + t.category : "");
    this.ioIn.querySelector("[data-io]").textContent = t.input || "—";
    this.ioOut.querySelector("[data-io]").textContent = "running…";
    this.addTerminal("> " + (t.name || t.id) + "  " + (t.input || ""), "in");
  };

  Visualiser.prototype.toolOutput = function (t) {
    if (t.output) {
      this.ioOut.querySelector("[data-io]").textContent = t.output;
      this.addTerminal(t.output, "out");
    }
    if (t.finding) this._finding(t.finding);
  };

  Visualiser.prototype.toolDone = function (t) {
    const rec = this.ensureLane(t.id, t.name);
    rec.state = t.status || "ok";
    rec.lane.className = "lane " + (t.status === "skip" ? "skip" : t.status === "warn" || t.status === "err" ? "warn" : "ok");
    if (t.output) this.ioOut.querySelector("[data-io]").textContent = t.output;
    (t.findings || []).forEach((f) => this._finding(f));
    this.addTerminal((t.status === "skip" ? "skip " : "done ") + (t.name || t.id) + (t.reason ? " — " + t.reason : ""), t.status === "skip" ? "skip" : "ok");
  };

  Visualiser.prototype._finding = function (f) {
    const sev = (f.sev || f.severity || "info").toLowerCase();
    this.addTerminal("[" + sev + "] " + (f.title || f.message || "finding"), "find-" + sev);
    this._flares.push({ t: performance.now(), sev, a: Math.random() * Math.PI * 2 });
    if (this.nodes.length) {
      const n = this.nodes[1 + Math.floor(Math.random() * Math.max(1, this.nodes.length - 1))];
      n.pulse = 1;
      n.sev = sev;
    }
    const bump = ({ crit: 12, high: 8, med: 4, low: 2, info: 1 })[sev] || 1;
    this.setScore(Math.min(99, this.score + bump));
  };

  Visualiser.prototype.setScore = function (n) {
    this.score = Math.max(0, Math.min(99, n));
    const s = String(Math.round(this.score)).padStart(2, "0");
    this.scoreEl.textContent = s;
    this.scoreEl.classList.toggle("hot", this.score >= 40);
    this.scoreLabel.textContent = this.score >= 70 ? "Critical risk" : this.score >= 40 ? "Elevated risk" : "Risk";
  };

  Visualiser.prototype.addTerminal = function (line, kind) {
    const row = el("div", { class: kind || "", text: line });
    this.term.appendChild(row);
    while (this.term.childNodes.length > 80) this.term.removeChild(this.term.firstChild);
    this.term.scrollTop = this.term.scrollHeight;
  };

  Visualiser.prototype.finish = function () {
    this._finished = true;
    this.toolName.textContent = "Complete";
    this.finishEl.classList.add("show");
    this.addTerminal("full scan merged — report ready", "ok");
  };

  Visualiser.prototype._loop = function (now) {
    this._raf = requestAnimationFrame(this._loop);
    const t = (now - this._t0) / 1000;
    if (this.use3d) this._draw3d(t, now);
    else this._draw2d(t, now);
  };

  Visualiser.prototype._draw3d = function (t, now) {
    const T = this._three;
    if (!reduce) {
      T.globe.rotation.y = t * 0.12;
      T.core.rotation.y = t * 0.4;
      T.rings.forEach((r, i) => { r.rotation.z = t * (0.08 + i * 0.01); });
      T.nodeGroup.rotation.y = t * 0.07;
    }
    const running = Object.keys(this.tools).some((k) => this.tools[k].state === "run");
    T.rings.forEach((r, i) => { r.material.opacity = running ? 0.35 + 0.35 * Math.abs(Math.sin(t * 3 + i)) : 0.28; });
    T.camera.position.x = reduce ? 0 : Math.sin(t * 0.15) * 0.45;
    T.camera.lookAt(0, 0, 0);
    T.renderer.render(T.scene, T.camera);
    /* HUD flares remain 2d-free; 3d is the globe */
  };

  Visualiser.prototype._draw2d = function (t, now) {
    const ctx = this.ctx, w = this.w, h = this.h;
    ctx.clearRect(0, 0, w, h);
    const cx = w * 0.5, cy = h * 0.5;
    const maxR = Math.min(w, h) * 0.42;
    ctx.strokeStyle = "rgba(252,238,10,0.12)";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 6; i++) {
      ctx.beginPath();
      ctx.arc(cx, cy, maxR * (0.25 + i * 0.12), 0, Math.PI * 2);
      ctx.stroke();
    }
    const rot = reduce ? 0 : t * 0.15;
    /* lanes as arcs */
    let li = 0;
    Object.keys(this.tools).forEach((id) => {
      const tool = this.tools[id];
      const a0 = rot + li * 0.4;
      ctx.strokeStyle = tool.state === "run" ? "#fcee0a" : tool.state === "warn" ? "#ff4d3a" : "rgba(154,246,255,0.35)";
      ctx.lineWidth = tool.state === "run" ? 3 : 1.2;
      ctx.beginPath();
      ctx.arc(cx, cy, maxR * (0.55 + (li % 5) * 0.07), a0, a0 + 0.9);
      ctx.stroke();
      li++;
    });
    /* core */
    ctx.fillStyle = "#fcee0a";
    ctx.shadowColor = "#fcee0a";
    ctx.shadowBlur = reduce ? 0 : 16;
    ctx.beginPath();
    ctx.arc(cx, cy, 7, 0, Math.PI * 2);
    ctx.fill();
    ctx.shadowBlur = 0;
    ctx.fillStyle = "#d4e2b8";
    ctx.font = "11px 'Share Tech Mono', monospace";
    ctx.textAlign = "center";
    ctx.fillText(this.target, cx, cy + 22);
    this.nodes.forEach((n, i) => {
      if (n.kind === "core") return;
      const a = n.a + rot * 0.6;
      const rr = maxR * (0.38 + (n.r - 1.7) * 0.18);
      const x = cx + Math.cos(a) * rr;
      const y = cy + Math.sin(a) * rr * 0.72;
      n.pulse *= 0.92;
      const sevCol = n.sev === "crit" || n.sev === "high" ? "#ff4d3a" : n.sev === "med" ? "#fcee0a" : "#9af6ff";
      ctx.fillStyle = sevCol;
      ctx.beginPath();
      ctx.arc(x, y, 2.4 + n.pulse * 5, 0, Math.PI * 2);
      ctx.fill();
      if (!mobile && i < 28) {
        ctx.strokeStyle = "rgba(154,246,255,0.18)";
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(x, y);
        ctx.stroke();
      }
    });
    this._flares = this._flares.filter((f) => now - f.t < 700);
    this._flares.forEach((f) => {
      const p = (now - f.t) / 700;
      ctx.strokeStyle = (f.sev === "crit" || f.sev === "high") ? "rgba(255,77,58," + (1 - p) + ")" : "rgba(252,238,10," + (1 - p) + ")";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(cx, cy, maxR * (0.2 + p * 0.7), 0, Math.PI * 2);
      ctx.stroke();
    });
  };

  Visualiser.prototype.destroy = function () {
    cancelAnimationFrame(this._raf);
    removeEventListener("resize", this._onResize);
    if (this._threeRenderer) {
      this._threeRenderer.dispose();
    }
  };

  AGG.Visualiser = {
    mount: function (stage, opts) { return new Visualiser(stage, opts || {}); }
  };
})(window);
