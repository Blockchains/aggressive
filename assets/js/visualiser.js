/* Aggressive.ai cinematic WebGL visualiser. Three.js + bloom / grain / CA / vignette. */
import * as THREE from "three";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { ShaderPass } from "three/addons/postprocessing/ShaderPass.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { CSS2DRenderer, CSS2DObject } from "three/addons/renderers/CSS2DRenderer.js";

const ACCENT = 0xfcee0a;
const CYAN = 0x9af6ff;
const CORAL = 0xff6b57;
const BG = 0x05060a;

const FXShader = {
  uniforms: {
    tDiffuse: { value: null },
    time: { value: 0 },
    grain: { value: 0.07 },
    scan: { value: 0.05 },
    chroma: { value: 0.0016 },
    vignette: { value: 0.5 },
    alert: { value: 0 }
  },
  vertexShader: "varying vec2 vUv;void main(){vUv=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0);}",
  fragmentShader: `
    uniform sampler2D tDiffuse; uniform float time,grain,scan,chroma,vignette,alert;
    varying vec2 vUv;
    float rand(vec2 p){ return fract(sin(dot(p, vec2(12.9898,78.233))) * 43758.5453); }
    void main(){
      vec2 uv = vUv;
      float ca = chroma * (1.0 + alert);
      vec4 c = vec4(
        texture2D(tDiffuse, uv + vec2(ca, 0.0)).r,
        texture2D(tDiffuse, uv).g,
        texture2D(tDiffuse, uv - vec2(ca, 0.0)).b,
        1.0
      );
      c.rgb += (rand(uv * vec2(1.9, 2.4) + time) - 0.5) * grain;
      c.rgb += sin((uv.y + time * 0.08) * 980.0) * scan;
      float v = smoothstep(0.92, 0.18, length(uv - 0.5));
      c.rgb *= mix(1.0 - vignette, 1.0, v);
      c.rgb = mix(c.rgb, vec3(0.85, 0.08, 0.06) * (c.r + c.g), alert * 0.5);
      gl_FragColor = c;
    }`
};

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

function preferReduced() {
  return !!(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches);
}

class Visualiser {
  constructor(stage, opts) {
    this.opts = opts || {};
    this.stage = stage;
    this.score = 0;
    this.displayScore = 0;
    this.target = "target";
    this.tools = {};
    this.nodes = [];
    this.edges = [];
    this._flares = [];
    this._bursts = [];
    this._shake = 0;
    this._alert = 0;
    this._finished = false;
    this._finale = 0;
    this._t0 = performance.now();
    this._scanStart = 0;
    this.counts = { hosts: 0, ports: 0, findings: 0 };
    this.displayCounts = { hosts: 0, ports: 0, findings: 0 };
    this._termQueue = [];
    this._termShown = "";
    this._quality = 1;
    this._slow = 0;
    this._dragging = false;
    this.reduce = preferReduced();
    this.narrow = () => (this.stage.getBoundingClientRect().width || window.innerWidth) <= 480;
    this._build();
    const ok = this._initGfx();
    this._loop = this._loop.bind(this);
    if (this.reduce) {
      this.stage.classList.add("viz-reduced");
      if (ok) this._renderFrame(0, this._t0);
      this._showPoster();
    } else {
      this._raf = requestAnimationFrame(this._loop);
    }
  }

  _build() {
    const s = this.stage;
    s.classList.add("viz-shell");
    s.replaceChildren();
    const layout = el("div", { class: "viz-layout" });
    this.canvasWrap = el("div", { class: "viz-stage" });
    this.canvas = el("canvas");
    this.canvas.setAttribute("aria-hidden", "true");
    this.canvasWrap.appendChild(this.canvas);
    this.labelLayer = el("div", { class: "viz-label-layer" });
    this.canvasWrap.appendChild(this.labelLayer);
    this.finishEl = el("div", { class: "finish-flare" }, [
      el("div", {}, [
        el("p", { class: "eyebrow", text: "Scan complete" }),
        el("h2", { class: "glow", text: "Report ready." })
      ])
    ]);
    this.canvasWrap.appendChild(this.finishEl);
    if (this.opts.demo || this.opts.preview) {
      this.canvasWrap.appendChild(el("p", { class: "viz-demo-chip", text: this.opts.preview ? "Preview · sample animation" : "Demo data only" }));
    }
    layout.appendChild(this.canvasWrap);

    const hud = el("div", { class: "viz-hud" });
    const top = el("div", { class: "viz-hud-top" });
    this.dialWrap = el("div", { class: "risk-dial" });
    this.dialWrap.innerHTML = '<svg viewBox="0 0 100 100" aria-hidden="true"><circle class="dial-track" cx="50" cy="50" r="40"/><circle class="dial-arc" cx="50" cy="50" r="40" pathLength="100"/></svg>';
    this.scoreEl = el("div", { class: "score-num", text: "00" });
    this.scoreLabel = el("div", { class: "score-label", text: "Risk" });
    this.dialWrap.appendChild(this.scoreEl);
    top.appendChild(this.dialWrap);
    const meta = el("div", { class: "viz-meta" });
    this.timerEl = el("div", { class: "viz-timer", text: "00:00" });
    this.countersEl = el("div", { class: "viz-counters" });
    this.countersEl.innerHTML = '<span data-k="hosts">0 hosts</span><span data-k="ports">0 ports</span><span data-k="findings">0 findings</span>';
    this.toolName = el("p", { class: "kicker viz-phase", text: "Idle" });
    meta.appendChild(this.timerEl);
    meta.appendChild(this.countersEl);
    meta.appendChild(this.toolName);
    top.appendChild(meta);
    hud.appendChild(top);

    this.ioIn = el("div", { class: "io-box" }, [el("p", { class: "kicker", text: "Input" }), el("p", { "data-io": "in", text: "—" })]);
    this.ioOut = el("div", { class: "io-box" }, [el("p", { class: "kicker", text: "Output" }), el("p", { "data-io": "out", text: "—" })]);
    hud.appendChild(el("div", { class: "io-grid" }, [this.ioIn, this.ioOut]));
    this.lanesEl = el("div", { class: "lanes viz-lanes" });
    hud.appendChild(this.lanesEl);
    this.term = el("div", { class: "viz-term", "aria-live": "polite" });
    hud.appendChild(this.term);
    layout.appendChild(hud);
    s.appendChild(layout);
    if (this.opts.quietHud) s.classList.add("viz-quiet-hud");
    this._onResize = this._resize.bind(this);
    addEventListener("resize", this._onResize, { passive: true });
    this._ro = new ResizeObserver(() => this._resize());
    this._ro.observe(this.canvasWrap);
  }

  _showPoster() {
    this.canvasWrap.classList.add("is-poster");
    const poster = el("div", { class: "viz-poster" }, [
      el("p", { class: "kicker", text: this.target }),
      el("p", { class: "disclaimer", text: "Static preview. Motion is reduced by your system settings." })
    ]);
    this.canvasWrap.appendChild(poster);
  }

  _resize() {
    const box = this.canvasWrap.getBoundingClientRect();
    const raw = box.width || box.height || 320;
    // Always render a square framebuffer so the globe is never squashed.
    const side = Math.max(160, Math.round(raw));
    const cap = this._quality < 1 || side <= 480 ? 1 : Math.min(1.5, devicePixelRatio || 1);
    this.w = side;
    this.h = side;
    this.dpr = cap;
    if (this.renderer) {
      this.renderer.setPixelRatio(this.dpr);
      this.renderer.setSize(this.w, this.h, false);
      if (this.composer) this.composer.setSize(this.w, this.h);
      if (this.labelRenderer) this.labelRenderer.setSize(this.w, this.h);
      this.camera.aspect = 1;
      this.camera.updateProjectionMatrix();
      if (this.bloom) this.bloom.resolution.set(this.w, this.h);
    }
  }

  _initGfx() {
    try {
      const renderer = new THREE.WebGLRenderer({
        canvas: this.canvas,
        antialias: this._quality >= 1 && this.canvasWrap.clientWidth > 480,
        alpha: false,
        powerPreference: "high-performance"
      });
      renderer.setClearColor(BG, 1);
      renderer.outputColorSpace = THREE.SRGBColorSpace;
      renderer.toneMapping = THREE.ACESFilmicToneMapping;
      renderer.toneMappingExposure = 1.18;
      const scene = new THREE.Scene();
      scene.fog = new THREE.FogExp2(BG, 0.045);
      const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 80);
      camera.position.set(0, 1.15, 7.2);
      const controls = new OrbitControls(camera, renderer.domElement);
      controls.enableDamping = true;
      controls.dampingFactor = 0.06;
      controls.enablePan = false;
      controls.minDistance = 3.6;
      controls.maxDistance = 14;
      controls.autoRotate = !this.reduce;
      controls.autoRotateSpeed = 0.45;
      controls.touches = { ONE: THREE.TOUCH.ROTATE, TWO: THREE.TOUCH.DOLLY_PAN };
      controls.addEventListener("start", () => { this._dragging = true; });
      controls.addEventListener("end", () => { this._dragging = false; });

      scene.add(new THREE.AmbientLight(CYAN, 0.22));
      const key = new THREE.PointLight(ACCENT, 2.2, 24);
      key.position.set(2.2, 2.4, 3.2);
      scene.add(key);
      const fill = new THREE.PointLight(CYAN, 1.1, 20);
      fill.position.set(-3, -1, 2);
      scene.add(fill);
      this._coreLight = key;

      const root = new THREE.Group();
      scene.add(root);

      const core = new THREE.Mesh(
        new THREE.SphereGeometry(0.28, 32, 32),
        new THREE.MeshBasicMaterial({ color: ACCENT, transparent: true, opacity: 0.95 })
      );
      const coreGlow = new THREE.Mesh(
        new THREE.SphereGeometry(0.48, 24, 24),
        new THREE.MeshBasicMaterial({ color: ACCENT, transparent: true, opacity: 0.18, blending: THREE.AdditiveBlending, depthWrite: false })
      );
      root.add(core, coreGlow);

      const shield = new THREE.Mesh(
        new THREE.IcosahedronGeometry(1.35, 1),
        new THREE.MeshBasicMaterial({ color: CYAN, wireframe: true, transparent: true, opacity: 0.55 })
      );
      const hex = new THREE.Mesh(
        new THREE.DodecahedronGeometry(1.52, 0),
        new THREE.MeshBasicMaterial({ color: ACCENT, wireframe: true, transparent: true, opacity: 0.18 })
      );
      root.add(shield, hex);

      const beamGeom = new THREE.CircleGeometry(6.5, 64, 0, Math.PI * 0.18);
      const beamMat = new THREE.MeshBasicMaterial({
        color: ACCENT, transparent: true, opacity: 0.14,
        side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false
      });
      const beam = new THREE.Mesh(beamGeom, beamMat);
      beam.rotation.x = -Math.PI / 2;
      root.add(beam);

      const rings = [];
      for (let i = 0; i < 6; i++) {
        const r = new THREE.Mesh(
          new THREE.TorusGeometry(2.05 + i * 0.38, 0.012, 6, 96),
          new THREE.MeshBasicMaterial({ color: i % 2 ? CYAN : ACCENT, transparent: true, opacity: 0.22 })
        );
        r.rotation.x = Math.PI / 2.15 + i * 0.07;
        root.add(r);
        rings.push(r);
      }

      const starCount = this.narrow() ? 900 : 2200;
      const starPos = new Float32Array(starCount * 3);
      for (let i = 0; i < starCount; i++) {
        const r = 16 + Math.random() * 28;
        const th = Math.random() * Math.PI * 2;
        const ph = Math.acos(2 * Math.random() - 1);
        starPos[i * 3] = r * Math.sin(ph) * Math.cos(th);
        starPos[i * 3 + 1] = r * Math.cos(ph);
        starPos[i * 3 + 2] = r * Math.sin(ph) * Math.sin(th);
      }
      const stars = new THREE.Points(
        new THREE.BufferGeometry().setAttribute("position", new THREE.BufferAttribute(starPos, 3)),
        new THREE.PointsMaterial({ color: 0xc5d4de, size: 0.035, sizeAttenuation: true, transparent: true, opacity: 0.85 })
      );
      scene.add(stars);

      const rainCount = this.narrow() ? 280 : 700;
      const rainPos = new Float32Array(rainCount * 3);
      for (let i = 0; i < rainCount; i++) {
        rainPos[i * 3] = (Math.random() - 0.5) * 22;
        rainPos[i * 3 + 1] = (Math.random() - 0.5) * 16;
        rainPos[i * 3 + 2] = (Math.random() - 0.5) * 22;
      }
      const rain = new THREE.Points(
        new THREE.BufferGeometry().setAttribute("position", new THREE.BufferAttribute(rainPos, 3)),
        new THREE.PointsMaterial({ color: CYAN, size: 0.03, transparent: true, opacity: 0.35, blending: THREE.AdditiveBlending, depthWrite: false })
      );
      scene.add(rain);

      const nodeGroup = new THREE.Group();
      root.add(nodeGroup);
      const trailGeom = new THREE.BufferGeometry();
      trailGeom.setAttribute("position", new THREE.BufferAttribute(new Float32Array(3 * 240), 3));
      const trails = new THREE.Points(
        trailGeom,
        new THREE.PointsMaterial({ color: ACCENT, size: 0.045, transparent: true, opacity: 0.9, blending: THREE.AdditiveBlending, depthWrite: false })
      );
      root.add(trails);

      const burstGeom = new THREE.BufferGeometry();
      burstGeom.setAttribute("position", new THREE.BufferAttribute(new Float32Array(3 * 400), 3));
      const bursts = new THREE.Points(
        burstGeom,
        new THREE.PointsMaterial({ color: CORAL, size: 0.06, transparent: true, opacity: 0.85, blending: THREE.AdditiveBlending, depthWrite: false })
      );
      root.add(bursts);

      const shockwaves = [];

      const composer = new EffectComposer(renderer);
      composer.addPass(new RenderPass(scene, camera));
      const bloom = new UnrealBloomPass(new THREE.Vector2(512, 512), 1.15, 0.7, 0.12);
      composer.addPass(bloom);
      const fx = new ShaderPass(FXShader);
      composer.addPass(fx);
      composer.addPass(new OutputPass());

      const labelRenderer = new CSS2DRenderer();
      labelRenderer.domElement.className = "viz-css2d";
      this.canvasWrap.appendChild(labelRenderer.domElement);

      this.renderer = renderer;
      this.scene = scene;
      this.camera = camera;
      this.controls = controls;
      this.composer = composer;
      this.bloom = bloom;
      this.fx = fx;
      this.labelRenderer = labelRenderer;
      this.root = root;
      this.core = core;
      this.coreGlow = coreGlow;
      this.shield = shield;
      this.hex = hex;
      this.beam = beam;
      this.rings = rings;
      this.stars = stars;
      this.rain = rain;
      this.rainPos = rainPos;
      this.nodeGroup = nodeGroup;
      this.trails = trails;
      this.burstsMesh = bursts;
      this.shockwaves = shockwaves;
      this._lineGroup = new THREE.Group();
      root.add(this._lineGroup);
      this._resize();
      return true;
    } catch (err) {
      console.warn("WebGL visualiser fell back:", err);
      this._initFallback2d();
      return false;
    }
  }

  _initFallback2d() {
    this.fallback2d = true;
    this.ctx = this.canvas.getContext("2d");
    this._resize = () => {
      const box = this.canvasWrap.getBoundingClientRect();
      const dpr = 1;
      this.w = Math.max(1, box.width);
      this.h = Math.max(1, box.height);
      this.canvas.width = Math.floor(this.w * dpr);
      this.canvas.height = Math.floor(this.h * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    this._resize();
  }

  setTarget(host) {
    this.target = host || "target";
    this.addTerminal("target " + this.target, "in");
    this._setCoreLabel();
  }

  _setCoreLabel() {
    if (!this.labelRenderer) return;
    if (this._coreLabel) this.core.remove(this._coreLabel);
    const div = el("div", { class: "viz-label viz-label-core", text: this.target });
    const obj = new CSS2DObject(div);
    obj.position.set(0, 0.7, 0);
    this.core.add(obj);
    this._coreLabel = obj;
  }

  setGraph(graph) {
    const g = graph || {};
    const mobile = this.narrow();
    const subs = (g.subdomains || []).slice(0, mobile ? 16 : 36);
    const ports = (g.ports || []).slice(0, mobile ? 6 : 12);
    const services = (g.services || []).slice(0, mobile ? 6 : 12);
    this.counts.hosts = Math.max(this.counts.hosts, 1 + subs.length);
    this.counts.ports = Math.max(this.counts.ports, ports.length);
    this.nodes = [];
    const kinds = [];
    kinds.push({ kind: "core", label: this.target });
    subs.forEach((s) => kinds.push({ kind: "sub", label: s }));
    ports.forEach((p) => kinds.push({ kind: "port", label: String(p) }));
    services.forEach((s) => kinds.push({ kind: "svc", label: s }));
    const golden = Math.PI * (3 - Math.sqrt(5));
    kinds.forEach((k, i) => {
      const y = 1 - (i / Math.max(1, kinds.length - 1)) * 2;
      const r = Math.sqrt(Math.max(0, 1 - y * y));
      const th = i * golden;
      const radius = k.kind === "core" ? 0 : 2.35 + (i % 5) * 0.22;
      this.nodes.push({
        kind: k.kind, label: k.label,
        dest: new THREE.Vector3(Math.cos(th) * r * radius, y * radius * 0.55, Math.sin(th) * r * radius),
        pos: new THREE.Vector3(0, 0, 0),
        fly: 0, pulse: 0, sev: null, mesh: null, labelObj: null, div: null
      });
    });
    this.edges = [];
    for (let i = 1; i < this.nodes.length; i++) {
      this.edges.push({ a: 0, b: i, t: Math.random() });
      if (i < this.nodes.length - 1 && i % 3 === 0) this.edges.push({ a: i, b: i + 1, t: Math.random() });
    }
    this._sync3dNodes();
  }

  _sync3dNodes() {
    if (!this.nodeGroup) return;
    while (this.nodeGroup.children.length) this.nodeGroup.remove(this.nodeGroup.children[0]);
    while (this._lineGroup.children.length) this._lineGroup.remove(this._lineGroup.children[0]);
    const geo = new THREE.SphereGeometry(0.055, 12, 12);
    this.nodes.forEach((n) => {
      if (n.kind === "core") return;
      const color = n.kind === "sub" ? CYAN : n.kind === "port" ? ACCENT : 0xd4e2b8;
      const mesh = new THREE.Mesh(geo, new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.95 }));
      this.nodeGroup.add(mesh);
      n.mesh = mesh;
      const rank = this.nodes.filter((x) => x.kind !== "core").indexOf(n);
      const show = rank < 8;
      if (!show) mesh.material.opacity = 0.35;
      if (show) {
        const div = el("div", { class: "viz-label", text: n.label });
        const obj = new CSS2DObject(div);
        mesh.add(obj);
        n.labelObj = obj;
        n.div = div;
      }
    });
    const pts = [];
    this.edges.forEach((e) => {
      pts.push(0, 0, 0, 0, 0, 0);
    });
    const lg = new THREE.BufferGeometry();
    lg.setAttribute("position", new THREE.BufferAttribute(new Float32Array(Math.max(6, pts.length)), 3));
    this._edgeLine = new THREE.LineSegments(
      lg,
      new THREE.LineBasicMaterial({ color: CYAN, transparent: true, opacity: 0.28 })
    );
    this._lineGroup.add(this._edgeLine);
  }

  ensureLane(id, name) {
    if (this.tools[id]) return this.tools[id];
    const lane = el("span", { class: "lane" });
    const label = el("span", { class: "lane-name", text: name || id });
    const spark = el("canvas", { class: "lane-spark", width: "48", height: "14" });
    spark.width = 48; spark.height = 14;
    lane.appendChild(label);
    lane.appendChild(spark);
    this.lanesEl.appendChild(lane);
    this.tools[id] = { id, name: name || id, state: "idle", lane, spark, activity: new Array(24).fill(0) };
    return this.tools[id];
  }

  toolStart(t) {
    if (!this._scanStart) this._scanStart = performance.now();
    const rec = this.ensureLane(t.id, t.name);
    rec.state = "run";
    rec.lane.className = "lane run";
    rec.activity.push(1);
    this.toolName.textContent = (t.name || t.id) + (t.category ? " · " + t.category : "");
    this.ioIn.querySelector("[data-io]").textContent = t.input || "—";
    this.ioOut.querySelector("[data-io]").textContent = "running…";
    this.addTerminal("> " + (t.name || t.id) + "  " + (t.input || ""), "in");
    this._beamBoost = 1;
    const idx = Object.keys(this.tools).length % (this.rings ? this.rings.length : 1);
    this._hotRing = idx;
  }

  toolOutput(t) {
    if (t.output) {
      this.ioOut.querySelector("[data-io]").textContent = t.output;
      this.addTerminal(t.output, "out");
    }
    if (t.finding) this._finding(t.finding);
  }

  toolDone(t) {
    const rec = this.ensureLane(t.id, t.name);
    rec.state = t.status || "ok";
    rec.lane.className = "lane " + (t.status === "skip" ? "skip" : t.status === "warn" || t.status === "err" ? "warn" : "ok");
    rec.activity.push(t.status === "run" || t.status === "warn" ? 1 : 0.4);
    if (t.output) this.ioOut.querySelector("[data-io]").textContent = t.output;
    (t.findings || []).forEach((f) => this._finding(f));
    this.addTerminal((t.status === "skip" ? "skip " : "done ") + (t.name || t.id) + (t.reason ? " — " + t.reason : ""), t.status === "skip" ? "skip" : "ok");
  }

  _finding(f) {
    const sev = (f.sev || f.severity || "info").toLowerCase();
    this.addTerminal("[" + sev + "] " + (f.title || f.message || "finding"), "find-" + sev);
    this.counts.findings += 1;
    const bump = ({ crit: 12, high: 8, med: 4, low: 2, info: 1 })[sev] || 1;
    this.setScore(Math.min(99, this.score + bump));
    const origin = this.nodes[1 + Math.floor(Math.random() * Math.max(1, this.nodes.length - 1))] || this.nodes[0];
    if (origin) origin.pulse = 1;
    if (origin) origin.sev = sev;
    this._spawnBurst(origin ? origin.pos : new THREE.Vector3(), sev);
    if (sev === "crit" || sev === "high") {
      if (sev === "crit") {
        this._alert = 1;
        this._shake = this.reduce ? 0 : 1;
      }
    }
  }

  _spawnBurst(origin, sev) {
    if (!this.scene) return;
    const n = this.narrow() ? 18 : 36;
    const col = (sev === "crit" || sev === "high") ? CORAL : (sev === "med" ? ACCENT : CYAN);
    this._bursts.push({ o: origin.clone ? origin.clone() : new THREE.Vector3(), t: 0, n, col, sev });
    if (this.shockwaves) {
      const ring = new THREE.Mesh(
        new THREE.RingGeometry(0.12, 0.18, 48),
        new THREE.MeshBasicMaterial({ color: col, transparent: true, opacity: 0.85, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false })
      );
      ring.position.copy(origin);
      ring.lookAt(0, 0, 0);
      this.root.add(ring);
      this.shockwaves.push({ mesh: ring, t: 0 });
    }
  }

  setScore(n) {
    this.score = Math.max(0, Math.min(99, n));
    this.scoreLabel.textContent = this.score >= 70 ? "Critical risk" : this.score >= 40 ? "Elevated risk" : "Risk";
    this.scoreEl.classList.toggle("hot", this.score >= 40);
  }

  addTerminal(line, kind) {
    this._termQueue.push({ line: String(line), kind: kind || "", shown: this.reduce ? String(line).length : 0 });
    if (this.reduce) this._flushTerm();
  }

  _flushTerm() {
    while (this.term.childNodes.length > 60) this.term.removeChild(this.term.firstChild);
    this._termQueue.forEach((q) => {
      if (q.el) return;
      q.el = el("div", { class: q.kind });
      this.term.appendChild(q.el);
    });
    this._termQueue.forEach((q) => {
      const slice = q.line.slice(0, q.shown);
      if (q.el && q.el.textContent !== slice) q.el.textContent = slice;
    });
    this.term.scrollTop = this.term.scrollHeight;
  }

  finish() {
    this._finished = true;
    this._finale = 0.001;
    this.toolName.textContent = "Complete";
    this.addTerminal("full scan merged — report ready", "ok");
  }

  _loop(now) {
    this._raf = requestAnimationFrame(this._loop);
    const dt = Math.min(0.05, (now - (this._last || now)) / 1000);
    this._last = now;
    if (dt > 0.022) this._slow++;
    else this._slow = Math.max(0, this._slow - 1);
    if (this._slow > 45 && this._quality > 0) {
      this._quality = 0;
      if (this.bloom) this.bloom.strength = 0.35;
      if (this.fx) {
        this.fx.uniforms.grain.value = 0.03;
        this.fx.uniforms.scan.value = 0.02;
      }
    }
    this._renderFrame((now - this._t0) / 1000, now, dt);
  }

  _renderFrame(t, now, dt) {
    dt = dt || 0.016;
    this._updateHud(t, dt);
    if (this.fallback2d) return this._draw2d(t);
    if (!this.composer) return;

    const pulse = 1 + Math.sin(t * 3.2) * 0.08;
    this.core.scale.setScalar(pulse);
    this.coreGlow.scale.setScalar(1 + Math.sin(t * 2.4) * 0.12);
    this._coreLight.intensity = 1.8 + Math.sin(t * 3.2) * 0.5;
    this.shield.rotation.y = t * 0.18;
    this.hex.rotation.y = -t * 0.12;
    this.hex.rotation.x = t * 0.05;
    this.beam.rotation.z = t * 1.6;
    this.beam.material.opacity = 0.1 + (this._beamBoost || 0) * 0.22;
    this._beamBoost = Math.max(0, (this._beamBoost || 0) - dt * 0.7);
    this.rings.forEach((r, i) => {
      r.rotation.z = t * (0.05 + i * 0.015);
      const hot = this._hotRing === i;
      r.material.opacity = hot ? 0.55 + Math.abs(Math.sin(t * 6)) * 0.4 : 0.18;
    });
    this.stars.rotation.y = t * 0.01;

    const rp = this.rainPos;
    if (rp && this._quality >= 1) {
      for (let i = 1; i < rp.length; i += 3) {
        rp[i] -= dt * 1.8;
        if (rp[i] < -8) rp[i] = 8;
      }
      this.rain.geometry.attributes.position.needsUpdate = true;
    }

    this.nodes.forEach((n) => {
      if (n.kind === "core") return;
      n.fly = Math.min(1, n.fly + dt * 1.4);
      const k = 1 - Math.pow(1 - n.fly, 3);
      const collapse = this._finale > 0 ? Math.min(1, this._finale) : 0;
      n.pos.lerpVectors(new THREE.Vector3(0, 0, 0), n.dest, k * (1 - collapse));
      if (n.mesh) {
        n.mesh.position.copy(n.pos);
        const s = 1 + n.pulse * 1.6;
        n.mesh.scale.setScalar(s);
        if (n.sev === "crit" || n.sev === "high") n.mesh.material.color.setHex(CORAL);
      }
      n.pulse *= Math.pow(0.12, dt * 4);
    });

    if (this._edgeLine) {
      const arr = this._edgeLine.geometry.attributes.position.array;
      let p = 0;
      this.edges.forEach((e) => {
        const a = this.nodes[e.a] ? this.nodes[e.a].pos : new THREE.Vector3();
        const b = this.nodes[e.b] ? this.nodes[e.b].pos : new THREE.Vector3();
        arr[p++] = a.x; arr[p++] = a.y; arr[p++] = a.z;
        arr[p++] = b.x; arr[p++] = b.y; arr[p++] = b.z;
      });
      this._edgeLine.geometry.attributes.position.needsUpdate = true;
    }
    if (this.trails) {
      const arr = this.trails.geometry.attributes.position.array;
      arr.fill(0);
      let p = 0;
      this.edges.forEach((e) => {
        e.t = (e.t + dt * 0.35) % 1;
        const a = this.nodes[e.a] ? this.nodes[e.a].pos : new THREE.Vector3();
        const b = this.nodes[e.b] ? this.nodes[e.b].pos : new THREE.Vector3();
        for (let k = 0; k < 3 && p < arr.length - 3; k++) {
          const u = (e.t + k * 0.22) % 1;
          arr[p++] = a.x + (b.x - a.x) * u;
          arr[p++] = a.y + (b.y - a.y) * u;
          arr[p++] = a.z + (b.z - a.z) * u;
        }
      });
      this.trails.geometry.attributes.position.needsUpdate = true;
    }

    const bpos = this.burstsMesh.geometry.attributes.position.array;
    bpos.fill(0);
    let bp = 0;
    this._bursts = this._bursts.filter((b) => b.t < 1);
    this._bursts.forEach((b) => {
      b.t += dt * 1.3;
      for (let i = 0; i < b.n && bp < bpos.length - 3; i++) {
        const a = i * 2.4;
        const r = b.t * 1.4;
        bpos[bp++] = b.o.x + Math.cos(a) * r;
        bpos[bp++] = b.o.y + Math.sin(a * 1.3) * r;
        bpos[bp++] = b.o.z + Math.sin(a) * r;
      }
    });
    this.burstsMesh.geometry.attributes.position.needsUpdate = true;

    this.shockwaves = (this.shockwaves || []).filter((s) => {
      s.t += dt * 1.5;
      const sc = 1 + s.t * 8;
      s.mesh.scale.set(sc, sc, sc);
      s.mesh.material.opacity = Math.max(0, 0.85 - s.t);
      if (s.t >= 1) {
        this.root.remove(s.mesh);
        s.mesh.geometry.dispose();
        return false;
      }
      return true;
    });

    this._alert = Math.max(0, this._alert - dt * 0.8);
    this._shake = Math.max(0, this._shake - dt * 2.2);
    if (this._finale > 0) {
      this._finale += dt * 0.55;
      if (this._finale > 1 && !this.finishEl.classList.contains("show")) this.finishEl.classList.add("show");
    }

    if (this.fx) {
      this.fx.uniforms.time.value = t;
      this.fx.uniforms.alert.value = this._alert;
    }
    const ox = this.camera.position.x, oy = this.camera.position.y, oz = this.camera.position.z;
    if (this._shake > 0) {
      this.camera.position.x += (Math.random() - 0.5) * 0.12 * this._shake;
      this.camera.position.y += (Math.random() - 0.5) * 0.08 * this._shake;
    }
    if (!this._dragging && !this.reduce) {
      const dolly = Math.sin(t * 0.18) * 0.15;
      this.controls.minDistance = 3.6;
      this.camera.position.multiplyScalar(1 + dolly * 0.002);
    }
    this.controls.update();
    this._solveLabels();
    if (this._quality < 1) this.renderer.render(this.scene, this.camera);
    else this.composer.render();
    this.labelRenderer.render(this.scene, this.camera);
    if (this._shake > 0) this.camera.position.set(ox, oy, oz);
  }

  _solveLabels() {
    const host = this.canvasWrap.getBoundingClientRect();
    const cx = host.left + host.width / 2;
    const cy = host.top + host.height / 2;
    const radius = Math.min(host.width, host.height) * 0.42;
    // Core stays on the globe. At most eight other labels are fanned onto a ring.
    if (this._coreLabel && this._coreLabel.element) {
      this._coreLabel.element.style.transform = "translate(-50%, -130%)";
      this._coreLabel.element.style.opacity = "1";
    }
    const labeled = this.nodes.filter((n) => n.div && n.kind !== "core").slice(0, 8);
    const items = labeled.map((n) => {
      const r = n.div.getBoundingClientRect();
      return { n, d: n.div, x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height };
    });
    // Sort by angle around the core and enforce a minimum gap so names never stack.
    items.forEach((it) => {
      it.ang = Math.atan2(it.y - cy, it.x - cx);
    });
    items.sort((a, b) => a.ang - b.ang);
    const minGap = (Math.PI * 2) / Math.max(8, items.length);
    for (let pass = 0; pass < 6; pass++) {
      for (let i = 0; i < items.length; i++) {
        const a = items[i];
        const b = items[(i + 1) % items.length];
        let gap = b.ang - a.ang;
        if (gap <= 0) gap += Math.PI * 2;
        if (gap < minGap) {
          const push = (minGap - gap) / 2;
          a.ang -= push;
          b.ang += push;
        }
      }
    }
    items.forEach((it) => {
      const x = cx + Math.cos(it.ang) * radius;
      const y = cy + Math.sin(it.ang) * radius;
      const ox = x - it.x;
      const oy = y - it.y;
      it.d.style.transform = "translate(calc(-50% + " + ox.toFixed(1) + "px), calc(-50% + " + oy.toFixed(1) + "px))";
      it.d.style.opacity = "1";
      it.d.classList.remove("is-faded");
    });
    // Any leftover labelled nodes (should be none) fade out of the way.
    this.nodes.forEach((n) => {
      if (n.div && !labeled.includes(n)) {
        n.div.classList.add("is-faded");
        n.div.style.opacity = "0.22";
      }
    });
  }

  _updateHud(t, dt) {
    this.displayScore += (this.score - this.displayScore) * Math.min(1, dt * 5);
    const s = String(Math.round(this.displayScore)).padStart(2, "0");
    this.scoreEl.textContent = s;
    const arc = this.dialWrap.querySelector(".dial-arc");
    if (arc) arc.style.strokeDashoffset = String(100 - Math.round(this.displayScore));
    ["hosts", "ports", "findings"].forEach((k) => {
      this.displayCounts[k] += (this.counts[k] - this.displayCounts[k]) * Math.min(1, dt * 6);
      const n = Math.round(this.displayCounts[k]);
      const eln = this.countersEl.querySelector('[data-k="' + k + '"]');
      if (eln) eln.textContent = n + " " + k;
    });
    const start = this._scanStart || this._t0;
    const sec = Math.max(0, Math.floor((performance.now() - start) / 1000));
    this.timerEl.textContent = String(Math.floor(sec / 60)).padStart(2, "0") + ":" + String(sec % 60).padStart(2, "0");
    if (!this.reduce) {
      this._termQueue.forEach((q) => {
        if (q.shown < q.line.length) q.shown = Math.min(q.line.length, q.shown + (q.kind === "in" ? 2 : 3));
      });
    }
    this._flushTerm();
    Object.values(this.tools).forEach((tool) => {
      if (tool.activity.length > 24) tool.activity = tool.activity.slice(-24);
      if (tool.state === "run") tool.activity.push(1);
      else tool.activity.push(Math.max(0, (tool.activity[tool.activity.length - 1] || 0) * 0.86));
      const ctx = tool.spark.getContext("2d");
      const w = tool.spark.width, h = tool.spark.height;
      ctx.clearRect(0, 0, w, h);
      ctx.strokeStyle = tool.state === "warn" ? "#ff6b57" : "#fcee0a";
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      tool.activity.forEach((v, i) => {
        const x = (i / 23) * w;
        const y = h - 2 - v * (h - 4);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();
    });
  }

  _draw2d(t) {
    const ctx = this.ctx, w = this.w, h = this.h;
    if (!ctx) return;
    ctx.fillStyle = "#05060a";
    ctx.fillRect(0, 0, w, h);
    const side = Math.min(w, h);
    const cx = w * 0.5, cy = h * 0.5;
    const maxR = side * 0.38;
    ctx.strokeStyle = "rgba(154,246,255,0.2)";
    for (let i = 1; i <= 5; i++) {
      ctx.beginPath();
      ctx.arc(cx, cy, maxR * (0.35 + i * 0.14), 0, Math.PI * 2);
      ctx.stroke();
    }
    ctx.fillStyle = "#fcee0a";
    ctx.beginPath();
    ctx.arc(cx, cy, 8 + Math.sin(t * 3) * 1.5, 0, Math.PI * 2);
    ctx.fill();
    this.nodes.forEach((n) => {
      if (n.kind === "core") return;
      const k = n.fly || 1;
      const x = cx + (n.dest.x / 4) * maxR * k;
      const y = cy + (n.dest.y / 4) * maxR * k;
      ctx.fillStyle = n.kind === "sub" ? "#9af6ff" : "#fcee0a";
      ctx.beginPath();
      ctx.arc(x, y, 3, 0, Math.PI * 2);
      ctx.fill();
    });
  }

  setPhase(text) {
    if (this.toolName) this.toolName.textContent = text || "Idle";
  }

  setFinishCopy(eyebrow, title) {
    const eye = this.finishEl && this.finishEl.querySelector(".eyebrow");
    const h2 = this.finishEl && this.finishEl.querySelector("h2");
    if (eye && eyebrow != null) eye.textContent = eyebrow;
    if (h2 && title != null) h2.textContent = title;
  }

  setQuietHud(on) {
    this.opts.quietHud = !!on;
    if (this.stage) this.stage.classList.toggle("viz-quiet-hud", !!on);
  }

  beginSession() {
    if (!this._scanStart) this._scanStart = performance.now();
  }

  nudge(label) {
    this.beginSession();
    this.setPhase(label || "Active");
    this._beamBoost = 1;
    this._nudgeCount = (this._nudgeCount || 0) + 1;
    const n = this.rings ? this.rings.length : 1;
    this._hotRing = this._nudgeCount % Math.max(1, n);
  }

  pulseFinding(f) {
    f = f || {};
    const sev = (f.sev || f.severity || "info").toLowerCase();
    if (!this.opts.quietHud) {
      this.addTerminal("[" + sev + "] " + (f.title || "finding"), "find-" + sev);
    }
    this.counts.findings += 1;
    const bump = ({ crit: 12, high: 8, med: 4, low: 2, info: 1 })[sev] || 1;
    this.setScore(Math.min(99, this.score + bump));
    const origin = this.nodes[1 + Math.floor(Math.random() * Math.max(1, this.nodes.length - 1))] || this.nodes[0];
    if (origin) {
      origin.pulse = 1;
      origin.sev = sev;
      this._spawnBurst(origin.pos || new THREE.Vector3(), sev);
    }
    if (sev === "crit") {
      this._alert = 1;
      this._shake = this.reduce ? 0 : 1;
    } else if (sev === "high") {
      this._alert = Math.max(this._alert || 0, 0.6);
    }
  }

  destroy() {
    cancelAnimationFrame(this._raf);
    removeEventListener("resize", this._onResize);
    if (this._ro) this._ro.disconnect();
    if (this.controls) this.controls.dispose();
    if (this.composer) this.composer.dispose();
    if (this.renderer) this.renderer.dispose();
    if (this.labelRenderer && this.labelRenderer.domElement.parentNode) {
      this.labelRenderer.domElement.parentNode.removeChild(this.labelRenderer.domElement);
    }
  }
}

const AGG = (window.AGG = window.AGG || {});
AGG.Visualiser = {
  mount: function (stage, opts) { return new Visualiser(stage, opts || {}); }
};
AGG.whenVisualiser = function (cb) {
  if (AGG.Visualiser) cb();
};
window.dispatchEvent(new Event("agg-viz-ready"));
