/* AgentTrace Interactive Module:
   - Purposeful studio-lit 3D Forensic Evidence Core (Three.js ESM, lazy-loaded, DPR <= 2)
   - Respects prefers-reduced-motion, pauses off-screen via IntersectionObserver, user Pause/Reset controls
   - Zero innerHTML usage (DOM APIs + textContent only)
*/

const ARCH_STAGES = [
  {
    title: "01 · Dual-Mode Evidence Intake Adapters",
    desc: "Accepts unmounted raw disk images (.dd, .raw, .img, .ext4, .E01), forensic archives (.tar.gz, .zip), and live RAM-disk triage bundles without ever writing to original suspect storage.",
    artifacts: [
      "Mode A: Direct Ext4 Superblock reader (magic 0xEF53)",
      "Mode B: /proc process trees + TCP sockets + O_NOATIME",
      "Secret skip policy: auth-profiles.json excluded by default"
    ]
  },
  {
    title: "02 · Cryptographic Chain of Custody",
    desc: "Computes SHA-256 and MD5 digests against MANIFEST.sha256 before parsing begins and re-verifies after analysis completes. Any 1-byte mismatch halts immediately with Exit Code 2.",
    artifacts: [
      "Pre-analysis & post-analysis SHA-256 verification",
      "Safe 1-byte tamper test on isolated temporary copy",
      "custody_manifest.json + MANIFEST.sha256 audit trail"
    ]
  },
  {
    title: "03 · Nine Fault-Isolated Streaming Parsers",
    desc: "Streams large Linux logs line-by-line without loading whole files into memory. Each parser fails independently — missing or truncated logs record a degraded note instead of crashing.",
    artifacts: [
      "auditd · .zsh_history / .bash_history · auth.log · wtmp",
      "OpenClaw JSONL sessions, gateway logs, cron & subagents",
      "Ext4 deleted inodes (Mode A) · volatile /proc & sockets (Mode B)"
    ]
  },
  {
    title: "04 · Unified Nanosecond UTC Timeline",
    desc: "Normalizes every parsed event into integer UTC nanoseconds plus ISO-8601 strings inside an embedded SQLite database while reconstructing PID -> PPID process ancestry trees.",
    artifacts: [
      "Embedded SQLite case.db + deterministic events.jsonl",
      "Process ancestry links (cp -> zsh -> sshd / openclaw-gateway)",
      "Source file path + exact line/record locator + file SHA-256"
    ]
  },
  {
    title: "05 · 4-Signal Attribution Engine & Offline Reports",
    desc: "Evaluates Rules A, B, C, and D with calibrated weights plus Signal 4 anti-forensics alerts. Outputs deterministic HTML, JSON, CSV reports and drives the local 127.0.0.1 workbench.",
    artifacts: [
      "Weighted rules: STRONG (3.0) · MODERATE (1.5) · WEAK (0.5)",
      "Conflict guardrail prevents guessing when signals contradict",
      "Offline workbench (127.0.0.1:8765) + agenttrace evaluate harness"
    ]
  }
];

const MODE_DATA = {
  "mode-a": {
    title: "Mode A — Unmounted Ext4 Disk Image Analysis",
    summary: "Designed for post-mortem workstation analysis after imaging a suspect drive via dd, Guymager, or FTK Imager. AgentTrace parses the Ext4 filesystem directly in read-only binary mode without mounting it to Windows or Linux.",
    bullets: [
      "Dual cryptographic digest (SHA-256 & MD5) computed prior to reading a single log record.",
      "Reads Ext4 Superblock (magic 0xEF53), walks inodes, and extracts auditd, zsh/bash history, auth.log, wtmp, and OpenClaw JSONL telemetry.",
      "Recovers unlinked deleted inodes with exact UTC deletion timestamps (verified on Inodes 87 & 88 in kali_case_image.dd)."
    ],
    termLabel: "Verified Kali Case Output · Mode A (kali_case_image.dd)",
    termCode: `$ AgentTrace.exe --image D:\\agenttrace_final\\kali_case_image.dd --user kali
[Mode A] Verifying hash and reading unmounted disk image
  Size      : 83,886,080 bytes
  SHA-256   : 6538fb19036a6599b11edb0d6b2edcd1fb41f92ac5d899c36294499f14166e22
  MD5       : c7647d39a1446dcde9ff6ffdb79f4ae5
  Ext4 Vol  : kali_forensic (magic 0xEF53, 1024 B blocks, 20,480 inodes)
  Deleted   : Inode 87 & Inode 88 @ 2026-12-17T20:49:17.000000000Z
  Integrity : PRE & POST VERIFY OK (46 files matched, 0 bytes modified)`
  },
  "mode-b": {
    title: "Mode B — Zero-Contamination Live System Triage",
    summary: "Designed for live Linux incident response when powering off the suspect machine would destroy volatile AI agent processes, command lines, and open LLM API sockets in memory.",
    bullets: [
      "Writes outputs exclusively to RAM disk (/dev/shm) or an external USB path — zero bytes written to the suspect disk.",
      "Scans /proc read-only to capture active PID trees, headless agent runtimes (tty=?), and listening loopback ports.",
      "Reads OS and agent logs with O_RDONLY | O_NOATIME so original file access timestamps remain untouched."
    ],
    termLabel: "Verified Kali Case Output · Mode B (CASE-KALI-LIVE)",
    termCode: `$ sudo agenttrace --live --case CASE-KALI-LIVE --output /dev/shm/CASE-KALI-LIVE --user kali
[Mode B] Running zero-contamination live system triage
  Volatile  : 200 process(es) (1 agent-suspected) | 25 TCP socket(s)
  Detected  : openclaw-gateway (pid=359056, ppid=1095, tty=?) on 127.0.0.1:18789
  Correlated: 4,277 UTC events from 48 SHA-256 verified files
  Verdicts  : Human=622 | Agent=3,484 | Unclear=35 | Findings=2
  Integrity : PRE & POST VERIFY OK (0 bytes written to suspect drive)`
  }
};

const CASE_SAMPLES = {
  human: {
    summary: "file openat (CREATE) /home/kali/sandbox/out/human_backup_q2.txt",
    badgeText: "Human · Medium",
    badgeClass: "badge badge-human",
    ts: "2026-12-17T20:46:10.980000000Z",
    proc: "pid=401153 ppid=383582 uid=1000 tty=pts/0",
    source: "files/var/log/audit/audit.log:1797540370.980:100593",
    sha: "e7c9a30e91021c1abf5bfbba90641e0837aaa7e2d962826a042a04eba3a99d41",
    score: "Weighted Decision: Human = 1.5 pts | Agent = 0.0 pts -> Single MODERATE signal -> Human (Medium Confidence)",
    rules: [
      { name: "rule_a_toolcall_match", verdict: "MISSING · 0.0", fired: false, reason: "No OpenClaw log coverage exists for this timestamp." },
      { name: "rule_b_ancestry", verdict: "MISSING · 0.0", fired: false, reason: "Process ancestry incomplete (stopped at pid=383582; chain: cp(pid=401153))." },
      { name: "rule_c_timing", verdict: "MISSING · 0.0", fired: false, reason: "Inter-event timing is neither a rapid burst (<=500 ms) nor a long human pause (>=5.0 s)." },
      { name: "rule_d_interactive", verdict: "HUMAN · MODERATE (+1.5)", fired: true, reason: "Executed on interactive terminal pts/0." }
    ]
  },
  agent: {
    summary: "openclaw write: /home/kali/sandbox/out/agent_summary.txt (autonomous tool call)",
    badgeText: "Agent · High",
    badgeClass: "badge badge-agent",
    ts: "2026-12-17T20:42:18.412000000Z",
    proc: "pid=359056 ppid=1095 uid=1000 tty=? (openclaw-gateway)",
    source: "files/home/kali/.openclaw/agents/main/sessions/session.jsonl",
    sha: "Verified via MANIFEST.sha256 (CASE-KALI-LIVE · 48/48 files OK)",
    score: "Weighted Decision: Agent = 6.0 pts | Human = 0.0 pts -> STRONG Rule A + STRONG Rule B -> Agent (High Confidence)",
    rules: [
      { name: "rule_a_toolcall_match", verdict: "AGENT · STRONG (+3.0)", fired: true, reason: "Matched logged OpenClaw write tool call within +-2,000 ms window." },
      { name: "rule_b_ancestry", verdict: "AGENT · STRONG (+3.0)", fired: true, reason: "Process ancestry walks directly to headless openclaw-gateway (pid=359056, tty=?)." },
      { name: "rule_c_timing", verdict: "AGENT · MODERATE (+1.5)", fired: true, reason: "Part of rapid multi-tool execution burst (<=500 ms inter-event gaps)." },
      { name: "rule_d_interactive", verdict: "MISSING · 0.0", fired: false, reason: "No interactive PTY assigned (tty=?); headless gateway service." }
    ]
  },
  antiforensics: {
    summary: "truncate -s 0 ~/sandbox/out/fake_hist_test && history -c || true",
    badgeText: "Signal 4 · HIGH Alert",
    badgeClass: "badge badge-alert",
    ts: "2026-12-17T20:47:02.000000000Z",
    proc: "Interactive shell history artifact (files/home/kali/.zsh_history)",
    source: "files/home/kali/.zsh_history (Signal 4 anti_forensics finding)",
    sha: "Verified via MANIFEST.sha256 (Pre & Post SHA-256 match)",
    score: "Advisory Security Finding: [HIGH / anti_forensics] Shell history clearing or truncation pattern flagged for examiner review.",
    rules: [
      { name: "signal_4_anti_forensics", verdict: "HIGH ALERT", fired: true, reason: "Detected explicit shell history clearing command (history -c / truncate) inside .zsh_history." },
      { name: "rule_a_toolcall_match", verdict: "MISSING · 0.0", fired: false, reason: "No OpenClaw tool call recorded for this history-clearing command." },
      { name: "rule_d_interactive", verdict: "HUMAN · MODERATE (+1.5)", fired: true, reason: "Recorded in interactive user zsh history timeline." },
      { name: "integrity_guard", verdict: "VERIFIED · 0 BYTES", fired: true, reason: "Original artifact preserved read-only and cross-checked with auditd kernel logs." }
    ]
  }
};

function setupArchTabs() {
  const buttons = document.querySelectorAll(".arch-btn");
  const titleEl = document.getElementById("arch-detail-title");
  const descEl = document.getElementById("arch-detail-desc");
  const listEl = document.getElementById("arch-detail-list");
  if (!titleEl || !descEl || !listEl) return;

  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.getAttribute("data-stage"));
      const stage = ARCH_STAGES[idx];
      if (!stage) return;

      buttons.forEach((b) => b.setAttribute("aria-selected", b === btn ? "true" : "false"));
      titleEl.textContent = stage.title;
      descEl.textContent = stage.desc;
      listEl.replaceChildren();
      stage.artifacts.forEach((item) => {
        const li = document.createElement("li");
        li.textContent = item;
        listEl.appendChild(li);
      });
    });
  });
}

function setupModeTabs() {
  const tabs = document.querySelectorAll(".mode-tab");
  const titleEl = document.getElementById("mode-title");
  const summaryEl = document.getElementById("mode-summary");
  const bulletsEl = document.getElementById("mode-bullets");
  const labelEl = document.getElementById("mode-term-label");
  const codeEl = document.getElementById("mode-term-code");
  if (!titleEl || !summaryEl || !bulletsEl || !labelEl || !codeEl) return;

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const key = tab.getAttribute("data-mode");
      const data = key ? MODE_DATA[key] : null;
      if (!data) return;

      tabs.forEach((t) => t.setAttribute("aria-selected", t === tab ? "true" : "false"));
      titleEl.textContent = data.title;
      summaryEl.textContent = data.summary;
      labelEl.textContent = data.termLabel;
      codeEl.textContent = data.termCode;
      bulletsEl.replaceChildren();
      data.bullets.forEach((text) => {
        const li = document.createElement("li");
        li.textContent = text;
        bulletsEl.appendChild(li);
      });
    });
  });
}

function setupCaseInspector() {
  const options = document.querySelectorAll(".case-option");
  const summaryEl = document.getElementById("insp-summary");
  const badgeEl = document.getElementById("insp-badge");
  const tsEl = document.getElementById("insp-ts");
  const procEl = document.getElementById("insp-proc");
  const sourceEl = document.getElementById("insp-source");
  const shaEl = document.getElementById("insp-sha");
  const rulesEl = document.getElementById("insp-rules");
  const scoreEl = document.getElementById("insp-score");
  if (!summaryEl || !badgeEl || !rulesEl || !scoreEl) return;

  options.forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-case");
      const sample = key ? CASE_SAMPLES[key] : null;
      if (!sample) return;

      options.forEach((o) => o.setAttribute("aria-pressed", o === btn ? "true" : "false"));
      summaryEl.textContent = sample.summary;
      badgeEl.textContent = sample.badgeText;
      badgeEl.className = sample.badgeClass;
      if (tsEl) tsEl.textContent = sample.ts;
      if (procEl) procEl.textContent = sample.proc;
      if (sourceEl) sourceEl.textContent = sample.source;
      if (shaEl) shaEl.textContent = sample.sha;
      scoreEl.textContent = sample.score;

      rulesEl.replaceChildren();
      sample.rules.forEach((r) => {
        const row = document.createElement("div");
        row.className = "rule-row";

        const head = document.createElement("div");
        head.className = "rule-row-head";

        const nameSpan = document.createElement("span");
        nameSpan.textContent = r.name;

        const verdictSpan = document.createElement("span");
        verdictSpan.className = r.fired ? "rule-verdict is-fired" : "rule-verdict";
        verdictSpan.textContent = r.verdict;

        head.append(nameSpan, verdictSpan);

        const reasonP = document.createElement("p");
        reasonP.className = "rule-reason";
        reasonP.textContent = r.reason;

        row.append(head, reasonP);
        rulesEl.appendChild(row);
      });
    });
  });
}

function setupLightbox() {
  const dialog = document.getElementById("img-lightbox");
  const img = document.getElementById("lightbox-img");
  const title = document.getElementById("lightbox-title");
  const closeBtn = document.getElementById("lightbox-close");
  if (!(dialog instanceof HTMLDialogElement) || !img || !title || !closeBtn) return;

  document.querySelectorAll(".shot-trigger").forEach((trigger) => {
    trigger.addEventListener("click", () => {
      const src = trigger.getAttribute("data-lightbox-src") || "";
      const cap = trigger.getAttribute("data-lightbox-title") || "Workbench Capture";
      const thumb = trigger.querySelector("img");
      img.setAttribute("src", src);
      img.setAttribute("alt", thumb ? thumb.getAttribute("alt") || cap : cap);
      title.textContent = cap;
      dialog.showModal();
    });
  });

  closeBtn.addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (e) => {
    if (e.target === dialog) dialog.close();
  });
}

function setupCopyButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy-target");
      const target = id ? document.getElementById(id) : null;
      if (!target) return;
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(target.textContent || "");
        btn.textContent = "Copied";
        window.setTimeout(() => {
          btn.textContent = original;
        }, 1600);
      } catch {
        btn.textContent = "Select & Copy";
        window.setTimeout(() => {
          btn.textContent = original;
        }, 1600);
      }
    });
  });
}

async function initForensic3D() {
  const canvas = document.getElementById("forensic-3d-canvas");
  const fallback = document.getElementById("stage-fallback");
  const toggleBtn = document.getElementById("toggle-3d-btn");
  const resetBtn = document.getElementById("reset-3d-btn");
  const statusEl = document.getElementById("stage-status");
  if (!(canvas instanceof HTMLCanvasElement)) return;

  const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  try {
    const THREE = await import("https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.min.js");

    const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "high-performance" });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.08;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 100);
    camera.position.set(0, 1.35, 6.2);
    camera.lookAt(0, 0.05, 0);

    // Warm studio 3-point lighting (Braun / industrial hardware aesthetic)
    scene.add(new THREE.AmbientLight(0xfff7ed, 1.25));
    const keyLight = new THREE.DirectionalLight(0xffffff, 1.6);
    keyLight.position.set(4.5, 6.0, 5.2);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0xea580c, 1.15);
    rimLight.position.set(-5.0, 2.2, -3.5);
    scene.add(rimLight);

    const fillLight = new THREE.PointLight(0xfdba74, 0.9, 14);
    fillLight.position.set(0, -3.2, 3.0);
    scene.add(fillLight);

    const root = new THREE.Group();
    scene.add(root);

    // Materials: Ceramic Ivory, Matte Terracotta Orange, Espresso Metal
    const ceramicMat = new THREE.MeshStandardMaterial({
      color: 0xfaf7f2,
      roughness: 0.34,
      metalness: 0.06
    });
    const orangeMat = new THREE.MeshStandardMaterial({
      color: 0xc2410c,
      roughness: 0.28,
      metalness: 0.18
    });
    const vividOrangeMat = new THREE.MeshStandardMaterial({
      color: 0xea580c,
      roughness: 0.24,
      metalness: 0.25
    });
    const espressoMat = new THREE.MeshStandardMaterial({
      color: 0x292524,
      roughness: 0.42,
      metalness: 0.55
    });

    // 3 Stacked Ext4 Forensic Platters (0xEF53 Disk Layers)
    const platterSpecs = [
      { r: 1.55, y: -0.92, h: 0.14, mat: orangeMat },
      { r: 1.32, y: -0.58, h: 0.14, mat: ceramicMat },
      { r: 1.08, y: -0.24, h: 0.14, mat: espressoMat }
    ];
    const platters = platterSpecs.map((s) => {
      const mesh = new THREE.Mesh(new THREE.CylinderGeometry(s.r, s.r, s.h, 64), s.mat);
      mesh.position.y = s.y;
      root.add(mesh);
      return mesh;
    });

    // Central SHA-256 Integrity Octahedron Core + Wireframe Lattice
    const coreGroup = new THREE.Group();
    coreGroup.position.y = 0.62;
    const coreSolid = new THREE.Mesh(new THREE.OctahedronGeometry(0.58, 0), vividOrangeMat);
    const coreWire = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.76, 1),
      new THREE.MeshBasicMaterial({ color: 0x9a3412, wireframe: true, transparent: true, opacity: 0.38 })
    );
    coreGroup.add(coreSolid, coreWire);
    root.add(coreGroup);

    // 4 Precision Attribution Signal Rings (Rules A, B, C, D) + Orbiting Evidence Nodes
    const ringGroup = new THREE.Group();
    ringGroup.position.y = 0.36;
    const ringConfigs = [
      { radius: 1.52, tube: 0.022, tiltX: 1.15, tiltZ: 0.28, speed: 0.42, mat: orangeMat },
      { radius: 1.78, tube: 0.018, tiltX: 1.48, tiltZ: -0.35, speed: -0.31, mat: espressoMat },
      { radius: 1.24, tube: 0.018, tiltX: 0.85, tiltZ: 0.52, speed: 0.55, mat: vividOrangeMat },
      { radius: 2.02, tube: 0.014, tiltX: 1.28, tiltZ: 0.12, speed: -0.22, mat: ceramicMat }
    ];

    const orbits = ringConfigs.map((cfg) => {
      const pivot = new THREE.Group();
      pivot.rotation.set(cfg.tiltX, 0, cfg.tiltZ);
      const torus = new THREE.Mesh(new THREE.TorusGeometry(cfg.radius, cfg.tube, 16, 96), cfg.mat);
      const node = new THREE.Mesh(new THREE.SphereGeometry(0.085, 24, 24), vividOrangeMat);
      node.position.set(cfg.radius, 0, 0);
      pivot.add(torus, node);
      ringGroup.add(pivot);
      return { pivot, speed: cfg.speed };
    });
    root.add(ringGroup);

    // Resize observer
    const resize = () => {
      const parent = canvas.parentElement;
      if (!parent) return;
      const w = Math.max(parent.clientWidth, 240);
      const h = Math.max(parent.clientHeight, 240);
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    };
    resize();
    new ResizeObserver(resize).observe(canvas.parentElement);

    // Interactive pointer drag with smooth damping
    let dragging = false;
    let lastX = 0;
    let lastY = 0;
    let targetRotY = -0.32;
    let targetRotX = 0.16;

    canvas.addEventListener("pointerdown", (e) => {
      dragging = true;
      lastX = e.clientX;
      lastY = e.clientY;
      canvas.setPointerCapture(e.pointerId);
    });
    canvas.addEventListener("pointermove", (e) => {
      if (!dragging) return;
      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      lastX = e.clientX;
      lastY = e.clientY;
      targetRotY += dx * 0.008;
      targetRotX = Math.max(-0.55, Math.min(0.65, targetRotX + dy * 0.006));
    });
    const endDrag = () => { dragging = false; };
    canvas.addEventListener("pointerup", endDrag);
    canvas.addEventListener("pointercancel", endDrag);

    let paused = prefersReduced;
    let inView = true;

    const updatePauseUI = () => {
      if (toggleBtn) {
        toggleBtn.setAttribute("aria-pressed", paused ? "true" : "false");
        toggleBtn.textContent = paused ? "Resume 3D" : "Pause 3D";
      }
      if (statusEl) {
        statusEl.textContent = paused
          ? "3D Forensic Core · Paused (drag still active)"
          : "3D Forensic Core · Drag to inspect";
      }
    };
    updatePauseUI();

    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        paused = !paused;
        updatePauseUI();
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        targetRotY = -0.32;
        targetRotX = 0.16;
      });
    }

    const observer = new IntersectionObserver((entries) => {
      inView = entries[0] ? entries[0].isIntersecting : true;
    }, { threshold: 0.05 });
    observer.observe(canvas);

    // Hide static fallback once WebGL renders first frame
    let lastTime = performance.now();
    const renderFrame = (now) => {
      requestAnimationFrame(renderFrame);
      const dt = Math.min((now - lastTime) / 1000, 0.05);
      lastTime = now;

      if (!inView) return;

      if (!paused) {
        if (!dragging) targetRotY += dt * 0.16;
        coreGroup.rotation.y += dt * 0.55;
        coreGroup.position.y = 0.62 + Math.sin(now * 0.0014) * 0.06;
        orbits.forEach((o) => {
          o.pivot.rotation.z += dt * o.speed;
        });
        platters.forEach((p, idx) => {
          p.rotation.y += dt * (idx % 2 === 0 ? 0.12 : -0.1);
        });
      }

      root.rotation.y += (targetRotY - root.rotation.y) * 0.1;
      root.rotation.x += (targetRotX - root.rotation.x) * 0.1;
      renderer.render(scene, camera);
    };

    renderer.render(scene, camera);
    if (fallback) fallback.classList.add("is-hidden");
    requestAnimationFrame(renderFrame);
  } catch {
    if (statusEl) statusEl.textContent = "Architectural Schematic View";
    if (toggleBtn) toggleBtn.style.display = "none";
    if (resetBtn) resetBtn.style.display = "none";
  }
}

setupArchTabs();
setupModeTabs();
setupCaseInspector();
setupLightbox();
setupCopyButtons();
initForensic3D();
