/*
 * SENTINEL - browser-only version (GitHub Pages).
 *
 * GitHub Pages can only serve files; it cannot run the Python backend.
 * This script loads Pyodide (Python compiled to WebAssembly) in the visitor's
 * browser, copies the project's Python files into it, trains the AI model
 * there, and then answers every /api/v1/... request of the dashboard by
 * calling static_api.handle() instead of going to a server.
 *
 * app.js is unchanged: it still calls fetch("/api/v1/..."), and this file
 * replaces window.fetch for those URLs only.
 */
(function () {
  "use strict";

  const PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.29.5/full/";
  const PACKAGES = ["numpy", "pandas", "scikit-learn", "matplotlib", "sqlite3", "pydantic", "hashlib"];
  const PY_FILES = [
    "static_api.py",
    "data_collection/__init__.py", "data_collection/simulator.py",
    "ai_detection/__init__.py", "ai_detection/train.py", "ai_detection/detector.py",
    "threat_intelligence/__init__.py", "threat_intelligence/analyzer.py",
    "threat_intelligence/sample_ioc_feed.json",
    "backend/__init__.py", "backend/database.py", "backend/pipeline.py",
    "backend/playbooks.py", "backend/security.py", "backend/schemas.py",
    "backend/service.py",
  ];
  const HOME = "/home/pyodide/";

  // Every page load starts a fresh in-browser backend, so an old session
  // token from before a reload is no longer valid.
  try { sessionStorage.removeItem("sentinel_session"); } catch (e) { /* ignore */ }

  // ---- Loading screen -----------------------------------------------------
  const overlay = document.createElement("div");
  overlay.id = "pyodide-loading";
  overlay.innerHTML = `
    <div class="pl-box">
      <div class="pl-spin"></div>
      <div class="pl-title">Starting SENTINEL in your browser</div>
      <div class="pl-step" id="pl-step">Loading Python…</div>
      <div class="pl-note">No server: the Python backend and the AI model run inside this
        tab (Pyodide / WebAssembly). The first visit takes about a minute.</div>
    </div>`;
  const style = document.createElement("style");
  style.textContent = `
    #pyodide-loading{position:fixed;inset:0;z-index:99999;display:flex;align-items:center;
      justify-content:center;background:rgba(6,10,20,.94);color:#e6edf7;
      font-family:system-ui,-apple-system,"Segoe UI",sans-serif}
    #pyodide-loading .pl-box{max-width:440px;padding:32px;text-align:center}
    #pyodide-loading .pl-spin{width:42px;height:42px;margin:0 auto 18px;border-radius:50%;
      border:3px solid #23314d;border-top-color:#38bdf8;animation:pl-rot 1s linear infinite}
    #pyodide-loading .pl-title{font-size:18px;font-weight:600;margin-bottom:8px}
    #pyodide-loading .pl-step{font-size:14px;color:#38bdf8;margin-bottom:14px;min-height:20px}
    #pyodide-loading .pl-note{font-size:12px;color:#8a97ad;line-height:1.5}
    #pyodide-loading.pl-error .pl-spin{display:none}
    #pyodide-loading.pl-error .pl-step{color:#f87171}
    @keyframes pl-rot{to{transform:rotate(360deg)}}
    #web-demo-badge{position:fixed;right:12px;bottom:12px;z-index:9999;padding:6px 10px;
      border-radius:6px;font:12px system-ui,sans-serif;background:rgba(56,189,248,.15);
      color:#38bdf8;border:1px solid rgba(56,189,248,.4);pointer-events:none}`;
  document.head.appendChild(style);

  function showOverlay() { if (!overlay.isConnected) document.body.appendChild(overlay); }
  if (document.body) showOverlay();
  else document.addEventListener("DOMContentLoaded", showOverlay);

  function step(text) {
    const el = document.getElementById("pl-step");
    if (el) el.textContent = text;
    console.log("[SENTINEL web] " + text);
    // Give the browser a moment to repaint before the next heavy step.
    return new Promise((resolve) => setTimeout(resolve, 30));
  }

  function loadScript(src) {
    return new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src;
      s.onload = resolve;
      s.onerror = () => reject(new Error("Could not download " + src));
      document.head.appendChild(s);
    });
  }

  // ---- Start Python ---------------------------------------------------------
  let api = null;
  const ready = (async () => {
    await step("Downloading Python (Pyodide)…");
    await loadScript(PYODIDE_URL + "pyodide.js");
    const pyodide = await window.loadPyodide({ indexURL: PYODIDE_URL });

    await step("Loading numpy, pandas, scikit-learn, matplotlib…");
    await pyodide.loadPackage(PACKAGES);

    await step("Copying the SENTINEL Python code…");
    const base = new URL("py/", document.baseURI);
    await Promise.all(PY_FILES.map(async (file) => {
      const res = await fetch(new URL(file, base));
      if (!res.ok) throw new Error("Missing file py/" + file);
      const dir = HOME + file.split("/").slice(0, -1).join("/");
      pyodide.FS.mkdirTree(dir);
      pyodide.FS.writeFile(HOME + file, new Uint8Array(await res.arrayBuffer()));
    }));
    pyodide.runPython(`import os, sys\nos.chdir("${HOME}")\nsys.path.insert(0, "${HOME}")`);

    await step("Training the AI model (Random Forest + Isolation Forest)…");
    api = pyodide.pyimport("static_api");
    api.startup();

    await step("Ready");
    overlay.remove();
    const badge = document.createElement("div");
    badge.id = "web-demo-badge";
    badge.textContent = "Browser demo · data resets on reload";
    document.body.appendChild(badge);
  })().catch((err) => {
    console.error(err);
    showOverlay();
    overlay.classList.add("pl-error");
    const el = document.getElementById("pl-step");
    if (el) el.textContent = "Could not start: " + err.message + " (try reloading the page)";
    throw err;
  });

  // ---- Answer /api/v1 requests in the browser ------------------------------
  const networkFetch = window.fetch.bind(window);
  window.fetch = async function (input, init) {
    init = init || {};
    // input can be a string, a URL object or a Request.
    const url = input instanceof Request ? input.url : String(input);
    if (!url.includes("/api/v1/")) return networkFetch(input, init);

    await ready;
    const headers = new Headers(init.headers || {});
    const out = JSON.parse(api.handle(
      (init.method || "GET").toUpperCase(), url,
      typeof init.body === "string" ? init.body : null,
      headers.get("Authorization")));

    let body = out.body;
    if (out.type === "image/png") {
      body = Uint8Array.from(atob(out.body), (c) => c.charCodeAt(0));
    }
    return new Response(body, { status: out.status, headers: { "Content-Type": out.type } });
  };
})();
