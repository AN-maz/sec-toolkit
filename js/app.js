// App shell: icons, tabs, and wiring for the four tools.
(() => {
  const ICONS = {
    shield: '<path d="M12 22s8-3.5 8-10V5l-8-3-8 3v7c0 6.5 8 10 8 10z"/>',
    key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3 21 2m-4 2 3 3m-6 0 3 3"/>',
    token: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 15l3-6 2 4 2-2 3 4"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.07 0l3-3a5 5 0 0 0-7.07-7.07L11.5 4.5"/><path d="M14 11a5 5 0 0 0-7.07 0l-3 3a5 5 0 0 0 7.07 7.07l1.5-1.5"/>',
    hash: '<path d="M4 9h16M4 15h16M10 3 8 21M16 3l-2 18"/>',
    eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
    eyeOff: '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12A3 3 0 1 1 9.88 9.88"/><path d="M1 1l22 22"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    warn: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4m0 4h.01"/>',
    x: '<path d="M18 6 6 18M6 6l12 12"/>',
  };
  const svg = (name) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]}</svg>`;
  for (const [id, name] of [["icon-shield", "shield"], ["icon-key", "key"], ["icon-token", "token"], ["icon-link", "link"], ["icon-hash", "hash"]]) {
    document.getElementById(id).innerHTML = svg(name);
  }
  const F_IC = { ok: svg("check"), warn: svg("warn"), bad: svg("x") };
  const flagRow = (f) => `<li class="${f.level}"><span class="f-ic">${F_IC[f.level]}</span><span>${f.text}</span></li>`;

  // tabs
  document.getElementById("tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".tab");
    if (!btn) return;
    document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t === btn));
    document.querySelectorAll(".tool-panel").forEach(p => p.classList.toggle("active", p.id === "panel-" + btn.dataset.tool));
  });

  // ---- Password tool ----
  const pwInput = document.getElementById("pw-input");
  const pwBar = document.getElementById("pw-bar");
  const pwLabel = document.getElementById("pw-label");
  const pwMetrics = document.getElementById("pw-metrics");
  const pwFindings = document.getElementById("pw-findings");
  const pwBreach = document.getElementById("pw-breach");
  const PT = window.PasswordTool;
  let breachToken = 0;

  function renderPw() {
    const pw = pwInput.value;
    const r = PT.analyze(pw);
    pwBar.style.width = (r.score / 5) * 100 + "%";
    pwBar.style.background = PT.SCORE_COLORS[r.score];
    pwLabel.textContent = pw ? PT.SCORE_LABELS[r.score] : "—";
    pwLabel.style.color = pw ? PT.SCORE_COLORS[r.score] : "inherit";
    pwMetrics.innerHTML = [
      ["Length", r.length],
      ["Charset pool", r.poolSize],
      ["Entropy", r.entropy ? r.entropy + " bits" : "—"],
    ].map(([k, v]) => `<div class="metric"><div class="k">${k}</div><div class="v">${v}</div></div>`).join("");
    pwFindings.innerHTML = r.findings.map(flagRow).join("");

    // breach check (debounced, k-anonymity: only 5-char prefix sent)
    const token = ++breachToken;
    pwBreach.className = "breach-box";
    pwBreach.textContent = pw ? "Checking breach database…" : "";
    if (!pw) return;
    PT.checkBreach(pw).then(count => {
      if (token !== breachToken) return;
      if (count === null) { pwBreach.textContent = "Breach database unreachable — analysis above is still fully local."; }
      else if (count > 0) { pwBreach.className = "breach-box pwned"; pwBreach.textContent = `Seen ${count.toLocaleString("en-US")}× in public breaches. Never use this.`; }
      else { pwBreach.className = "breach-box safe"; pwBreach.textContent = "Not found in the Have I Been Pwned breach corpus (checked via k-anonymity — only 5 hash characters were sent)."; }
    });
  }
  pwInput.addEventListener("input", renderPw);
  document.getElementById("pw-toggle").addEventListener("click", () => {
    pwInput.type = pwInput.type === "password" ? "text" : "password";
    document.getElementById("icon-eye").innerHTML = svg(pwInput.type === "password" ? "eye" : "eyeOff");
  });
  document.getElementById("icon-eye").innerHTML = svg("eye");
  document.querySelectorAll(".sample[data-pw]").forEach(b => b.addEventListener("click", () => { pwInput.value = b.dataset.pw; renderPw(); }));

  // ---- JWT tool ----
  const jwtInput = document.getElementById("jwt-input");
  const jwtOut = document.getElementById("jwt-out");
  const JT = window.JwtTool;
  function renderJwt() {
    const t = jwtInput.value.trim();
    if (!t) { jwtOut.classList.add("hidden"); return; }
    const r = JT.analyze(t);
    if (r.error) { jwtOut.classList.remove("hidden"); jwtOut.innerHTML = `<div class="breach-box pwned">${r.error}</div>`; return; }
    jwtOut.classList.remove("hidden");
    jwtOut.innerHTML = `
      <div class="out-block"><div class="out-title">Header</div><pre>${JSON.stringify(r.header, null, 2)}</pre></div>
      <div class="out-block"><div class="out-title">Payload</div><pre>${JSON.stringify(r.payload, null, 2)}</pre></div>
      <div class="out-block"><div class="out-title">Signature</div><pre>${r.signaturePreview}</pre></div>
      <ul class="findings">${r.flags.map(flagRow).join("")}</ul>`;
  }
  jwtInput.addEventListener("input", renderJwt);
  document.getElementById("jwt-sample").addEventListener("click", () => { jwtInput.value = JT.SAMPLE; renderJwt(); });

  // ---- URL tool ----
  const urlInput = document.getElementById("url-input");
  const urlOut = document.getElementById("url-out");
  function renderUrl() {
    const v = urlInput.value.trim();
    if (!v) { urlOut.classList.add("hidden"); return; }
    const r = window.UrlTool.analyze(v);
    if (r.error) { urlOut.classList.remove("hidden"); urlOut.innerHTML = `<div class="breach-box pwned">${r.error}</div>`; return; }
    urlOut.classList.remove("hidden");
    urlOut.innerHTML = `
      <div class="out-block"><div class="out-title">Parsed</div><pre>protocol: ${r.protocol}\nhost:     ${r.host}\npath:     ${r.path}\ntld:      ${r.tld}</pre></div>
      <ul class="findings">${r.flags.map(flagRow).join("")}</ul>`;
  }
  urlInput.addEventListener("input", renderUrl);
  document.querySelectorAll(".sample[data-url]").forEach(b => b.addEventListener("click", () => { urlInput.value = b.dataset.url; renderUrl(); }));

  // ---- Hash tool ----
  const hashInput = document.getElementById("hash-input");
  const hashOut = document.getElementById("hash-out");
  let hashToken = 0;
  hashInput.addEventListener("input", async () => {
    const v = hashInput.value;
    const token = ++hashToken;
    if (!v) { hashOut.classList.add("hidden"); return; }
    const out = await window.HashTool.hashes(v);
    if (token !== hashToken) return;
    hashOut.classList.remove("hidden");
    hashOut.innerHTML = Object.entries(out).map(([k, h]) =>
      `<div class="out-block"><div class="out-title">${k}</div><pre>${h}</pre></div>`).join("");
  });
})();
