/* BehindTheMail v2 — Full-Stack SSE Client (Render Backend + Browser Fallback) */

// Default backend URL: auto-uses same origin when served from Render.com,
// or DEFAULT_RENDER_BACKEND when hosted as Static Space on Hugging Face.
const DEFAULT_RENDER_BACKEND = "";

const LS_HISTORY = "btm_history_v2";
const LS_OPTOUT = "btm_optouts_v2";
const LS_SETTINGS = "btm_settings_v2";

let currentMode = "standard";
let currentResult = null;
let bulkResults = [];
let activeCategory = "All";
let activeView = "grid";

function getSettings() {
  try { return JSON.parse(localStorage.getItem(LS_SETTINGS) || "{}"); } catch { return {}; }
}

function getBackendBase() {
  const s = getSettings();
  if (s.backendUrl) return s.backendUrl.replace(/\/+$/, "");
  if (DEFAULT_RENDER_BACKEND) return DEFAULT_RENDER_BACKEND.replace(/\/+$/, "");
  if (!location.hostname.endsWith(".hf.space") && location.protocol.startsWith("http")) {
    return location.origin;
  }
  return "";
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, m => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[m]));
}

function getHistory() {
  try { return JSON.parse(localStorage.getItem(LS_HISTORY) || "[]"); } catch { return []; }
}
function saveToHistory(res) {
  const list = getHistory().filter(x => x.email !== res.email);
  list.unshift(res);
  localStorage.setItem(LS_HISTORY, JSON.stringify(list.slice(0, 40)));
  renderHistory();
}
function getOptOuts() {
  try { return JSON.parse(localStorage.getItem(LS_OPTOUT) || "[]"); } catch { return []; }
}

// ---------- SSE STREAMING VIA BACKEND ----------
function streamViaBackend(backendBase, email, mode, normalizeGmail, onEvent) {
  return new Promise((resolve, reject) => {
    const s = getSettings();
    const params = new URLSearchParams({
      email,
      mode,
      normalize_gmail: String(Boolean(normalizeGmail)),
    });
    if (s.geminiKey) params.set("gemini_key", s.geminiKey);
    if (s.ghuntCreds) params.set("ghunt_creds", s.ghuntCreds);

    const es = new EventSource(`${backendBase}/api/v1/lookup/stream?${params.toString()}`);
    let settled = false;

    const handle = (name, fn) => es.addEventListener(name, ev => {
      try { fn(JSON.parse(ev.data)); } catch {}
    });

    handle("init", d => onEvent("init", d));
    handle("anatomy", d => onEvent("anatomy", d));
    handle("dns", d => onEvent("dns", d));
    handle("profile", d => onEvent("profile", d));
    handle("breaches", d => onEvent("breaches", d));
    handle("account", d => onEvent("account", d));
    handle("pivots", d => onEvent("pivots", d));
    handle("error", d => {
      settled = true;
      es.close();
      reject(new Error(d.message || "Backend lookup error"));
    });
    handle("complete", d => {
      settled = true;
      es.close();
      resolve(d);
    });

    es.onerror = () => {
      if (!settled) {
        settled = true;
        es.close();
        reject(new Error("Could not connect to OSINT backend stream (server may be waking up — retry in a few seconds)."));
      }
    };
  });
}

// ---------- RENDER RESULTS ----------
function getMergedSources(r) {
  const items = [];
  (r.profiles || []).forEach(p => {
    items.push({
      kind: "profile",
      platform: p.source,
      category: p.category || "Social",
      found: Boolean(p.found),
      url: p.url,
      avatar: p.avatar,
      username: p.username,
      name: p.displayName,
      location: p.location,
      company: p.company,
      bio: p.bio,
      joined: p.joined,
      lastActive: p.lastActive,
      extra: p.extra || {}
    });
  });
  (r.accounts || []).filter(a => a.exists).forEach(a => {
    items.push({
      kind: "holehe",
      platform: a.platform,
      category: a.category || "Other",
      found: true,
      url: a.url,
      extra: {
        method: a.method,
        domain: a.domain,
        emailRecovery: a.emailRecovery,
        phoneNumber: a.phoneNumber,
        ...(a.details || {})
      }
    });
  });
  return items;
}

function renderFilteredSources() {
  if (!currentResult) return;
  const q = (document.getElementById("sourceSearchInput").value || "").trim().toLowerCase();
  const all = getMergedSources(currentResult);
  const filtered = all.filter(item => {
    if (activeCategory !== "All" && item.category !== activeCategory) return false;
    if (q && !item.platform.toLowerCase().includes(q) && !(item.username || "").toLowerCase().includes(q)) return false;
    return true;
  });

  // Sort: found first, then profile before holehe
  filtered.sort((a, b) => Number(b.found) - Number(a.found) || (a.kind === "profile" ? -1 : 1));

  // Grid View
  const grid = document.getElementById("sourcesGridView");
  grid.innerHTML = filtered.length ? filtered.map(item => {
    const details = [];
    if (item.name) details.push(`<div><strong>Name:</strong> ${escapeHtml(item.name)}</div>`);
    if (item.username) details.push(`<div><strong>Username:</strong> <span class="mono">@${escapeHtml(item.username)}</span></div>`);
    if (item.company) details.push(`<div><strong>Company:</strong> ${escapeHtml(item.company)}</div>`);
    if (item.location) details.push(`<div><strong>Location:</strong> ${escapeHtml(item.location)}</div>`);
    if (item.joined) details.push(`<div><strong>Joined:</strong> ${escapeHtml(item.joined)}</div>`);
    if (item.lastActive) details.push(`<div><strong>Last Active:</strong> ${escapeHtml(item.lastActive)}</div>`);
    Object.entries(item.extra || {}).forEach(([k, v]) => {
      if (v !== null && v !== undefined && v !== "" && (!Array.isArray(v) || v.length)) {
        const val = Array.isArray(v) ? v.slice(0, 4).join(", ") : String(v);
        details.push(`<div><strong>${escapeHtml(k)}:</strong> ${escapeHtml(val)}</div>`);
      }
    });
    return `
      <div class="signal-card ${item.found ? "found" : ""}">
        <div class="signal-top">
          <div class="signal-title">
            ${item.avatar ? `<img class="signal-mini-avatar" src="${escapeHtml(item.avatar)}" alt="" />` : ""}
            <span>${escapeHtml(item.platform)}</span>
          </div>
          <span class="badge ${item.found ? "badge-success" : ""}">${item.found ? escapeHtml(item.category) : "Not Found"}</span>
        </div>
        ${item.url && item.found ? `<a class="signal-link" href="${escapeHtml(item.url)}" target="_blank" rel="noopener">${escapeHtml(item.url)}</a>` : ""}
        <div class="signal-details">${details.join("") || (item.found ? "Account confirmed." : "No public match.")}</div>
      </div>
    `;
  }).join("") : `<div class="card muted">No sources match this filter.</div>`;

  // Table View
  const tbody = document.getElementById("sourcesTableBody");
  tbody.innerHTML = filtered.filter(x => x.found).map(item => `
    <tr>
      <td><strong>${escapeHtml(item.platform)}</strong></td>
      <td><span class="badge">${escapeHtml(item.category)}</span></td>
      <td>${escapeHtml(item.name || "—")}</td>
      <td class="mono">${item.username ? "@" + escapeHtml(item.username) : "—"}</td>
      <td>${escapeHtml(item.location || "—")}</td>
      <td class="mono">${escapeHtml(item.joined || "—")}</td>
      <td class="mono">${escapeHtml(item.lastActive || "—")}</td>
      <td class="small">${item.url ? `<a class="signal-link" href="${escapeHtml(item.url)}" target="_blank" rel="noopener">Open</a>` : escapeHtml(item.extra?.accountType || item.extra?.method || "Exists")}</td>
    </tr>
  `).join("") || `<tr><td colspan="8" class="muted center">No matching found sources.</td></tr>`;
}

function renderResult(r) {
  currentResult = r;
  document.getElementById("optedOutBanner").classList.add("hidden");
  document.getElementById("resultsContainer").classList.remove("hidden");

  const s = r.synthesis || {};
  const avBox = document.getElementById("resultAvatarBox");
  avBox.innerHTML = s.avatar
    ? `<img src="${escapeHtml(s.avatar)}" alt="Avatar" />`
    : `<span>${escapeHtml((s.name || r.email)[0].toUpperCase())}</span>`;

  document.getElementById("resultName").textContent = s.name || (s.usernames?.[0] ? `@${s.usernames[0]}` : "Unattributed Identity");
  document.getElementById("resultEmail").textContent = r.email;
  document.getElementById("resultProviderBadge").textContent = r.anatomy?.provider || "Email";
  document.getElementById("resultDisposableBadge").classList.toggle("hidden", !r.anatomy?.isDisposable);
  document.getElementById("resultRoleBadge").classList.toggle("hidden", !r.anatomy?.isRole);
  document.getElementById("resultBio").textContent = s.bio || "";

  const tags = [];
  if (s.company) tags.push(`Company: ${s.company}`);
  if (s.location) tags.push(`Location: ${s.location}`);
  if (r.dns?.mailHost) tags.push(`MX: ${r.dns.mailHost}`);
  if (r.dns?.dmarcPolicy) tags.push(`DMARC: p=${r.dns.dmarcPolicy}`);
  if (r.durationMs) tags.push(`Time: ${(r.durationMs / 1000).toFixed(1)}s`);
  document.getElementById("resultMetaTags").innerHTML = tags.map(t => `<span class="meta-tag">${escapeHtml(t)}</span>`).join("");

  const circle = document.getElementById("riskGaugeCircle");
  const circ = 264;
  const score = Number(s.score || 0);
  circle.style.strokeDashoffset = String(circ - (score / 100) * circ);
  circle.style.stroke = score >= 70 ? "#ef4444" : score >= 35 ? "#f59e0b" : "#10b981";
  document.getElementById("riskScoreVal").textContent = String(score);

  const foundProfiles = (r.profiles || []).filter(p => p.found);
  const foundAccounts = (r.accounts || []).filter(a => a.exists);
  const totalFound = foundProfiles.length + foundAccounts.length;
  document.getElementById("signalsCountLabel").textContent = `${totalFound} accounts`;
  document.getElementById("activeSinceLabel").textContent = s.activeSince || "—";
  document.getElementById("latestActivityLabel").textContent = s.latestActivity || "—";
  document.getElementById("breachesCountLabel").textContent = String(r.breaches?.total || 0);

  document.getElementById("tabSourcesCnt").textContent = String(totalFound);
  document.getElementById("tabBreachCnt").textContent = String(r.breaches?.total || 0);
  document.getElementById("tabPivotCnt").textContent = String((r.pivots || []).filter(p => p.found).length);

  // Summary Strip Cards (BehindTheEmail style)
  const holehePills = foundAccounts.map(a => `<a class="sum-pill acc" href="${escapeHtml(a.url || "#")}" target="_blank" rel="noopener">${escapeHtml(a.platform)}</a>`).join("");
  document.getElementById("summaryCardsGrid").innerHTML = `
    <div class="sum-card">
      <h4>Profile Pictures (${(s.avatars || []).length})</h4>
      <div class="sum-avatars">
        ${(s.avatars || []).length ? s.avatars.map(av => `<img class="sum-av" src="${escapeHtml(av.url)}" title="${escapeHtml(av.source)}" alt="" />`).join("") : `<span class="muted small">None found</span>`}
      </div>
    </div>
    <div class="sum-card">
      <h4>Names &amp; Usernames (${(s.names || []).length + (s.usernames || []).length})</h4>
      <div class="sum-pills">
        ${(s.names || []).map(n => `<span class="sum-pill">${escapeHtml(n)}</span>`).join("")}
        ${(s.usernames || []).map(u => `<span class="sum-pill mono">@${escapeHtml(u)}</span>`).join("")}
        ${!(s.names || []).length && !(s.usernames || []).length ? `<span class="muted small">None found</span>` : ""}
      </div>
    </div>
    <div class="sum-card">
      <h4>Locations &amp; Links (${(s.locations || []).length + (s.links || []).length})</h4>
      <div class="sum-pills">
        ${(s.locations || []).map(l => `<span class="sum-pill">${escapeHtml(l)}</span>`).join("")}
        ${(s.links || []).slice(0, 4).map(lnk => `<a class="sum-pill" href="${escapeHtml(lnk)}" target="_blank" rel="noopener">${escapeHtml(lnk.replace(/^https?:\/\//, "").slice(0, 32))}</a>`).join("")}
        ${!(s.locations || []).length && !(s.links || []).length ? `<span class="muted small">None found</span>` : ""}
      </div>
    </div>
    <div class="sum-card">
      <h4>Has Accounts (${foundAccounts.length})</h4>
      <div class="sum-pills">
        ${holehePills || `<span class="muted small">Run Standard/Deep mode with backend</span>`}
      </div>
    </div>
  `;

  // Brief
  document.getElementById("synthesisModeBadge").textContent = s.aiEnhanced ? "Gemini AI Enhanced" : "Live Correlation";
  document.getElementById("synthesisSummary").textContent = s.summary || "";
  document.getElementById("synthesisHighlights").innerHTML = (s.highlights || []).map(h => `<li>${escapeHtml(h)}</li>`).join("");
  document.getElementById("synthesisRecommendations").innerHTML = (s.recs || []).map(rec => `<li>${escapeHtml(rec)}</li>`).join("");

  renderFilteredSources();

  // Breaches
  const b = r.breaches || { total: 0, pastes: 0, dataClasses: [], breaches: [], riskLabel: "Clean" };
  document.getElementById("breachSummaryBanner").innerHTML = `
    <div class="card-head">
      <div>
        <h3>XposedOrNot Exposure Summary</h3>
        <p class="muted small">${b.note ? escapeHtml(b.note) : `Found ${b.total} breach(es) and ${b.pastes} paste(s).`}</p>
      </div>
      <span class="badge ${b.total > 0 ? "badge-danger" : "badge-success"}">${escapeHtml(b.riskLabel)} Risk</span>
    </div>
    ${(b.dataClasses || []).length ? `<div class="data-tags">${b.dataClasses.map(c => `<span class="data-tag">${escapeHtml(c)}</span>`).join("")}</div>` : ""}
  `;
  document.getElementById("breachList").innerHTML = (b.breaches || []).length
    ? b.breaches.map(item => `
      <div class="breach-item">
        <div class="breach-top">
          <div class="breach-title-group">
            ${item.logo ? `<img class="breach-logo" src="${escapeHtml(item.logo)}" alt="" />` : ""}
            <div>
              <strong>${escapeHtml(item.name)}</strong>
              <div class="small muted">${escapeHtml(item.domain || "")} ${item.industry ? "· " + escapeHtml(item.industry) : ""}</div>
            </div>
          </div>
          <div class="small mono">${escapeHtml(item.date || "")} ${item.records ? `· ${Number(item.records).toLocaleString()} records` : ""}</div>
        </div>
        ${item.details ? `<p class="small">${escapeHtml(item.details)}</p>` : ""}
        ${(item.exposedData || []).length ? `<div class="data-tags">${item.exposedData.map(d => `<span class="data-tag">${escapeHtml(d)}</span>`).join("")}</div>` : ""}
      </div>
    `).join("")
    : `<div class="card muted">Zero breaches indexed for this email address.</div>`;

  // Anatomy & DNS & Website
  const a = r.anatomy || {};
  document.getElementById("anatomyKvList").innerHTML = [
    ["Original Email", a.original],
    ["Normalized Email", a.normalized],
    ["Email Pattern", a.pattern || "—"],
    ["Provider", a.provider],
    ["Disposable Domain", a.isDisposable ? "Yes (Risk)" : "No"],
    ["Role-Based Inbox", a.isRole ? "Yes" : "No"],
    ["MD5 Hash", a.md5],
    ["SHA-256 Hash", (a.sha256 || "").slice(0, 24) + "..."]
  ].map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><span class="mono">${escapeHtml(v)}</span></div>`).join("");

  const gvBox = document.getElementById("gmailVariantsBox");
  if ((a.gmailVariants || []).length) {
    gvBox.classList.remove("hidden");
    document.getElementById("gmailVariantsChips").innerHTML = a.gmailVariants
      .map(v => `<button type="button" class="sample-chip" data-scan="${escapeHtml(v)}">${escapeHtml(v)}</button>`).join("");
  } else {
    gvBox.classList.add("hidden");
  }

  const d = r.dns || {};
  document.getElementById("dnsKvList").innerHTML = [
    ["Domain", d.domain],
    ["Mail Host", d.mailHost],
    ["Can Receive Email", d.hasMx ? "Yes" : "No"],
    ["Deliverability Grade", d.grade],
    ["SPF Record", d.spf ? "Present" : "Missing"],
    ["DMARC Policy", d.dmarc ? `Present (p=${d.dmarcPolicy || "?"})` : "Missing"],
    ["BIMI Logo", d.bimi ? "Published" : "Not Published"],
    ["A Records", (d.aRecords || []).join(", ") || "None"]
  ].map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><span class="mono">${escapeHtml(v)}</span></div>`).join("");

  document.getElementById("mxList").innerHTML = (d.mxRecords || []).length
    ? d.mxRecords.map(m => `<div class="mx-row"><span>PRIO ${m.priority}</span><span>${escapeHtml(m.host)}</span></div>`).join("")
    : `<div class="muted small">No MX records resolved.</div>`;

  const w = d.website || {};
  const webCard = document.getElementById("websitePreviewCard");
  if (w.url) {
    webCard.classList.remove("hidden");
    webCard.innerHTML = `
      <div class="card-head"><h3>Organization Website (${escapeHtml(d.domain)})</h3><a class="signal-link" href="${escapeHtml(w.url)}" target="_blank" rel="noopener">${escapeHtml(w.url)}</a></div>
      <div class="web-preview">
        ${w.previewImage ? `<img src="${escapeHtml(w.previewImage)}" alt="Website Preview" />` : ""}
        <div>
          <strong>${escapeHtml(w.title || d.domain)}</strong>
          <p class="small muted">${escapeHtml(w.description || "")}</p>
        </div>
      </div>
    `;
  } else {
    webCard.classList.add("hidden");
  }

  // Handle Pivots
  document.getElementById("pivotedHandlesText").textContent = r.pivotHandle ? `@${r.pivotHandle}` : "No handle extracted";
  document.getElementById("pivotsGrid").innerHTML = (r.pivots || []).length
    ? [...r.pivots].sort((a, b) => Number(b.found) - Number(a.found)).map(p => `
      <div class="signal-card ${p.found ? "found" : ""}">
        <div class="signal-top">
          <div class="signal-title">
            ${p.avatar ? `<img class="signal-mini-avatar" src="${escapeHtml(p.avatar)}" alt="" />` : ""}
            <span>${escapeHtml(p.platform)}</span>
          </div>
          <span class="badge ${p.found ? "badge-success" : ""}">${p.found ? "MATCH" : "Not Found"}</span>
        </div>
        ${p.url && p.found ? `<a class="signal-link" href="${escapeHtml(p.url)}" target="_blank" rel="noopener">${escapeHtml(p.url)}</a>` : ""}
        <div class="signal-details">${escapeHtml(p.meta || (p.found ? "Profile active" : "No user found"))}</div>
      </div>
    `).join("")
    : `<div class="card muted">Switch to Standard or Deep mode to run cross-platform handle correlation.</div>`;
}

// ---------- HISTORY & OPT-OUT ----------
function renderHistory() {
  const list = getHistory();
  document.getElementById("historyCount").textContent = String(list.length);
  const q = (document.getElementById("historyFilterInput").value || "").trim().toLowerCase();
  const filtered = q ? list.filter(x => x.email.includes(q) || (x.synthesis?.name || "").toLowerCase().includes(q)) : list;
  const tbody = document.getElementById("historyTableBody");
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted center">No saved lookups yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered.map(item => `
    <tr>
      <td class="mono">${escapeHtml(item.email)}</td>
      <td>${escapeHtml(item.synthesis?.name || "—")}</td>
      <td>${(item.profiles || []).filter(p => p.found).length + (item.accounts || []).filter(a => a.exists).length}</td>
      <td>${item.breaches?.total || 0}</td>
      <td><span class="badge ${item.synthesis?.score >= 70 ? "badge-danger" : item.synthesis?.score >= 35 ? "badge-warn" : "badge-success"}">${item.synthesis?.score || 0}/100</span></td>
      <td class="small muted">${new Date(item.scannedAt).toLocaleString()}</td>
      <td><button type="button" class="btn-secondary" data-open-id="${escapeHtml(item.id)}">View</button></td>
    </tr>
  `).join("");
}

function renderOptOuts() {
  const list = getOptOuts();
  const box = document.getElementById("optOutList");
  box.innerHTML = list.length ? list.map(o => `
    <div class="optout-item">
      <div><div class="mono">${escapeHtml(o.email)}</div><div class="small muted">${escapeHtml(o.reason || "Privacy opt-out")}</div></div>
      <button type="button" class="btn-secondary" data-restore-email="${escapeHtml(o.email)}">Restore</button>
    </div>
  `).join("") : `<div class="muted small">No addresses currently suppressed.</div>`;
}

// ---------- SCAN FLOW ----------
function switchMainTab(tabName) {
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === `tab-${tabName}`));
}

async function startScan(email) {
  const clean = email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) return;
  if (getOptOuts().some(o => o.email === clean)) {
    document.getElementById("resultsContainer").classList.add("hidden");
    document.getElementById("optedOutText").textContent = `${clean} is on your Claim / Opt-Out suppression list.`;
    document.getElementById("optedOutBanner").classList.remove("hidden");
    return;
  }

  switchMainTab("lookup");
  document.getElementById("emailInput").value = clean;
  const liveCard = document.getElementById("liveProgressCard");
  const chips = document.getElementById("streamChips");
  const bar = document.getElementById("liveProgressBar");
  const spinner = document.getElementById("scanSpinner");
  const timerEl = document.getElementById("liveTimer");

  liveCard.classList.remove("hidden");
  document.getElementById("resultsContainer").classList.add("hidden");
  document.getElementById("optedOutBanner").classList.add("hidden");
  chips.innerHTML = "";
  bar.style.width = "5%";
  spinner.classList.remove("hidden");
  document.getElementById("scanBtn").disabled = true;

  const t0 = performance.now();
  const iv = setInterval(() => { timerEl.textContent = `${((performance.now() - t0) / 1000).toFixed(1)}s`; }, 100);

  const backendBase = getBackendBase();
  if (!backendBase) {
    clearInterval(iv);
    spinner.classList.add("hidden");
    document.getElementById("scanBtn").disabled = false;
    document.getElementById("liveStatusTitle").textContent = "Backend URL not configured";
    document.getElementById("liveStatusSub").textContent = "Open API & Settings and set your Render.com backend URL.";
    return;
  }

  let totalHolehe = 1;
  let checkedHolehe = 0;

  try {
    const res = await streamViaBackend(
      backendBase,
      clean,
      currentMode,
      document.getElementById("normalizeGmailCheck").checked,
      (evName, payload) => {
        if (evName === "init") {
          totalHolehe = Math.max(1, payload.totalHolehe || 1);
          document.getElementById("liveStatusTitle").textContent = `Streaming OSINT for ${payload.email}...`;
        } else if (evName === "dns") {
          const sp = document.createElement("span");
          sp.className = `stream-chip ${payload.hasMx ? "hit" : ""}`;
          sp.textContent = `DNS: ${payload.mailHost}`;
          chips.appendChild(sp);
        } else if (evName === "profile") {
          const sp = document.createElement("span");
          sp.className = `stream-chip ${payload.found ? "hit" : ""}`;
          sp.textContent = `${payload.found ? "✓" : "·"} ${payload.source}`;
          chips.appendChild(sp);
        } else if (evName === "breaches") {
          const sp = document.createElement("span");
          sp.className = `stream-chip ${payload.total > 0 ? "hit" : ""}`;
          sp.textContent = `Breaches: ${payload.total}`;
          chips.appendChild(sp);
        } else if (evName === "account") {
          checkedHolehe = payload.checked || (checkedHolehe + 1);
          const pct = Math.min(96, 15 + Math.round((checkedHolehe / totalHolehe) * 80));
          bar.style.width = `${pct}%`;
          document.getElementById("liveStatusSub").textContent = `Holehe checks: ${checkedHolehe}/${totalHolehe} (${payload.account.platform})`;
          if (payload.account.exists) {
            const sp = document.createElement("span");
            sp.className = "stream-chip hit";
            sp.textContent = `✓ ${payload.account.platform}`;
            chips.appendChild(sp);
          }
        }
      }
    );

    clearInterval(iv);
    spinner.classList.add("hidden");
    bar.style.width = "100%";
    document.getElementById("liveStatusTitle").textContent = `Completed in ${((performance.now() - t0) / 1000).toFixed(2)}s`;
    document.getElementById("liveStatusSub").textContent = `Checked ${res.holeheChecked || 0} Holehe platforms + 10 deep modules`;
    saveToHistory(res);
    renderResult(res);
  } catch (err) {
    clearInterval(iv);
    spinner.classList.add("hidden");
    document.getElementById("liveStatusTitle").textContent = "Scan Error";
    document.getElementById("liveStatusSub").textContent = err.message;
  } finally {
    document.getElementById("scanBtn").disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("mainNav").addEventListener("click", e => {
    const btn = e.target.closest(".nav-btn");
    if (btn) switchMainTab(btn.dataset.tab);
  });

  document.querySelectorAll(".mode-pill").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mode-pill").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      currentMode = btn.dataset.mode;
    });
  });

  document.getElementById("resultSubtabs").addEventListener("click", e => {
    const btn = e.target.closest(".subtab");
    if (!btn) return;
    document.querySelectorAll(".subtab").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".subtab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`subtab-${btn.dataset.subtab}`).classList.add("active");
  });

  document.getElementById("categoryPills").addEventListener("click", e => {
    const btn = e.target.closest(".cat-pill");
    if (!btn) return;
    document.querySelectorAll(".cat-pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeCategory = btn.dataset.cat;
    renderFilteredSources();
  });
  document.getElementById("sourceSearchInput").addEventListener("input", renderFilteredSources);
  document.getElementById("viewGridBtn").addEventListener("click", () => {
    activeView = "grid";
    document.getElementById("viewGridBtn").classList.add("active");
    document.getElementById("viewTableBtn").classList.remove("active");
    document.getElementById("sourcesGridView").classList.remove("hidden");
    document.getElementById("sourcesTableView").classList.add("hidden");
  });
  document.getElementById("viewTableBtn").addEventListener("click", () => {
    activeView = "table";
    document.getElementById("viewTableBtn").classList.add("active");
    document.getElementById("viewGridBtn").classList.remove("active");
    document.getElementById("sourcesTableView").classList.remove("hidden");
    document.getElementById("sourcesGridView").classList.add("hidden");
  });

  document.getElementById("lookupForm").addEventListener("submit", e => {
    e.preventDefault();
    startScan(document.getElementById("emailInput").value);
  });
  document.querySelectorAll(".sample-chip").forEach(ch => ch.addEventListener("click", () => startScan(ch.dataset.email)));
  document.getElementById("gmailVariantsChips").addEventListener("click", e => {
    const btn = e.target.closest("[data-scan]");
    if (btn) startScan(btn.dataset.scan);
  });

  // Exports
  document.getElementById("openApiJsonBtn").addEventListener("click", () => {
    if (!currentResult) return;
    const base = getBackendBase() || "https://behindthemail-api.onrender.com";
    window.open(`${base}/api/lookup?email=${encodeURIComponent(currentResult.email)}&mode=${encodeURIComponent(currentResult.mode || "standard")}&pretty=true`, "_blank", "noopener");
  });
  document.getElementById("exportPdfBtn").addEventListener("click", () => window.print());
  document.getElementById("exportJsonBtn").addEventListener("click", () => {
    if (!currentResult) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(currentResult, null, 2)], { type: "application/json" }));
    a.download = `behindthemail_${currentResult.email}.json`;
    a.click();
  });
  document.getElementById("exportCsvBtn").addEventListener("click", () => {
    if (!currentResult) return;
    const rows = [["Source", "Category", "Status", "Username", "URL"]];
    getMergedSources(currentResult).forEach(s => rows.push([s.platform, s.category, s.found ? "Found" : "Not Found", s.username || "", s.url || ""]));
    const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    a.download = `behindthemail_${currentResult.email}.csv`;
    a.click();
  });
  document.getElementById("exportXlsxBtn").addEventListener("click", async () => {
    if (!currentResult) return;
    const base = getBackendBase();
    if (!base) return;
    const r = await fetch(`${base}/api/v1/export/xlsx`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(currentResult),
    });
    if (r.ok) {
      const blob = await r.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `behindthemail_${currentResult.email}.xlsx`;
      a.click();
    }
  });

  // Bulk
  document.getElementById("runBulkBtn").addEventListener("click", async () => {
    const base = getBackendBase();
    if (!base) return;
    const raw = document.getElementById("bulkInput").value;
    const emails = [...new Set(raw.split(/[\n,;]+/).map(s => s.trim().toLowerCase()).filter(s => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)))].slice(0, 25);
    if (!emails.length) return;
    bulkResults = [];
    const tbody = document.getElementById("bulkTableBody");
    tbody.innerHTML = "";
    document.getElementById("runBulkBtn").disabled = true;
    for (let i = 0; i < emails.length; i++) {
      document.getElementById("bulkStatusText").textContent = `Scanning ${i + 1} / ${emails.length}: ${emails[i]}`;
      try {
        const r = await fetch(`${base}/api/v1/lookup`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: emails[i], mode: "quick" })
        });
        if (r.ok) {
          const data = await r.json();
          bulkResults.push(data);
          saveToHistory(data);
          const cnt = (data.profiles || []).filter(p => p.found).length + (data.accounts || []).filter(a => a.exists).length;
          tbody.innerHTML += `<tr><td class="mono">${escapeHtml(data.email)}</td><td>${escapeHtml(data.dns?.mailHost || "")}</td><td>${escapeHtml(data.synthesis?.name || "—")}</td><td>${cnt}</td><td>${data.breaches?.total || 0}</td><td>${data.synthesis?.score || 0}/100</td><td><button type="button" class="btn-secondary" data-open-id="${escapeHtml(data.id)}">Open</button></td></tr>`;
        }
      } catch {}
    }
    document.getElementById("bulkStatusText").textContent = `Completed ${emails.length} lookup(s).`;
    document.getElementById("runBulkBtn").disabled = false;
    document.getElementById("exportBulkCsvBtn").disabled = bulkResults.length === 0;
  });

  document.getElementById("exportBulkCsvBtn").addEventListener("click", () => {
    const rows = [["Email", "Provider", "MX Host", "Identity", "Found", "Breaches", "Risk Score"]];
    bulkResults.forEach(r => rows.push([r.email, r.anatomy?.provider, r.dns?.mailHost, r.synthesis?.name || "", (r.profiles || []).filter(p => p.found).length + (r.accounts || []).filter(a => a.exists).length, r.breaches?.total || 0, r.synthesis?.score || 0]));
    const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    a.download = "behindthemail_bulk.csv";
    a.click();
  });

  document.body.addEventListener("click", e => {
    const btn = e.target.closest("[data-open-id]");
    if (btn) {
      const item = getHistory().find(x => x.id === btn.dataset.openId) || bulkResults.find(x => x.id === btn.dataset.openId);
      if (item) {
        switchMainTab("lookup");
        document.getElementById("liveProgressCard").classList.add("hidden");
        renderResult(item);
      }
    }
  });

  document.getElementById("historyFilterInput").addEventListener("input", renderHistory);
  document.getElementById("clearHistoryBtn").addEventListener("click", () => { localStorage.removeItem(LS_HISTORY); renderHistory(); });

  document.getElementById("claimForm").addEventListener("submit", e => {
    e.preventDefault();
    const em = document.getElementById("claimEmailInput").value.trim().toLowerCase();
    const reason = document.getElementById("claimReasonInput").value.trim();
    if (!em) return;
    const list = getOptOuts().filter(o => o.email !== em);
    list.unshift({ email: em, reason: reason || "Privacy opt-out", at: new Date().toISOString() });
    localStorage.setItem(LS_OPTOUT, JSON.stringify(list));
    document.getElementById("claimForm").reset();
    renderOptOuts();
  });
  document.getElementById("optOutList").addEventListener("click", e => {
    const btn = e.target.closest("[data-restore-email]");
    if (!btn) return;
    localStorage.setItem(LS_OPTOUT, JSON.stringify(getOptOuts().filter(o => o.email !== btn.dataset.restoreEmail)));
    renderOptOuts();
  });

  const s = getSettings();
  document.getElementById("backendUrlInput").value = s.backendUrl || getBackendBase();
  document.getElementById("geminiKeyInput").value = s.geminiKey || "";
  document.getElementById("ghuntCredsInput").value = s.ghuntCreds || "";
  document.getElementById("settingsForm").addEventListener("submit", e => {
    e.preventDefault();
    localStorage.setItem(LS_SETTINGS, JSON.stringify({
      backendUrl: document.getElementById("backendUrlInput").value.trim(),
      geminiKey: document.getElementById("geminiKeyInput").value.trim(),
      ghuntCreds: document.getElementById("ghuntCredsInput").value.trim(),
    }));
    const msg = document.getElementById("settingsSavedMsg");
    msg.textContent = "Settings saved locally.";
    msg.style.color = "#6ee7b7";
  });
  document.getElementById("copyCurlBtn").addEventListener("click", async () => {
    const base = getBackendBase() || "https://behindthemail-api.onrender.com";
    const cmd = `curl -s "${base}/api/lookup?email=rajendrakantha@gmail.com&pretty=true"`;
    try { await navigator.clipboard.writeText(cmd); } catch {}
    const msg = document.getElementById("settingsSavedMsg");
    msg.textContent = `Copied: ${cmd}`;
    msg.style.color = "#6ee7b7";
  });
  document.getElementById("testBackendBtn").addEventListener("click", async () => {
    const msg = document.getElementById("settingsSavedMsg");
    const url = document.getElementById("backendUrlInput").value.trim().replace(/\/+$/, "");
    if (!url) { msg.textContent = "Enter backend URL first."; return; }
    msg.textContent = "Testing...";
    try {
      const r = await fetch(`${url}/api/v1/health`);
      const d = await r.json();
      msg.textContent = r.ok ? `Connected! GHunt: ${d.ghunt_configured ? "Configured" : "Passive"} · Gemini: ${d.gemini_configured ? "Yes" : "No"}` : `HTTP ${r.status}`;
      msg.style.color = r.ok ? "#6ee7b7" : "#fca5a5";
    } catch (e) {
      msg.textContent = `Connection failed: ${e.message}`;
      msg.style.color = "#fca5a5";
    }
  });
  document.getElementById("testGhuntBtn").addEventListener("click", async () => {
    const msg = document.getElementById("settingsSavedMsg");
    const url = (document.getElementById("backendUrlInput").value.trim() || getBackendBase() || "https://behindthemail-api.onrender.com").replace(/\/+$/, "");
    const creds = document.getElementById("ghuntCredsInput").value.trim();
    if (!creds) { msg.textContent = "Paste GHunt creds.m base64, JSON, or Google cookies first."; msg.style.color = "#fcd34d"; return; }
    msg.textContent = "Testing GHunt session with Google...";
    try {
      const r = await fetch(`${url}/api/v1/ghunt/test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ creds })
      });
      const d = await r.json();
      if (d.upgraded_creds_m) {
        document.getElementById("ghuntCredsInput").value = d.upgraded_creds_m;
        const cur = getSettings();
        localStorage.setItem(LS_SETTINGS, JSON.stringify({ ...cur, ghuntCreds: d.upgraded_creds_m }));
      }
      msg.textContent = d.ok ? d.message : (d.message || d.error || "GHunt session invalid.");
      msg.style.color = d.ok ? "#6ee7b7" : "#fca5a5";
    } catch (e) {
      msg.textContent = `GHunt test failed: ${e.message}`;
      msg.style.color = "#fca5a5";
    }
  });

  renderHistory();
  renderOptOuts();
});
