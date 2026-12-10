let latestData = null;
let currentLang = "zh";
let currentView = "overview";
let auditFilter = "all";
let toastTimer = null;
let pendingConfirmFn = null;
let folderTarget = "workspace";
let fpState = { current: "", parent: "", is_drives: false, dirs: [] };
let obSelectedMode = "power";
let hdImportMode = "auto";
let haTab = "form";
let activeDiffCpId = "";
let discoveredSources = [];
let consecutiveFetchFailures = 0;
let isGatewayOffline = false;

const MAX_OPEN_JOBS = 40;
const MAX_OPEN_AUDIT = 60;
const MAX_PROC_DRAFTS = 30;
const MAX_OPEN_MEM = 40;
const openJobIds = new Set();
const openAuditKeys = new Set();
const openMemIds = new Set();
const procDrafts = new Map();

let pairingState = { code: "", alias: "", expiresAtMs: 0, timer: null };
let hubPresets = null;
let hubPresetsLoading = false;
let hubPresetsError = "";
const addingPresets = new Set();

let memorySubTab = "memory";
let memLoaded = false;
let memLoading = false;
let memStale = false;
let memError = "";
let memItems = [];
let memScopes = [];
let memStats = {};
let memSearchTimer = null;
let memReqSeq = 0;

let collabLoaded = false;
let collabLoading = false;
let collabStale = false;
let collabError = "";
let collabPosts = [];
let collabThreads = [];
let collabLeases = [];
let collabFetchedAtMs = 0;
let collabFilterThread = "";
let collabReqSeq = 0;
let lastMemSummarySig = "";
const boardDraft = { scope: "global", thread_id: "default", kind: "directive", to_author: "", body: "" };
let activeGrantFamilyId = "";
let memDialogState = { mode: "create", id: "", seq: 0 };

let lastSig = {
  ovModes: "", glance: "", oauth: "",
  mounts: "", hub: "", hubPresets: "", procsList: "", jobs: "",
  checkpoints: "", audit: "", obModes: "",
  memList: "", collabPosts: "", collabLeases: "", collabThreads: ""
};

try {
  const savedLang = localStorage.getItem("gembridge-lang");
  if (savedLang === "en" || savedLang === "zh") currentLang = savedLang;
  const savedView = localStorage.getItem("gembridge-view");
  if (["overview", "workspace", "hub", "nodes", "memory", "runtime", "activity"].includes(savedView)) currentView = savedView;
  const savedMemTab = localStorage.getItem("gembridge-mem-tab");
  if (savedMemTab === "memory" || savedMemTab === "board") memorySubTab = savedMemTab;
} catch (e) {}

function tr() { return I18N[currentLang] || I18N.zh; }

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function addCappedSet(set, key, maxSize) {
  if (!key) return;
  set.delete(key);
  set.add(key);
  while (set.size > maxSize) {
    const first = set.values().next().value;
    if (first === undefined) break;
    set.delete(first);
  }
}

function pruneSetTo(set, allowedSet, maxSize) {
  for (const k of Array.from(set)) {
    if (!allowedSet.has(k)) set.delete(k);
  }
  while (set.size > maxSize) {
    const first = set.values().next().value;
    if (first === undefined) break;
    set.delete(first);
  }
}

function setCappedMap(map, key, val, maxSize) {
  if (!key) return;
  map.delete(key);
  map.set(key, val);
  while (map.size > maxSize) {
    const first = map.keys().next().value;
    if (first === undefined) break;
    map.delete(first);
  }
}

function pruneMapTo(map, allowedSet, maxSize) {
  for (const k of Array.from(map.keys())) {
    if (!allowedSet.has(k)) map.delete(k);
  }
  while (map.size > maxSize) {
    const first = map.keys().next().value;
    if (first === undefined) break;
    map.delete(first);
  }
}

async function copyText(text) {
  const str = String(text ?? "");
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(str);
      return;
    } catch (e) {}
  }
  const host = document.querySelector("dialog[open]") || document.body;
  const ta = document.createElement("textarea");
  ta.value = str;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  host.appendChild(ta);
  try {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, str.length);
    const ok = document.execCommand("copy");
    if (!ok) throw new Error("Clipboard unavailable");
  } finally {
    ta.remove();
  }
}

function effectiveProfile(d) {
  if (!d) return "standard";
  if (d.security_profile === "power" || d.security_profile === "standard" || d.security_profile === "readonly") {
    return d.security_profile;
  }
  if (d.read_only) return "readonly";
  if (d.allow_shell) return "power";
  return "standard";
}

function normalizeMounts(d) {
  if (!d) return [];
  if (Array.isArray(d.extra_mounts)) {
    return d.extra_mounts.map(m => ({
      alias: String(m.alias || ""),
      path: String(m.path || ""),
      mode: String(m.mode || "rw").toLowerCase() === "ro" ? "ro" : "rw"
    })).filter(m => m.alias && m.path);
  }
  return Object.entries(d.extra_roots || {}).map(([alias, path]) => ({
    alias: String(alias),
    path: String(path),
    mode: "rw"
  }));
}

function normalizeHub(d) {
  const h = (d && (d.mcp_hub || d.hub)) || {};
  const servers = Array.isArray(h.servers) ? h.servers : [];
  const total = typeof h.total_bridged_tools === "number"
    ? h.total_bridged_tools
    : servers.reduce((acc, s) => acc + (s.enabled ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);
  return { servers, total_bridged_tools: total };
}

function applyTheme(t, persist) {
  if (t !== "light" && t !== "sage" && t !== "dark") t = "light";
  document.documentElement.dataset.theme = t;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = (t === "dark") ? "dark" : "light";
  document.querySelectorAll("[data-theme-btn]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.themeBtn === t));
  });
  if (persist) {
    try { localStorage.setItem("gembridge-theme", t); } catch (e) {}
  }
}

function setLang(lang) {
  currentLang = (lang === "en") ? "en" : "zh";
  try { localStorage.setItem("gembridge-lang", currentLang); } catch (e) {}
  resetSigs();
  applyStaticLabels();
  if (latestData) render(latestData);
  renderHubPresets();
  renderMemoryList();
  renderCollabLeases();
  renderCollabThreads();
  renderCollabPosts();
}

function resetSigs() {
  Object.keys(lastSig).forEach(k => { lastSig[k] = ""; });
}

function setView(v) {
  if (!["overview", "workspace", "hub", "nodes", "memory", "runtime", "activity"].includes(v)) v = "overview";
  currentView = v;
  try { localStorage.setItem("gembridge-view", v); } catch (e) {}
  syncVisibleView();
  if (v === "hub" && hubPresets === null && !hubPresetsLoading) {
    loadHubPresets(false);
  }
  if (v === "nodes") {
    loadNodesView();
  }
  if (v === "memory") {
    syncMemorySubTabUI();
    ensureMemoryViewLoaded();
  }
}

function syncVisibleView() {
  const isSetup = !!(latestData && latestData.setup_required);
  document.getElementById("view-onboarding").hidden = !isSetup;
  ["overview", "workspace", "hub", "nodes", "memory", "runtime", "activity"].forEach(v => {
    const sec = document.getElementById("view-" + v);
    if (sec) sec.hidden = isSetup || (currentView !== v);
  });
  document.querySelectorAll(".nav-btn").forEach(b => {
    if (!isSetup && b.dataset.view === currentView) {
      b.setAttribute("aria-current", "page");
    } else {
      b.removeAttribute("aria-current");
    }
    b.disabled = isSetup;
  });
}

function setText(id, txt) {
  const el = document.getElementById(id);
  if (el) el.textContent = txt;
}

function setConnectionState(offline) {
  isGatewayOffline = !!offline;
  const badge = document.getElementById("rail-offline-badge");
  if (badge) {
    badge.textContent = tr().offlineBadge;
    badge.hidden = !isGatewayOffline;
  }
  const railDot = document.getElementById("rail-dot");
  if (railDot && isGatewayOffline) {
    railDot.className = "dot offline";
  }
}

function applyStaticLabels() {
  const L = tr();
  document.title = L.title;
  document.documentElement.lang = currentLang === "zh" ? "zh-CN" : "en";
  Object.entries(L.nav).forEach(([k, v]) => setText("nav-lbl-" + k, v));
  document.querySelector('[data-theme-btn="light"]').textContent = L.themes.light;
  document.querySelector('[data-theme-btn="sage"]').textContent = L.themes.sage;
  document.querySelector('[data-theme-btn="dark"]').textContent = L.themes.dark;
  document.querySelectorAll("[data-lang-btn]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.langBtn === currentLang));
  });
  setText("rail-lock-note", L.railLock);
  setText("rail-offline-badge", L.offlineBadge);

  // Onboarding
  setText("ob-title", L.obTitle);
  setText("ob-sub", L.obSub);
  setText("ob-s1-title", L.obS1Title);
  setText("ob-s1-desc", L.obS1Desc);
  document.getElementById("ob-ws-input").placeholder = L.obS1Ph;
  setText("ob-browse-btn", L.browse);
  setText("ob-s2-title", L.obS2Title);
  setText("ob-s2-desc", L.obS2Desc);
  setText("ob-submit-btn", L.obSubmit);

  // Overview
  setText("ov-title", L.ovTitle);
  setText("nodes-title", L.nodesTitle);
  setText("btn-probe-all-nodes", nodesProbingAll ? L.nodesProbingBtn : L.nodesProbeAllBtn);
  setText("btn-refresh-nodes", L.refreshNow);
  setText("nodes-wildcard-warn-text", L.nodesWildcardWarn);
  setText("edge-ks-title", L.edgeKsTitle);
  setText("btn-edge-ks-revoke", L.edgeKsRevoke);
  setText("node-pairing-hint", L.nodesPairHint);
  setText("btn-node-pair", L.nodesPairBtn);
  setText("btn-copy-node-cmd", L.nodesCopyCmdBtn);
  setText("btn-copy-node-code", L.nodesCopyCodeBtn);
  setText("node-guide-summary", L.nodesGuideSummary);
  setText("node-guide-tab-reverse", L.nodesGuideTabReverse);
  setText("btn-copy-node-guide", L.nodesCopyGuideBtn);
  setText("nodes-list-title", L.nodesListTitle);
  setText("nodes-grants-title", L.nodesGrantsTitle);
  setText("nodes-grants-sub", L.nodesGrantsSub);
  setText("nodes-quiet-note", L.nodesQuietNote);
  const ngSteps = document.getElementById("node-guide-steps");
  if (ngSteps && Array.isArray(L.nodesGuideSteps)) {
    ngSteps.innerHTML = L.nodesGuideSteps.map(s => "<li>" + esc(s) + "</li>").join("");
  }
  const npId = document.getElementById("node-pair-id");
  if (npId) npId.placeholder = L.nodesPairIdPh;
  const npAl = document.getElementById("node-pair-alias");
  if (npAl) npAl.placeholder = L.nodesPairAliasPh;
  renderNodePairState();
  renderNodeGuideSnippet();
  if (latestNodesData) renderNodesView(latestNodesData);
  setText("ov-sub", L.ovSub);
  setText("btn-refresh-ov", L.refreshNow);
  setText("pause-title", L.pauseTitle);
  setText("btn-copy-url", L.copyMcp);
  setText("btn-copy-tok-hero", L.copyToken);
  setText("pairing-hint", L.pairHint);
  setText("pairing-active-hint", L.pairActiveHint);
  setText("btn-copy-pair", L.pairCopyBtn);
  const pairAliasIn = document.getElementById("pairing-alias-input");
  if (pairAliasIn) pairAliasIn.placeholder = L.pairAliasPh;
  renderPairingState();
  setText("guide-summary", L.guideSummary);
  document.getElementById("guide-steps").innerHTML = L.guideSteps.map(s => "<li>" + esc(s) + "</li>").join("");
  setText("btn-copy-snippet", L.connectCopyBtn);
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-copy", L.jobLogCopy);
  setText("job-log-cancel", L.jobLogCancel);
  setText("job-log-close", L.close);
  renderConnectSnippet();
  setText("mode-heading", L.modeHeading);
  setText("mode-sub", L.modeSub);
  setText("mode-live-pill", L.modeLive);
  setText("oauth-heading", L.oauthHeading);
  setText("oauth-sub", L.oauthSub);
  setText("btn-copy-tok-oauth", L.copyToken);
  setText("btn-revoke-all", L.revokeAll);
  setText("revoke-title", L.revokeTitle);
  setText("revoke-desc", L.revokeDesc);
  setText("revoke-cancel", L.cancel);
  setText("revoke-confirm", L.revokeConfirm);

  // Workspace
  setText("ws-title", L.wsTitle);
  setText("ws-sub", L.wsSub);
  setText("ws-primary-sec", L.wsPrimarySec);
  setText("ws-primary-title", L.wsPrimaryTitle);
  setText("ws-primary-desc", L.wsPrimaryDesc);
  setText("ws-browse-btn", L.browse);
  setText("ws-mounts-title", L.wsMountsTitle);
  setText("ws-mounts-desc", L.wsMountsDesc);
  setText("ws-add-mount-btn", L.wsAddMount);
  setText("ws-shield-title", L.wsShieldTitle);
  setText("ws-shield-desc", L.wsShieldDesc);
  setText("ws-broad-title", L.wsBroadTitle);
  setText("ws-broad-desc", L.wsBroadDesc);
  setText("ws-broad-active-msg", L.wsBroadActiveMsg);
  setText("ws-mount-all-btn", L.wsMountAllBtn);
  setText("ws-desktop-sec", L.wsDesktopSec);
  setText("ws-desktop-sub", L.wsDesktopSub);
  setText("ws-desktop-title", L.wsDesktopTitle);
  setText("ws-desktop-desc", L.wsDesktopDesc);
  setText("ws-clip-title", L.wsClipTitle);
  setText("ws-clip-badge", L.wsClipBadge);
  setText("ws-clip-desc", L.wsClipDesc);
  setText("ws-vision-sec", L.wsVisionSec);
  setText("ws-vision-sub", L.wsVisionSub);
  setText("ws-vision-title", L.wsVisionTitle);
  setText("ws-vision-desc", L.wsVisionDesc);
  setText("ws-vision-config-btn", L.wsVisionConfigBtn);

  // Vision dialog
  setText("vdlg-title", L.vdlgTitle);
  setText("vdlg-sub", L.vdlgSub);
  setText("vdlg-presets-lbl", L.vdlgPresetsLbl);
  setText("vdlg-preset-ollama", L.vdlgPresetOllama);
  setText("vdlg-preset-lmstudio", L.vdlgPresetLmStudio);
  setText("vdlg-preset-gemini", L.vdlgPresetGemini);
  setText("vdlg-preset-ocr", L.vdlgPresetOcr);
  setText("vdlg-provider-lbl", L.vdlgProviderLbl);
  setText("vdlg-opt-off", L.vdlgOptOff);
  setText("vdlg-opt-gemini", L.vdlgOptGemini);
  setText("vdlg-opt-openai", L.vdlgOptOpenAI);
  setText("vdlg-opt-ocr", L.vdlgOptOcr);
  setText("vdlg-url-lbl", L.vdlgUrlLbl);
  setText("vdlg-model-lbl", L.vdlgModelLbl);
  setText("vdlg-key-lbl", L.vdlgKeyLbl);
  setText("vdlg-clear-key-lbl", L.vdlgClearKeyLbl);
  setText("vdlg-auto-lbl", L.vdlgAutoLbl);
  setText("vdlg-cancel", L.cancel);
  setText("vdlg-save", L.vdlgSave);

  // Mount dialog
  setText("mdlg-title", L.mdlgTitle);
  setText("mdlg-sub", L.mdlgSub);
  setText("mdlg-path-lbl", L.mdlgPathLbl);
  document.getElementById("mdlg-path").placeholder = L.mdlgPathPh;
  setText("mdlg-browse-btn", L.browseShort);
  setText("mdlg-alias-lbl", L.mdlgAliasLbl);
  document.getElementById("mdlg-alias").placeholder = L.mdlgAliasPh;
  setText("mdlg-mode-lbl", L.mdlgModeLbl);
  setText("mdlg-opt-rw", L.mdlgOptRW);
  setText("mdlg-opt-ro", L.mdlgOptRO);
  setText("mdlg-cancel", L.cancel);
  setText("mdlg-save", L.save);

  // Folder picker
  setText("fp-sub", L.fpSub);
  setText("fp-go-btn", L.fpGo);
  document.getElementById("fp-filter-input").placeholder = L.fpFilterPh;
  setText("fp-cancel-btn", L.cancel);
  setText("fp-select-btn", L.fpSelect);

  // Hub
  setText("hub-title", L.hubTitle);
  setText("hub-sub", L.hubSub);
  setText("hub-discover-btn", L.hubDiscoverBtn);
  setText("hub-add-btn", L.hubAddBtn);
  setText("hub-presets-title", L.hubPresetsTitle);
  setText("hub-presets-sub", L.hubPresetsSub);
  setText("hub-presets-refresh-btn", L.hubPresetsRefresh);
  setText("hd-title", L.hdTitle);
  setText("hd-sub", L.hdSub);
  setText("hd-cancel", L.cancel);
  setText("hd-import-btn", L.hdImportBtn);
  document.querySelector('[data-hd-mode="direct"]').textContent = L.haOptDirect;
  document.querySelector('[data-hd-mode="catalog"]').textContent = L.haOptCatalog;
  setText("ha-title", L.haTitle);
  setText("ha-sub", L.haSub);
  setText("ha-tab-form", L.haTabForm);
  setText("ha-tab-json", L.haTabJson);
  setText("ha-name-lbl", L.haNameLbl);
  setText("ha-cmd-lbl", L.haCmdLbl);
  setText("ha-args-lbl", L.haArgsLbl);
  setText("ha-cwd-lbl", L.haCwdLbl);
  setText("ha-cwd-browse", L.browseShort);
  setText("ha-env-lbl", L.haEnvLbl);
  setText("ha-json-lbl", L.haJsonLbl);
  setText("ha-mode-lbl", L.haModeLbl);
  setText("ha-opt-direct", L.haOptDirect);
  setText("ha-opt-catalog", L.haOptCatalog);
  setText("ha-ro-lbl", L.haRoLbl);
  setText("ha-cancel", L.cancel);
  setText("ha-save", L.haSave);

  // Memory & Collab Board
  setText("mem-title", L.memTitle);
  setText("mem-toggle-lbl", L.memToggleLbl);
  setText("btn-mem-add", L.memAddBtn);
  setText("btn-refresh-mem", L.refreshNow);
  setText("mem-disabled-note", L.memDisabledNote);
  setText("btn-mem-reenable", L.memReenableBtn);
  setText("btn-mem-yield-ext", L.memExtYieldBtn);
  setText("mem-tab-memory-lbl", L.memTabMemory);
  setText("mem-tab-board-lbl", L.memTabBoard);
  const memSearchEl = document.getElementById("mem-search");
  if (memSearchEl) memSearchEl.placeholder = L.memSearchPh;
  setText("mem-scope-opt-all", L.memScopeAll);
  setText("mem-kind-opt-all", L.memKindAll);
  ["rule", "preference", "decision", "fact", "pitfall"].forEach(k => {
    const kLbl = (L.memKinds && L.memKinds[k]) ? (L.memKinds[k] + " (" + k + ")") : k;
    setText("mem-kind-opt-" + k, kLbl);
    setText("mem-dlg-opt-" + k, kLbl);
  });
  setText("mem-filter-pinned-lbl", L.memPinnedOnly);
  setText("btn-mem-export", L.memExportBtn);

  setText("collab-leases-title", L.collabLeasesTitle);
  setText("collab-form-scope-lbl", L.collabFormScopeLbl);
  setText("collab-form-thread-lbl", L.collabFormThreadLbl);
  setText("collab-form-kind-lbl", L.collabFormKindLbl);
  setText("collab-form-to-lbl", L.collabFormToLbl);
  const collabToEl = document.getElementById("collab-post-to");
  if (collabToEl) collabToEl.placeholder = L.collabFormToPh;
  const collabBodyEl = document.getElementById("collab-post-body");
  if (collabBodyEl) collabBodyEl.placeholder = L.collabFormBodyPh;
  setText("collab-post-submit", L.collabFormSubmit);
  setText("collab-fkind-all", L.collabKindAll);
  ["directive", "handoff", "finding", "question"].forEach(k => {
    const cLbl = (L.collabKinds && L.collabKinds[k]) || k;
    setText("collab-opt-" + k, cLbl + " (" + k + ")");
    setText("collab-fkind-" + k, cLbl);
  });
  setText("btn-copy-handoff", L.collabCopyHandoff);

  // Grant Alias Dialog
  setText("ga-title", L.grantAliasTitle);
  setText("ga-alias-lbl", L.grantAliasLbl);
  const gaIn = document.getElementById("ga-alias-input");
  if (gaIn) gaIn.placeholder = L.grantAliasPh;
  setText("ga-cancel", L.cancel);
  setText("ga-save", L.save);

  // Memory Dialog
  setText("mem-dlg-scope-lbl", L.memDlgScopeLbl);
  const mdScope = document.getElementById("mem-dlg-scope");
  if (mdScope) mdScope.placeholder = L.memDlgScopePh;
  setText("mem-dlg-kind-lbl", L.memDlgKindLbl);
  setText("mem-dlg-title-lbl", L.memDlgTitleLbl);
  const mdTitleIn = document.getElementById("mem-dlg-title-in");
  if (mdTitleIn) mdTitleIn.placeholder = L.memDlgTitlePh;
  setText("mem-dlg-summary-lbl", L.memDlgSummaryLbl);
  const mdSum = document.getElementById("mem-dlg-summary");
  if (mdSum) mdSum.placeholder = L.memDlgSummaryPh;
  setText("mem-dlg-content-lbl", L.memDlgContentLbl);
  const mdContent = document.getElementById("mem-dlg-content");
  if (mdContent) mdContent.placeholder = L.memDlgContentPh;
  setText("mem-dlg-tags-lbl", L.memDlgTagsLbl);
  const mdTags = document.getElementById("mem-dlg-tags");
  if (mdTags) mdTags.placeholder = L.memDlgTagsPh;
  setText("mem-dlg-pinned-lbl", L.memDlgPinnedLbl);
  setText("mem-dlg-cancel", L.cancel);
  setText("mem-dlg-save", L.save);

  // Runtime
  setText("rt-title", L.rtTitle);
  setText("rt-sub", L.rtSub);
  setText("btn-refresh-rt", L.refreshNow);
  setText("procs-title", L.procsTitle);
  setText("procs-desc", L.procsDesc);
  setText("jobs-title", L.jobsTitle);
  setText("jobs-desc", L.jobsDesc);

  // Activity
  setText("act-title", L.actTitle);
  setText("act-sub", L.actSub);
  setText("btn-refresh-act", L.refreshNow);
  setText("cp-title", L.cpTitle);
  setText("cp-desc", L.cpDesc);
  setText("audit-title", L.auditTitle);
  setText("audit-desc", L.auditDesc);
  document.querySelector('[data-filter="all"]').textContent = L.filterAll;
  document.querySelector('[data-filter="mut"]').textContent = L.filterMut;
  document.querySelector('[data-filter="err"]').textContent = L.filterErr;
  document.getElementById("audit-search").placeholder = L.searchPh;
  setText("diff-title", L.diffTitle);
  setText("diff-close", L.close);
  setText("diff-restore-btn", L.cpRestoreBtn);
  setText("confirm-cancel", L.cancel);

  renderOnboardingModes();
}

function announce(msg) {
  if (typeof document.ariaNotify === "function") {
    try { document.ariaNotify(msg); return; } catch (e) {}
  }
  const live = document.getElementById("aria-live-fallback");
  if (live) {
    live.textContent = "";
    setTimeout(() => { live.textContent = msg; }, 20);
  }
}

function hideToast() {
  clearTimeout(toastTimer);
  const el = document.getElementById("toast-pop");
  if (!el) return;
  if (typeof el.hidePopover === "function") {
    try { el.hidePopover(); } catch (e) {}
  } else {
    el.classList.remove(":popover-open");
  }
}

function showToast(msg) {
  announce(msg);
  if (document.querySelector("dialog[open]")) return;
  const el = document.getElementById("toast-pop");
  const txt = document.getElementById("toast-msg");
  if (!el || !txt) return;
  txt.textContent = msg;
  if (typeof el.showPopover === "function") {
    try { el.showPopover(); } catch (e) {}
  } else {
    el.classList.add(":popover-open");
  }
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    if (el.contains(document.activeElement)) return;
    hideToast();
  }, 3200);
}

function setDlgErr(id, msg) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = msg || "";
  el.classList.toggle("show", !!msg);
  if (msg) announce(msg);
}

let activeUiCsrf = UI_CSRF;

async function refreshUiCsrfToken() {
  try {
    const r = await fetch("/ui", { cache: "no-store", credentials: "same-origin" });
    if (!r.ok) return false;
    const html = await r.text();
    const m = html.match(/const\s+UI_CSRF\s*=\s*"([^"]+)"/);
    if (m && m[1] && m[1] !== activeUiCsrf) {
      activeUiCsrf = m[1];
      return true;
    }
  } catch (e) {}
  return false;
}

async function apiPost(path, body, _retried) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-GemBridge-UI-CSRF": activeUiCsrf },
    body: JSON.stringify(body || {})
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 403 && !_retried && /csrf/i.test(String(data.error || ""))) {
    const refreshed = await refreshUiCsrfToken();
    if (refreshed) {
      return apiPost(path, body, true);
    }
  }
  if (!r.ok || data.ok === false) {
    throw new Error(data.error || ("HTTP " + r.status));
  }
  return data;
}

async function apiDelete(path, _retried) {
  const r = await fetch(path, {
    method: "DELETE",
    headers: { "X-GemBridge-UI-CSRF": activeUiCsrf }
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 403 && !_retried && /csrf/i.test(String(data.error || ""))) {
    const refreshed = await refreshUiCsrfToken();
    if (refreshed) {
      return apiDelete(path, true);
    }
  }
  if (!r.ok || data.ok === false) {
    throw new Error(data.error || ("HTTP " + r.status));
  }
  return data;
}

function openModal(id) {
  const dlg = document.getElementById(id);
  if (!dlg) return;
  dlg.returnValue = "";
  if (!dlg.open) dlg.showModal();
}

function closeModal(id) {
  const dlg = document.getElementById(id);
  if (dlg && dlg.open) dlg.close("cancel");
}

function openConfirm(title, desc, confirmLabel, onConfirm) {
  setText("confirm-title", title);
  setText("confirm-desc", desc);
  setText("confirm-ok", confirmLabel || tr().confirm);
  pendingConfirmFn = onConfirm;
  openModal("confirm-dialog");
}

function wireAllDialogs() {
  document.querySelectorAll("dialog").forEach(dlg => {
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOut = false;
      dlg.addEventListener("pointerdown", (e) => { pressedOut = (e.target === dlg) && outside(e); });
      dlg.addEventListener("pointerup", (e) => { if (pressedOut && e.target === dlg && outside(e)) dlg.close("cancel"); });
    }
  });

  const rev = document.getElementById("revoke-dialog");
  rev.addEventListener("close", async () => {
    const choice = rev.returnValue;
    rev.returnValue = "";
    if (choice !== "confirm") return;
    try {
      const d = await apiPost("/_local/api/oauth/revoke", {});
      showToast(tr().toastRevoked(d.revoked_tokens ?? 0));
      refresh(false);
    } catch (e) { showToast(tr().toastErr(e.message)); }
  });

  const cfm = document.getElementById("confirm-dialog");
  cfm.addEventListener("close", async () => {
    const choice = cfm.returnValue;
    cfm.returnValue = "";
    const fn = pendingConfirmFn;
    pendingConfirmFn = null;
    if (choice === "confirm" && typeof fn === "function") {
      try { await fn(); } catch (e) { showToast(tr().toastErr(e.message)); }
    }
  });
}

function fmtTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleTimeString(currentLang === "zh" ? "zh-CN" : "en-US", { hour12: false });
    }
  } catch (e) {}
  return String(ts).slice(11, 19) || "-";
}

function fmtDateTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleString(currentLang === "zh" ? "zh-CN" : "en-US", {
        month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
      });
    }
  } catch (e) {}
  return fmtTime(ts);
}

function fmtCountdown(sec) {
  const s = Math.max(0, Math.floor(sec));
  const mm = Math.floor(s / 60);
  const ss = s % 60;
  return String(mm) + ":" + (ss < 10 ? ("0" + ss) : String(ss));
}

// 2-Minute One-Time Pairing Code Controller
function stopPairingTimer() {
  if (pairingState.timer) {
    clearInterval(pairingState.timer);
    pairingState.timer = null;
  }
}

function renderPairingState() {
  const L = tr();
  const idleEl = document.getElementById("pairing-idle");
  const activeEl = document.getElementById("pairing-active");
  const codeEl = document.getElementById("pairing-code-val");
  const cdEl = document.getElementById("pairing-countdown");
  const aliasTagEl = document.getElementById("pairing-alias-tag");
  const copyBtn = document.getElementById("btn-copy-pair");
  const genBtn = document.getElementById("btn-gen-pair");
  if (!idleEl || !activeEl || !codeEl || !cdEl || !copyBtn || !genBtn) return;

  if (!pairingState.code) {
    idleEl.hidden = false;
    activeEl.hidden = true;
    copyBtn.hidden = true;
    if (aliasTagEl) aliasTagEl.hidden = true;
    genBtn.textContent = L.pairGenBtn;
    return;
  }

  idleEl.hidden = true;
  activeEl.hidden = false;
  copyBtn.hidden = false;
  codeEl.textContent = pairingState.code;
  if (aliasTagEl) {
    aliasTagEl.hidden = !pairingState.alias;
    aliasTagEl.textContent = pairingState.alias ? ("@" + pairingState.alias) : "";
  }

  const remSec = Math.max(0, Math.ceil((pairingState.expiresAtMs - Date.now()) / 1000));
  const expired = remSec <= 0;
  codeEl.classList.toggle("is-expired", expired);
  copyBtn.disabled = expired;
  genBtn.textContent = expired ? L.pairGenBtn : L.pairRegenBtn;

  if (expired) {
    cdEl.className = "pill mono danger";
    cdEl.textContent = L.pairExpired;
    stopPairingTimer();
  } else {
    cdEl.className = "pill mono " + (remSec <= 20 ? "warn" : "ok");
    cdEl.textContent = fmtCountdown(remSec);
  }
}

async function generatePairingCode(btnEl) {
  if (btnEl) btnEl.disabled = true;
  try {
    const aliasInput = document.getElementById("pairing-alias-input");
    const rawAlias = aliasInput ? aliasInput.value.trim() : "";
    const payload = rawAlias ? { alias: rawAlias } : {};
    const res = await apiPost("/_local/api/oauth/pairing-code", payload);
    const code = String(res.code || "").trim();
    if (!code) throw new Error("Missing pairing code in response");
    const rawExp = Number(res.expires_at);
    const ttlSec = Math.max(10, Number(res.ttl_sec) || 120);
    const expMs = (isFinite(rawExp) && rawExp > 1e9)
      ? (rawExp > 1e12 ? rawExp : rawExp * 1000)
      : (Date.now() + ttlSec * 1000);
    stopPairingTimer();
    pairingState.code = code;
    pairingState.alias = String(res.alias || rawAlias || "").trim();
    pairingState.expiresAtMs = expMs;
    renderPairingState();
    pairingState.timer = setInterval(renderPairingState, 500);
    showToast(tr().toastPairGenerated);
  } finally {
    if (btnEl) btnEl.disabled = false;
  }
}

function statusPillHtml(st, exitCode) {
  const L = tr();
  const label = (L.stLabels && L.stLabels[st]) || st;
  const cls = st === "succeeded" ? "ok" : (st === "running" || st === "queued" ? "info" : "danger");
  const code = (exitCode !== null && exitCode !== undefined) ? (" (" + esc(exitCode) + ")") : "";
  return '<span class="pill ' + cls + '">' + esc(label) + code + '</span>';
}

function httpStatusPill(code) {
  const n = Number(code) || 0;
  const cls = n >= 200 && n < 300 ? "ok" : (n === 423 || n === 403 ? "warn" : (n >= 400 ? "danger" : ""));
  const sym = n >= 200 && n < 300 ? "✓ " : (n === 423 ? "⏸ " : (n >= 400 ? "✕ " : ""));
  return '<span class="pill mono ' + cls + '">' + sym + esc(code) + '</span>';
}

function renderModeCardsHtml(activeId, actionName) {
  const L = tr();
  return L.modes.map(m => {
    const checked = (m.id === activeId);
    return '<button type="button" class="mode-card" role="radio" aria-checked="' + String(checked) + '" data-action="' + esc(actionName) + '" data-mode="' + esc(m.id) + '">' +
      '<div class="mode-card-top">' +
        '<span class="mode-name">' + esc(m.name) + '</span>' +
        '<span class="mode-check" aria-hidden="true">' + (checked ? "✓" : "") + '</span>' +
      '</div>' +
      '<span class="mode-tag">' + esc(m.badge) + '</span>' +
      '<span class="mode-desc">' + esc(m.desc) + '</span>' +
    '</button>';
  }).join("");
}

function renderOnboardingModes() {
  const sig = currentLang + "|" + obSelectedMode;
  if (sig === lastSig.obModes) return;
  lastSig.obModes = sig;
  const el = document.getElementById("ob-mode-group");
  if (el) el.innerHTML = renderModeCardsHtml(obSelectedMode, "select-ob-mode");
}

function humanizeCheckpointAction(act) {
  const mapZh = {
    write: "写入文件", files_write: "写入文件",
    patch: "修改文件补丁", files_patch: "修改文件补丁",
    patch_multi: "多文件原子补丁", files_patch_multi: "多文件原子补丁",
    move: "移动或重命名文件", files_move: "移动或重命名文件",
    delete: "删除文件或目录", files_delete: "删除文件或目录"
  };
  const mapEn = {
    write: "Write file", files_write: "Write file",
    patch: "Patch file", files_patch: "Patch file",
    patch_multi: "Multi-file patch", files_patch_multi: "Multi-file patch",
    move: "Move / rename", files_move: "Move / rename",
    delete: "Delete path", files_delete: "Delete path"
  };
  const k = String(act || "").toLowerCase();
  return (currentLang === "zh" ? mapZh[k] : mapEn[k]) || act || (currentLang === "zh" ? "文件变更" : "File change");
}

function humanizeAuditEvent(a) {
  const p = String(a.path || "");
  const m = String(a.method || "").toUpperCase();
  const det = (a.detail && typeof a.detail === "object") ? a.detail : {};
  const zh = currentLang === "zh";
  const target = det.path || det.target || det.src || det.tool || det.name || det.preset_id || det.proc_id || det.job_id || det.cp_id || "";
  const suffix = target ? (" " + String(target)) : "";
  const batchCount = det.count ?? det.succeeded ?? det.requested;
  const shellCmd = det.cmd || det.command || "";

  if (p === "/v1/files/read") return (zh ? "读取文件" : "Read file") + suffix;
  if (p === "/v1/files/read_batch") {
    return (zh ? "批量读取文件" : "Batch read files") + (batchCount !== undefined && batchCount !== null ? (" (" + batchCount + ")") : "");
  }
  if (p === "/v1/files/read_image") return (zh ? "读取图片" : "Read image") + suffix;
  if (p === "/v1/files/patch") return (zh ? "修改文件补丁" : "Patch file") + suffix;
  if (p === "/v1/files/patch_multi") {
    let filesTag = "";
    if (Array.isArray(det.files) && det.files.length) {
      const names = det.files.map(f => typeof f === "string" ? f : (f && f.path ? String(f.path) : "")).filter(Boolean);
      filesTag = names.length
        ? (" " + names.slice(0, 2).join(", ") + (names.length > 2 ? (" +" + (names.length - 2)) : ""))
        : (" (" + det.files.length + ")");
    } else if (typeof det.files === "string" && det.files) {
      filesTag = " " + det.files;
    } else if (batchCount !== undefined && batchCount !== null) {
      filesTag = " (" + batchCount + ")";
    } else {
      filesTag = suffix;
    }
    return (zh ? "多文件原子补丁" : "Multi-file patch") + filesTag;
  }
  if (p === "/v1/files/write") return (zh ? "写入文件" : "Write file") + suffix;
  if (p === "/v1/files/move") return (zh ? "移动或重命名文件" : "Move file") + (det.src ? (" " + det.src + (det.dst ? " -> " + det.dst : "")) : suffix);
  if (p === "/v1/files/delete") return (zh ? "删除文件" : "Delete path") + suffix;
  if (p === "/v1/files/search") return (zh ? "搜索代码内容" : "Search code") + (det.pattern ? (" [" + String(det.pattern).slice(0, 32) + "]") : "");
  if (p === "/v1/files/search_batch") {
    const cnt = det.count ?? det.queries ?? batchCount;
    return (zh ? "批量搜索代码" : "Batch search code") + (cnt !== undefined && cnt !== null ? (" (" + cnt + ")") : "");
  }
  if (p === "/v1/files/glob") return (zh ? "按模式查找文件" : "Glob files") + (det.pattern ? (" " + det.pattern) : "");
  if (p === "/v1/files/list") return (zh ? "列出目录内容" : "List directory") + suffix;
  if (p === "/v1/files/outline") return (zh ? "查看代码大纲" : "Inspect code outline") + suffix;
  if (p === "/v1/shell") return (zh ? "执行终端命令" : "Run shell command") + (shellCmd ? (" " + String(shellCmd).slice(0, 48)) : "");
  if (p === "/v1/exec") return (zh ? "运行开发工具" : "Run dev tool") + suffix;
  if (p === "/v1/desktop/handoff") return (zh ? "桌面协作动作" : "Desktop handoff") + (det.action ? (" " + String(det.action)) : suffix);
  if (p.startsWith("/v1/procs")) return (zh ? "操作后台进程" : "Manage background process") + suffix;
  if (p === "/v1/net/local_http") return (zh ? "探测本机 HTTP 端口" : "Probe local HTTP") + (det.port ? (" :" + det.port) : "");
  if (p.startsWith("/jobs")) {
    if (m === "POST" && p.endsWith("/cancel")) return (zh ? "终止异步任务" : "Cancel async job") + suffix;
    if (m === "POST") return (zh ? "提交异步任务" : "Submit async job") + suffix;
    return (zh ? "查询异步任务状态" : "Inspect async job") + suffix;
  }
  if (p === "/mcp") {
    if (det.tool) return (zh ? "MCP 调用工具 " : "MCP tool ") + det.tool;
    if (det.method) return (zh ? "MCP 请求 " : "MCP ") + det.method;
    return zh ? "MCP 协议交互" : "MCP request";
  }
  if (p.startsWith("/oauth/")) return (zh ? "OAuth 授权操作 " : "OAuth ") + p.replace("/oauth/", "");
  if (p === "/_local/api/pause") return det.writes_paused ? (zh ? "开启紧急写入暂停" : "Enabled emergency write pause") : (zh ? "恢复工作区写入" : "Resumed workspace writes");
  if (p === "/_local/api/config") return zh ? "热更新网关配置" : "Updated live gateway config";
  if (p === "/_local/api/runtime-url") return zh ? "同步运行期隧道地址" : "Synced runtime tunnel URL";
  if (p === "/_local/api/token") return zh ? "本机复制访问令牌" : "Copied access token locally";
  if (p === "/_local/api/oauth/pairing-code") return zh ? "生成 2 分钟配对码" : "Generated 2-min pairing code";
  if (p.startsWith("/_local/api/oauth/grants/") && p.endsWith("/alias")) return zh ? "更新客户端别名" : "Updated OAuth grant alias";
  if (p.startsWith("/_local/api/oauth/grants/") && p.endsWith("/revoke")) return zh ? "吊销单个客户端授权" : "Revoked OAuth grant";
  if (p === "/_local/api/oauth/revoke") return (zh ? "吊销全部 OAuth 令牌" : "Revoked all OAuth tokens") + (det.revoked_tokens !== undefined ? (" (" + det.revoked_tokens + ")") : "");
  if (p.startsWith("/_local/api/memory")) return (zh ? "管理本地记忆" : "Manage local memory") + suffix;
  if (p.startsWith("/_local/api/collab")) return (zh ? "操作协作板" : "Collab board action") + suffix;
  if (p === "/_local/api/hub/preset") return (zh ? "添加 MCP 预设" : "Added MCP preset") + (det.preset_id ? (" " + det.preset_id) : "");
  if (p.startsWith("/_local/api/hub")) return (zh ? "管理本地 MCP 聚合" : "Manage local MCP Hub") + suffix;
  if (p.startsWith("/_local/api/checkpoints") && p.endsWith("/restore")) return (zh ? "回滚文件快照" : "Restored file snapshot") + suffix;
  if (p.startsWith("/_local/api/procs")) return (zh ? "控制后台进程" : "Control background process") + suffix;
  return (m ? m + " " : "") + p + suffix;
}

function auditEventKey(ev) {
  const det = (ev && ev.detail && typeof ev.detail === "object") ? ev.detail : {};
  const evKind = ev.event || ev.path || "";
  const firstFile = Array.isArray(det.files) && det.files.length
    ? (typeof det.files[0] === "string" ? det.files[0] : (det.files[0] && det.files[0].path ? det.files[0].path : ""))
    : "";
  const evRef = det.path || det.cmd || det.command || det.pattern || firstFile || det.name || det.preset_id || det.job_id || det.proc_id || det.cp_id || "";
  return String(ev.ts || "") + "|" + String(evKind) + "|" + String(evRef);
}

function renderOverview(d) {
  const L = tr();
  const profile = effectiveProfile(d);
  const paused = !!d.writes_paused && !d.read_only;
  const ro = !!d.read_only || profile === "readonly";

  const heroCard = document.getElementById("hero-card");
  heroCard.classList.toggle("is-paused", paused);

  const heroPill = document.getElementById("hero-pill");
  const heroDot = document.getElementById("hero-dot");
  const railDot = document.getElementById("rail-dot");
  const modeObj = L.modes.find(x => x.id === profile);
  heroPill.className = "pill " + (paused ? "danger" : (ro ? "warn" : ""));
  heroDot.className = "dot " + (paused ? "paused" : (ro ? "ro" : ""));
  railDot.className = isGatewayOffline ? "dot offline" : heroDot.className;

  setText("hero-pill-text", paused ? L.statePaused : (modeObj ? modeObj.name : L.stateOnline));
  setText("hero-heading", ro ? L.heroRO : (paused ? L.heroPaused : L.heroReady));
  setText("hero-tools-pill", String(d.mcp_tools_count ?? 0) + " " + L.toolsUnit);
  setText("ov-mcp-url", d.mcp_url || ("http://127.0.0.1:" + d.port + "/mcp"));
  renderConnectSnippet();

  const pauseBox = document.getElementById("pause-box");
  const pauseSw = document.getElementById("pause-switch");
  pauseBox.classList.toggle("active", paused);
  pauseSw.setAttribute("aria-checked", String(paused));
  pauseSw.disabled = ro;
  setText("pause-sub", ro ? L.pauseSubRO : L.pauseSub);

  const badgeOv = document.getElementById("nav-badge-overview");
  badgeOv.hidden = !paused;

  const modeSig = currentLang + "|" + profile;
  if (modeSig !== lastSig.ovModes) {
    lastSig.ovModes = modeSig;
    document.getElementById("ov-mode-group").innerHTML = renderModeCardsHtml(profile, "switch-mode");
  }

  // Glance Tiles
  const wsRaw = String(d.workspace_root || "-");
  const wsTrimmed = wsRaw.replace(/[\\/]+$/, "");
  const wsBase = (!wsTrimmed || /^[A-Za-z]:$/.test(wsTrimmed))
    ? wsRaw
    : (wsTrimmed.split(/[\\/]/).pop() || wsRaw);
  const hub = normalizeHub(d);
  const enabledHub = hub.servers.filter(s => s.enabled !== false).length;
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  const glanceData = [
    { view: "workspace", k: L.glanceWs, v: wsBase },
    { view: "hub", k: L.glanceHub, v: L.glanceHubVal(enabledHub, hub.servers.length) },
    { view: "runtime", k: L.glanceRt, v: L.glanceRtVal(runningProcs, activeJobs) }
  ];
  const gSig = currentLang + "|" + JSON.stringify(glanceData);
  if (gSig !== lastSig.glance) {
    lastSig.glance = gSig;
    document.getElementById("ov-glance").innerHTML = glanceData.map(g =>
      '<button type="button" class="glance-tile" data-action="jump-view" data-view="' + esc(g.view) + '">' +
        '<div style="min-width:0"><div class="glance-k">' + esc(g.k) + '</div><div class="glance-v">' + esc(g.v) + '</div></div>' +
        '<span class="fp-chev" aria-hidden="true">›</span>' +
      '</button>'
    ).join("");
  }

  // OAuth grants (with graceful fallback to oauth_clients / oauth.clients)
  const oc = d.oauth || {};
  const rawGrants = Array.isArray(d.oauth_grants) && d.oauth_grants.length
    ? d.oauth_grants
    : (Array.isArray(oc.grants) && oc.grants.length ? oc.grants : []);
  const fallbackClients = Array.isArray(d.oauth_clients) && d.oauth_clients.length
    ? d.oauth_clients
    : (Array.isArray(oc.clients) ? oc.clients : []);
  const activeToks = (typeof oc.active_tokens === "number")
    ? oc.active_tokens
    : (rawGrants.length
      ? rawGrants.reduce((acc, g) => acc + (Number(g.active_tokens) || 0), 0)
      : fallbackClients.reduce((acc, c) => acc + (Number(c.active_tokens) || 0), 0));
  setText("oauth-count-pill", activeToks + " " + L.activeTokUnit);
  const oSig = currentLang + "|" + JSON.stringify(rawGrants) + "|" + JSON.stringify(fallbackClients);
  if (oSig !== lastSig.oauth) {
    lastSig.oauth = oSig;
    const oauthEl = document.getElementById("oauth-wrap");
    if (rawGrants.length) {
      oauthEl.innerHTML =
        '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="oauth-heading"><table class="resp-table"><thead><tr>' +
          '<th>' + esc(L.thClient) + '</th>' +
          '<th>' + esc(L.thLastSeen) + '</th>' +
          '<th>' + esc(L.thActiveTok) + '</th>' +
          '<th>' + esc(L.thActions) + '</th>' +
        '</tr></thead><tbody>' +
        rawGrants.map(g => {
          const fid = String(g.family_id || "");
          const cid = String(g.client_id || "");
          const alias = String(g.alias || "").trim();
          const cname = String(g.client_name || "MCP Client");
          const rhost = String(g.redirect_host || "").trim();
          const idBase = fid || cid;
          const shortId = idBase.length > 18 ? (idBase.slice(0, 10) + "..." + idBase.slice(-4)) : idBase;
          const subParts = [rhost, shortId].filter(Boolean).join(" · ");
          const labelForConfirm = alias || cname || shortId || "client";
          return '<tr>' +
            '<td>' +
              '<div class="oauth-client-line">' +
                (alias
                  ? ('<strong>' + esc(alias) + '</strong><span class="pill">' + esc(cname) + '</span>')
                  : ('<strong>' + esc(cname) + '</strong>')) +
              '</div>' +
              (subParts ? '<span class="client-sub">' + esc(subParts) + '</span>' : '') +
            '</td>' +
            '<td class="mono" style="white-space:nowrap" data-label="' + esc(L.thLastSeen) + '">' + esc(fmtDateTime(g.last_seen_at || g.created_at)) + '</td>' +
            '<td class="mono" data-label="' + esc(L.thActiveTok) + '">' + esc(g.active_tokens ?? 0) + '</td>' +
            '<td data-label="' + esc(L.thActions) + '">' +
              (fid
                ? '<div class="oauth-acts">' +
                    '<button type="button" class="btn btn-xs" data-action="grant-alias" data-family-id="' + esc(fid) + '" data-alias="' + esc(alias) + '" data-client-name="' + esc(cname) + '">' + esc(L.grantAliasBtn) + '</button>' +
                    '<button type="button" class="btn btn-danger btn-xs" data-action="grant-revoke" data-family-id="' + esc(fid) + '" data-label="' + esc(labelForConfirm) + '">' + esc(L.grantRevokeBtn) + '</button>' +
                  '</div>'
                : '<span class="meta-tag">-</span>') +
            '</td>' +
          '</tr>';
        }).join("") +
        '</tbody></table></div>';
    } else if (fallbackClients.length) {
      oauthEl.innerHTML =
        '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="oauth-heading"><table class="resp-table"><thead><tr><th>' +
          esc(L.thClient) + '</th><th>' + esc(L.thActiveTok) + '</th></tr></thead><tbody>' +
          fallbackClients.map(c => {
            const cid = String(c.client_id || "");
            const shortId = cid.length > 18 ? (cid.slice(0, 10) + "..." + cid.slice(-4)) : cid;
            return '<tr><td><strong>' + esc(c.client_name || "MCP Client") + '</strong>' +
              (shortId ? '<span class="client-sub">' + esc(shortId) + '</span>' : '') +
              '</td><td class="mono" data-label="' + esc(L.thActiveTok) + '">' + esc(c.active_tokens ?? 0) + '</td></tr>';
          }).join("") +
        '</tbody></table></div>';
    } else {
      oauthEl.innerHTML = '<div class="empty">' + esc(L.emptyOauth) + '</div>';
    }
  }
}

function renderWorkspace(d) {
  const L = tr();
  setText("ws-root-val", d.workspace_root || "-");
  setText("ws-engine-pill", (d.search_engine || "auto"));

  const broadOn = !!d.allow_broad_roots;
  const broadSw = document.getElementById("ws-broad-switch");
  if (broadSw) broadSw.setAttribute("aria-checked", String(broadOn));
  const broadBar = document.getElementById("ws-broad-bar");
  if (broadBar) broadBar.hidden = !broadOn;

  // Opt-In Desktop Handoff & Clipboard Read
  const isRO = !!d.read_only || effectiveProfile(d) === "readonly";
  const desktopOn = !!d.allow_desktop_handoff;
  const clipReadOn = desktopOn && !!d.allow_clipboard_read;
  const deskSw = document.getElementById("ws-desktop-switch");
  if (deskSw) deskSw.setAttribute("aria-checked", String(desktopOn));
  const deskBadge = document.getElementById("ws-desktop-badge");
  if (deskBadge) {
    if (desktopOn && isRO) {
      deskBadge.className = "pill warn";
      deskBadge.textContent = L.wsDesktopBadgeRO;
    } else if (desktopOn) {
      deskBadge.className = "pill ok";
      deskBadge.textContent = L.wsDesktopBadgeOn;
    } else {
      deskBadge.className = "pill";
      deskBadge.textContent = L.wsDesktopBadgeOff;
    }
  }
  const clipSw = document.getElementById("ws-clip-read-switch");
  const clipRow = document.getElementById("ws-clip-read-row");
  if (clipSw) {
    clipSw.setAttribute("aria-checked", String(clipReadOn));
    clipSw.disabled = !desktopOn;
  }
  if (clipRow) clipRow.classList.toggle("is-muted-row", !desktopOn);

  // Opt-In Image Vision Fallback
  const vProv = String(d.vision_provider || "off").toLowerCase();
  const vBadge = document.getElementById("ws-vision-badge");
  const vMeta = document.getElementById("ws-vision-meta");
  if (vBadge) {
    if (vProv === "gemini") {
      vBadge.className = "pill ok";
      vBadge.textContent = L.wsVisionBadgeGemini;
    } else if (vProv === "openai") {
      vBadge.className = "pill ok";
      vBadge.textContent = L.wsVisionBadgeOpenAI;
    } else if (vProv === "ocr") {
      vBadge.className = "pill ok";
      vBadge.textContent = L.wsVisionBadgeOcr;
    } else {
      vBadge.className = "pill";
      vBadge.textContent = L.wsVisionBadgeOff;
    }
  }
  if (vMeta) {
    if (vProv === "off") {
      vMeta.hidden = true;
      vMeta.textContent = "";
    } else {
      const parts = [];
      if (d.vision_model) parts.push(d.vision_model);
      else if (vProv === "gemini") parts.push("gemini-2.5-flash");
      if (d.vision_base_url) parts.push(d.vision_base_url);
      if (d.vision_has_api_key) parts.push(L.wsVisionMetaKeySaved);
      parts.push(d.vision_auto !== false ? L.wsVisionMetaAuto : L.wsVisionMetaManual);
      vMeta.textContent = parts.join(" · ");
      vMeta.hidden = false;
    }
  }

  const mounts = normalizeMounts(d);
  const bWs = document.getElementById("nav-badge-workspace");
  bWs.hidden = mounts.length === 0;
  bWs.textContent = String(mounts.length);

  const mSig = currentLang + "|" + JSON.stringify(mounts);
  if (mSig !== lastSig.mounts) {
    lastSig.mounts = mSig;
    document.getElementById("mounts-wrap").innerHTML = mounts.length
      ? '<div class="mount-list">' + mounts.map(m => {
          const isRo = m.mode === "ro";
          return '<div class="mount-row">' +
            '<div class="mount-info">' +
              '<span class="mount-alias">@' + esc(m.alias) + '</span>' +
              '<span class="mount-path">' + esc(m.path) + '</span>' +
            '</div>' +
            '<div class="mount-acts">' +
              '<button type="button" class="ro-btn" aria-pressed="' + String(isRo) + '" data-action="toggle-mount-mode" data-alias="' + esc(m.alias) + '">' +
                esc(isRo ? L.wsModeRO : L.wsModeRW) +
              '</button>' +
              '<button type="button" class="btn btn-ghost btn-xs" data-action="remove-mount" data-alias="' + esc(m.alias) + '">' + esc(L.wsRemove) + '</button>' +
            '</div>' +
          '</div>';
        }).join("") + '</div>'
      : '<div class="empty">' + esc(L.wsEmptyMounts) + '</div>';
  }
}

// MCP Hub 1-Click Presets
async function loadHubPresets(manual) {
  hubPresetsLoading = true;
  hubPresetsError = "";
  lastSig.hubPresets = "";
  renderHubPresets();
  try {
    const r = await fetch("/_local/api/hub/presets", { cache: "no-store" });
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (!r.ok || data.ok === false) {
      throw new Error(data.error || ("HTTP " + r.status));
    }
    hubPresets = Array.isArray(data.presets) ? data.presets : [];
    if (manual) showToast(tr().toastPresetsRefreshed);
  } catch (e) {
    hubPresetsError = (e && e.message) ? e.message : tr().hubPresetsUnavailable;
    if (manual) showToast(tr().toastErr(hubPresetsError));
  } finally {
    hubPresetsLoading = false;
    lastSig.hubPresets = "";
    renderHubPresets();
  }
}

function renderHubPresets() {
  const grid = document.getElementById("hub-presets-grid");
  if (!grid) return;
  const L = tr();
  const existingNames = new Set(
    (latestData ? normalizeHub(latestData).servers : []).map(s => String(s.name || ""))
  );
  const sig = currentLang + "|" + String(hubPresetsLoading) + "|" + hubPresetsError + "|" +
    Array.from(addingPresets).sort().join(",") + "|" +
    Array.from(existingNames).sort().join(",") + "|" +
    JSON.stringify(hubPresets || []);
  if (sig === lastSig.hubPresets) return;
  lastSig.hubPresets = sig;

  if (hubPresetsLoading && !hubPresets) {
    grid.innerHTML = '<div class="preset-empty">' + esc(L.hubPresetsLoading) + '</div>';
    return;
  }
  if (hubPresetsError && (!hubPresets || !hubPresets.length)) {
    grid.innerHTML = '<div class="preset-empty">' + esc(hubPresetsError) + '</div>';
    return;
  }
  if (!Array.isArray(hubPresets) || !hubPresets.length) {
    grid.innerHTML = '<div class="preset-empty">' + esc(L.hubPresetsLoading) + '</div>';
    return;
  }

  const metaMap = L.hubPresetMeta || {};
  grid.innerHTML = hubPresets.map(p => {
    const pid = String(p.id || "");
    const m = metaMap[pid] || {};
    const label = m.label || p.label || pid;
    const desc = m.desc || p.description || "";
    const isAdded = !!p.already_added || existingNames.has(String(p.name || pid));
    const isAdding = addingPresets.has(pid);
    const hasCdp = !!p.detected_cdp;
    const hasCli = !!p.detected_binary;
    const modeLbl = (p.mode === "direct") ? L.hubDirect : L.hubCatalog;
    const badgeHtml = hasCdp
      ? '<span class="preset-badge-cdp">' + esc(L.hubPresetCdpBadge) + '</span>'
      : (hasCli ? '<span class="preset-badge-cdp">' + esc(L.hubPresetCliBadge) + '</span>' : '');
    const footTag = p.available === false
      ? '<span class="meta-tag err" title="' + esc(L.hubPresetNoNpx) + '">' + esc(L.hubPresetNoNpx) + '</span>'
      : '<span class="meta-tag">' + esc(modeLbl) + '</span>';

    const btnHtml = isAdded
      ? '<button type="button" class="btn btn-xs" disabled>' + esc(L.hubPresetAdded) + '</button>'
      : '<button type="button" class="btn btn-primary btn-xs" data-action="hub-add-preset" data-preset-id="' + esc(pid) + '"' + (isAdding ? ' disabled' : '') + '>' +
          esc(isAdding ? L.hubPresetAdding : L.hubPresetAdd) +
        '</button>';

    return '<article class="preset-card">' +
      '<div>' +
        '<div class="preset-top">' +
          '<span class="preset-name">' + esc(label) + '</span>' +
          badgeHtml +
        '</div>' +
        '<p class="preset-desc">' + esc(desc) + '</p>' +
      '</div>' +
      '<div class="preset-foot">' +
        footTag +
        btnHtml +
      '</div>' +
    '</article>';
  }).join("");
}

function renderHub(d) {
  const L = tr();
  const hub = normalizeHub(d);
  const servers = hub.servers;
  const enabledCnt = servers.filter(s => s.enabled !== false).length;
  const directTools = servers.reduce((acc, s) => acc + ((s.enabled !== false && (s.mode || "direct") === "direct") ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);

  const bHub = document.getElementById("nav-badge-hub");
  bHub.hidden = servers.length === 0;
  bHub.textContent = String(enabledCnt);

  renderHubPresets();

  const hSig = currentLang + "|" + JSON.stringify(hub);
  if (hSig === lastSig.hub) return;
  lastSig.hub = hSig;

  const sumEl = document.getElementById("hub-summary-bar");
  const totalExposed = typeof d.mcp_tools_count === "number" ? d.mcp_tools_count : (directTools + (servers.some(s => s.enabled !== false && s.mode === "catalog") ? 2 : 0));
  sumEl.innerHTML = servers.length
    ? '<div class="hub-stats">' +
        '<span class="mono">' + esc(L.hubSummary(enabledCnt, servers.length, totalExposed, hub.total_bridged_tools)) + '</span>' +
        (directTools > 40 ? '<span class="pill warn">' + esc(L.hubTooManyWarn) + '</span>' : '') +
      '</div>' +
      '<div class="hub-batch-acts">' +
        '<button type="button" class="btn ' + (directTools > 40 ? 'btn-primary' : '') + ' btn-xs" data-action="hub-batch" data-batch="optimize_smart">' + esc(L.hubOptimizeBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="all_catalog">' + esc(L.hubAllCatalogBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="refresh_all">' + esc(L.hubRefreshAllBtn) + '</button>' +
      '</div>'
    : "";

  const wrap = document.getElementById("hub-wrap");
  if (!servers.length) {
    wrap.innerHTML = '<div class="panel"><div class="empty">' + esc(L.hubEmpty) + '</div></div>';
    return;
  }

  wrap.innerHTML = '<div class="hub-list">' + servers.map(s => {
    const enabled = s.enabled !== false;
    const mode = (s.mode === "catalog") ? "catalog" : "direct";
    const isRo = !!s.read_only;
    const tools = Array.isArray(s.cached_tools) ? s.cached_tools : [];
    const tCount = s.tool_count ?? tools.length;
    const st = !enabled ? "stopped" : (s.last_error || s.status === "error" || s.status === "circuit_open" ? "error" : (s.status === "running" ? "running" : "idle"));
    const stText = st === "running" ? L.hubStRunning : (st === "error" ? L.hubStError : (st === "stopped" ? L.hubStStopped : L.hubStIdle));
    const stCls = st === "running" ? "ok" : (st === "error" ? "danger" : "idle");
    const cmdLine = [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
    const envKeys = Array.isArray(s.env_keys) ? s.env_keys : [];
    const lastErr = String(s.last_error || "").trim();
    const stderrTail = String(s.stderr_tail || "").trim();
    const isErr = st === "error" || !!lastErr;
    const errHeadline = lastErr || (isErr ? stderrTail.split("\n")[0] : "");
    const errDetail = [lastErr, stderrTail].filter(Boolean).join("\n").trim();

    return '<article class="hub-row' + (enabled ? '' : ' is-disabled') + '">' +
      '<div class="hub-row-main">' +
        '<div class="hub-row-id">' +
          '<span class="dot ' + stCls + '" aria-hidden="true"></span>' +
          '<span class="hub-srv-name">' + esc(s.name) + '</span>' +
          '<span class="meta-tag' + (st === "error" ? ' err' : (st === "running" ? ' ok' : '')) + '">' + esc(stText) + '</span>' +
          '<span class="meta-tag">' + esc(tCount) + ' ' + esc(L.toolsUnit) + '</span>' +
        '</div>' +
        '<div class="hub-row-acts">' +
          '<div class="seg" role="group">' +
            '<button type="button" aria-pressed="' + String(mode === "direct") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="direct">' + esc(L.hubDirect) + '</button>' +
            '<button type="button" aria-pressed="' + String(mode === "catalog") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="catalog">' + esc(L.hubCatalog) + '</button>' +
          '</div>' +
          '<button type="button" class="ro-btn" aria-pressed="' + String(isRo) + '" data-action="hub-toggle-ro" data-name="' + esc(s.name) + '" data-next="' + String(!isRo) + '">' + esc(L.hubRO) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-refresh" data-name="' + esc(s.name) + '">' + esc(L.hubRefresh) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-delete" data-name="' + esc(s.name) + '">' + esc(L.hubDelete) + '</button>' +
          '<button type="button" class="switch sm" role="switch" aria-checked="' + String(enabled) + '" aria-label="' + esc(s.name) + '" data-action="hub-toggle-enable" data-name="' + esc(s.name) + '" data-next="' + String(!enabled) + '"></button>' +
        '</div>' +
      '</div>' +
      '<div class="hub-row-sub">' +
        '<span class="hub-cmd" title="' + esc(cmdLine) + '">' + esc(cmdLine || "-") + '</span>' +
        (envKeys.length ? '<span class="hub-env-inline">ENV: ' + esc(envKeys.join(", ")) + '</span>' : '') +
        (tools.length ? '<details class="raw-details"><summary>' + esc(L.hubToolsDrawer(tools.length)) + '</summary><div class="chip-row" style="margin-top:6px">' + tools.slice(0, 40).map(t => '<span class="chip">' + esc(typeof t === "string" ? t : (t.name || "")) + '</span>').join("") + '</div></details>' : '') +
        (!isErr && stderrTail ? '<details class="raw-details"><summary>' + esc(L.hubLogDrawer) + '</summary><pre>' + esc(stderrTail) + '</pre></details>' : '') +
      '</div>' +
      (isErr && errDetail ? '<div class="hub-err-line">' + esc(errHeadline.slice(0, 200)) + '</div><div style="padding-left:15px"><details class="raw-details"><summary style="color:var(--danger-text)">' + esc(L.hubErrDrawer) + '</summary><pre>' + esc(errDetail) + '</pre></details></div>' : '') +
    '</article>';
  }).join("") + '</div>';
}

function renderRuntime(d) {
  const L = tr();
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  // Prune tracked state against current snapshot to keep long-open tabs bounded
  pruneMapTo(procDrafts, new Set(procs.map(p => String(p.proc_id || p.id || "")).filter(Boolean)), MAX_PROC_DRAFTS);
  pruneSetTo(openJobIds, new Set(jobs.map(j => String(j.job_id || "")).filter(Boolean)), MAX_OPEN_JOBS);

  const bRt = document.getElementById("nav-badge-runtime");
  const totalActive = runningProcs + activeJobs;
  bRt.hidden = totalActive === 0;
  bRt.textContent = String(totalActive);

  setText("procs-count-pill", procs.length + " " + L.procsUnit);
  setText("jobs-count-pill", jobs.length + " " + L.jobsUnit);

  // Keyed reconciliation for procs so stdin input focus & drafts survive 2s polls
  const pWrap = document.getElementById("procs-wrap");
  const structSig = currentLang + "|" + procs.map(p => (p.proc_id || p.id) + ":" + p.status + ":" + (p.exit_code ?? "")).join(",");
  if (structSig !== lastSig.procsList) {
    lastSig.procsList = structSig;
    if (!procs.length) {
      pWrap.innerHTML = '<div class="empty">' + esc(L.procsEmpty) + '</div>';
    } else {
      pWrap.innerHTML = procs.map(p => {
        const pidId = String(p.proc_id || p.id || "");
        const running = p.status === "running";
        const cmdStr = Array.isArray(p.command) ? p.command.join(" ") : String(p.command || p.label || pidId);
        const cwdStr = String(p.display_cwd || p.cwd || ".");
        const stCls = running ? "info" : (p.status === "exited" && p.exit_code === 0 ? "ok" : "warn");
        const stTxt = running ? L.procRunning : (p.status === "stopped" ? L.procStopped : (L.procExited + (p.exit_code !== null && p.exit_code !== undefined ? " (" + p.exit_code + ")" : "")));
        const draft = procDrafts.get(pidId) || "";
        return '<div class="proc-card" data-proc-card="' + esc(pidId) + '">' +
          '<div class="proc-head">' +
            '<div class="proc-meta">' +
              '<span class="pill ' + stCls + '">' + esc(stTxt) + '</span>' +
              (p.pid ? '<span class="pill mono">PID ' + esc(p.pid) + '</span>' : '') +
              '<span class="pill mono">' + esc(cwdStr) + '</span>' +
            '</div>' +
            (running ? '<div class="view-actions">' +
              '<button type="button" class="btn btn-xs" data-action="proc-ctrlc" data-id="' + esc(pidId) + '">' + esc(L.procCtrlC) + '</button>' +
              '<button type="button" class="btn btn-danger btn-xs" data-action="proc-stop" data-id="' + esc(pidId) + '">' + esc(L.procStop) + '</button>' +
            '</div>' : '') +
          '</div>' +
          '<div class="proc-cmd">' + esc(cmdStr) + '</div>' +
          '<pre class="terminal-pre" data-proc-pre="' + esc(pidId) + '">' + esc(p.tail ?? p.output ?? "") + '</pre>' +
          (running ? '<form class="stdin-form" data-proc-form="' + esc(pidId) + '">' +
            '<input type="text" class="input mono full" data-proc-input="' + esc(pidId) + '" value="' + esc(draft) + '" placeholder="' + esc(L.procStdinPh) + '">' +
            '<button type="submit" class="btn btn-primary btn-sm">' + esc(L.procSend) + '</button>' +
          '</form>' : '') +
        '</div>';
      }).join("");
    }
  } else {
    // Update output tails in place without touching focused stdin input
    procs.forEach(p => {
      const pidId = String(p.proc_id || p.id || "");
      const pre = pWrap.querySelector('[data-proc-pre="' + CSS.escape(pidId) + '"]');
      if (!pre) return;
      const nextText = String(p.tail ?? p.output ?? "");
      if (pre.textContent !== nextText) {
        const atBottom = (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 32;
        pre.textContent = nextText;
        if (atBottom) pre.scrollTop = pre.scrollHeight;
      }
    });
  }

  // Collapsible Jobs
  const jSig = currentLang + "|" + JSON.stringify(jobs);
  if (jSig !== lastSig.jobs) {
    lastSig.jobs = jSig;
    const jWrap = document.getElementById("jobs-wrap");
    if (!jobs.length) {
      jWrap.innerHTML = '<div class="empty">' + esc(L.jobsEmpty) + '</div>';
    } else {
      jWrap.innerHTML = jobs.map(j => {
        const jid = String(j.job_id || "");
        const openAttr = openJobIds.has(jid) ? " open" : "";
        const active = j.status === "running" || j.status === "queued";
        const out = [j.stdout, j.stderr, j.error].filter(Boolean).join("\n--- stderr ---\n").slice(-1600);
        return '<details class="job-item" data-job-id="' + esc(jid) + '"' + openAttr + '>' +
          '<summary>' +
            '<div class="job-sum-left">' +
              statusPillHtml(j.status, j.exit_code) +
              '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
              '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(jid.slice(0, 12)) + '</span>' +
              (j.cwd ? '<span class="mono" style="font-size:0.76rem;color:var(--muted)">' + esc(j.cwd) + '</span>' : '') +
            '</div>' +
            '<div class="job-sum-right">' +
              '<span class="mono" style="font-size:0.77rem;color:var(--muted)">' + esc(fmtTime(j.started_at || j.created_at)) + '</span>' +
              '<button type="button" class="btn btn-xs" data-action="job-log" data-id="' + esc(jid) + '">' + esc(L.jobLogBtn) + '</button>' +
              (active ? '<button type="button" class="btn btn-danger btn-xs" data-action="cancel-job" data-id="' + esc(jid) + '">' + esc(L.cancelJob) + '</button>' : '') +
            '</div>' +
          '</summary>' +
          '<div class="job-body">' +
            (out ? '<pre class="terminal-pre">' + esc(out) + '</pre>' : '<span style="font-size:0.8rem;color:var(--muted)">' + esc(L.none) + '</span>') +
          '</div>' +
        '</details>';
      }).join("");
    }
  }
}

function renderCheckpoints(d) {
  const L = tr();
  const cps = Array.isArray(d.checkpoints) ? d.checkpoints : [];
  setText("cp-count-pill", cps.length + " " + L.cpUnit);
  const bAct = document.getElementById("nav-badge-activity");
  bAct.hidden = cps.length === 0;
  bAct.textContent = String(cps.length);

  const sig = currentLang + "|" + JSON.stringify(cps);
  if (sig === lastSig.checkpoints) return;
  lastSig.checkpoints = sig;

  const wrap = document.getElementById("cp-wrap");
  if (!cps.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.cpEmpty) + '</div>';
    return;
  }
  wrap.innerHTML = cps.map(cp => {
    const id = String(cp.cp_id || cp.id || "");
    const files = Array.isArray(cp.files) ? cp.files.map(f => typeof f === "string" ? f : (f.path || f.rel_path || "")) : [];
    const shown = files.slice(0, 4);
    const more = files.length - shown.length;
    return '<div class="cp-item">' +
      '<div class="cp-main">' +
        '<div class="cp-top">' +
          '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(fmtDateTime(cp.created_at || cp.ts)) + '</span>' +
          '<span class="cp-title">' + esc(cp.summary || humanizeCheckpointAction(cp.action)) + '</span>' +
          (cp.restored ? '<span class="pill ok">' + esc(L.cpRestoredTag) + '</span>' : '') +
        '</div>' +
        (shown.length ? '<div class="chip-row">' + shown.map(f => '<span class="chip">' + esc(f) + '</span>').join("") + (more > 0 ? '<span class="chip">+' + more + '</span>' : '') + '</div>' : '') +
      '</div>' +
      '<div class="cp-acts">' +
        '<button type="button" class="btn btn-sm" data-action="cp-diff" data-id="' + esc(id) + '">' + esc(L.cpDiffBtn) + '</button>' +
        '<button type="button" class="btn btn-danger btn-sm" data-action="cp-restore" data-id="' + esc(id) + '">' + esc(L.cpRestoreBtn) + '</button>' +
      '</div>' +
    '</div>';
  }).join("");
}

function renderAuditOnly() {
  if (!latestData) return;
  const L = tr();
  const q = (document.getElementById("audit-search").value || "").trim().toLowerCase();
  const mutPaths = [
    "/v1/files/patch", "/v1/files/write", "/v1/files/move", "/v1/files/delete",
    "/v1/shell", "/v1/exec", "/v1/procs", "/v1/desktop/handoff", "/jobs", "/v1/retro/write",
    "/_local/api/pause", "/_local/api/config", "/_local/api/runtime-url",
    "/_local/api/oauth/revoke", "/_local/api/oauth/pairing-code", "/_local/api/oauth/grants",
    "/_local/api/memory", "/_local/api/collab",
    "/_local/api/checkpoints", "/_local/api/hub", "/_local/api/procs"
  ];
  const all = Array.isArray(latestData.audit) ? latestData.audit : [];

  // Compute stable keys for all current audit events and prune stale open keys
  const allSeen = new Map();
  const allKeys = new Set();
  const keyedAll = all.map(a => {
    const base = auditEventKey(a);
    const dup = allSeen.get(base) || 0;
    allSeen.set(base, dup + 1);
    const evKey = dup > 0 ? (base + "#" + dup) : base;
    allKeys.add(evKey);
    return { a, evKey };
  });
  pruneSetTo(openAuditKeys, allKeys, MAX_OPEN_AUDIT);

  const list = keyedAll.filter(({ a }) => {
    const p = String(a.path || "");
    const st = Number(a.status) || 0;
    const summary = humanizeAuditEvent(a);
    if (auditFilter === "err" && st < 400) return false;
    if (auditFilter === "mut" && !mutPaths.some(mp => p.startsWith(mp))) return false;
    if (q) {
      const hay = (String(a.ts || "") + " " + st + " " + (a.method || "") + " " + p + " " + summary + " " + JSON.stringify(a.detail || {})).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const wrap = document.getElementById("audit-wrap");
  const sig = currentLang + "|" + auditFilter + "|" + q + "|" + JSON.stringify(list);
  if (sig === lastSig.audit) return;
  lastSig.audit = sig;

  const prevBox = wrap.querySelector(".table-wrapper");
  const prevTop = prevBox ? prevBox.scrollTop : 0;
  if (!list.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.emptyAudit) + '</div>';
    return;
  }

  wrap.innerHTML =
    '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="audit-title">' +
    '<table class="resp-table"><thead><tr>' +
      '<th>' + esc(L.thTime) + '</th>' +
      '<th>' + esc(L.thCode) + '</th>' +
      '<th>' + esc(L.thSummary) + '</th>' +
    '</tr></thead><tbody>' +
    list.map(({ a, evKey }) => {
      const openAttr = openAuditKeys.has(evKey) ? " open" : "";
      const summary = humanizeAuditEvent(a);
      const rawObj = { method: a.method, path: a.path, status: a.status, detail: a.detail || {} };
      return '<tr>' +
        '<th class="mono" style="white-space:nowrap">' + esc(fmtTime(a.ts)) + '</th>' +
        '<td data-label="' + esc(L.thCode) + '">' + httpStatusPill(a.status) + '</td>' +
        '<td class="stack-val" data-label="' + esc(L.thSummary) + '">' +
          '<div style="font-weight:500">' + esc(summary) + '</div>' +
          '<details class="raw-details" data-audit-key="' + esc(evKey) + '"' + openAttr + '>' +
            '<summary>' + esc(L.rawDetails) + '</summary>' +
            '<pre>' + esc(JSON.stringify(rawObj, null, 2)) + '</pre>' +
          '</details>' +
        '</td>' +
      '</tr>';
    }).join("") +
    '</tbody></table></div>';

  const nextBox = wrap.querySelector(".table-wrapper");
  if (nextBox && prevTop > 0) nextBox.scrollTop = prevTop;
}

function render(d) {
  latestData = d;
  const fallbackVer = (typeof DEFAULT_VERSION === "string" && DEFAULT_VERSION) ? DEFAULT_VERSION : "0.9.6";
  const fullVer = "v" + (d.version || fallbackVer);
  const shortVer = fullVer.split("-")[0];
  const verEl = document.getElementById("rail-ver");
  if (verEl) {
    verEl.textContent = shortVer;
    verEl.title = fullVer;
  }
  setText("rail-port", "127.0.0.1:" + (d.port || ""));
  setText("rail-sync", fmtTime(Date.now() / 1000));
  syncVisibleView();

  if (d.setup_required) {
    renderOnboardingModes();
    const obIn = document.getElementById("ob-ws-input");
    if (obIn && !obIn.value && d.workspace_root) obIn.value = d.workspace_root;
    return;
  }

  renderOverview(d);
  renderWorkspace(d);
  renderHub(d);
  renderMemorySummary(d);
  renderRuntime(d);
  renderCheckpoints(d);
  renderAuditOnly();
}

async function refresh(manual) {
  try {
    const r = await fetch("/_local/api/overview", { cache: "no-store" });
    if (!r.ok) {
      throw new Error("HTTP " + r.status);
    }
    let data;
    try {
      data = await r.json();
    } catch (parseErr) {
      throw new Error("Invalid JSON response");
    }
    consecutiveFetchFailures = 0;
    setConnectionState(false);
    render(data);
    if (manual) {
      showToast(tr().toastRefreshed);
      if (currentView === "hub") loadHubPresets(false);
      if (currentView === "memory") {
        if (memorySubTab === "memory" && !memLoading) loadMemory(false);
        else if (memorySubTab === "board" && !collabLoading) loadCollab(false);
      }
    }
  } catch (e) {
    consecutiveFetchFailures += 1;
    if (consecutiveFetchFailures >= 2 || manual) {
      setConnectionState(true);
    }
    if (manual) {
      showToast(tr().toastRefreshErr((e && e.message) ? e.message : "Network error"));
    }
  }
}

// Folder Picker Controller
async function openFolderPicker(target, initialPath) {
  folderTarget = target;
  const L = tr();
  setText("fp-title", target === "mount" ? L.fpTitleMount : (target === "hub-cwd" ? L.fpTitleCwd : L.fpTitleWs));
  setDlgErr("fp-err", "");
  document.getElementById("fp-filter-input").value = "";
  openModal("folder-dialog");
  const startPath = initialPath !== undefined
    ? initialPath
    : (target === "workspace" ? (latestData && latestData.workspace_root || "") : "");
  await loadFolderPath(startPath);
}

async function loadFolderPath(pathStr) {
  const L = tr();
  setDlgErr("fp-err", "");
  document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(L.fpLoading) + '</div>';
  try {
    const res = await apiPost("/_local/api/fs/browse", { path: pathStr || "" });
    fpState = {
      current: String(res.current || ""),
      parent: String(res.parent || ""),
      is_drives: !!res.is_drives,
      dirs: Array.isArray(res.dirs) ? res.dirs : []
    };
    document.getElementById("fp-path-input").value = fpState.current;
    setText("fp-up-btn", (!fpState.current || fpState.is_drives) ? L.fpDrives : L.fpUp);
    document.getElementById("fp-up-btn").disabled = !!fpState.is_drives && !fpState.current;
    document.getElementById("fp-select-btn").disabled = !!fpState.is_drives || !fpState.current;
    setText("fp-selected-preview", fpState.is_drives ? L.fpPickDriveHint : fpState.current);
    renderFolderList();
  } catch (e) {
    setDlgErr("fp-err", e.message);
    document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

function renderFolderList() {
  const L = tr();
  const q = (document.getElementById("fp-filter-input").value || "").trim().toLowerCase();
  const dirs = fpState.dirs.filter(d => !q || String(d.name || "").toLowerCase().includes(q));
  const box = document.getElementById("fp-list");
  if (!dirs.length) {
    box.innerHTML = '<div class="empty">' + esc(L.fpEmpty) + '</div>';
    return;
  }
  box.innerHTML = dirs.map(d =>
    '<button type="button" class="fp-item" data-action="fp-enter" data-path="' + esc(d.path) + '">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>' +
      '<span class="fp-item-name">' + esc(d.name) + '</span>' +
      '<span class="fp-chev" aria-hidden="true">›</span>' +
    '</button>'
  ).join("");
}

async function selectCurrentFolder() {
  const chosen = fpState.current;
  if (!chosen || fpState.is_drives) return;
  if (folderTarget === "workspace") {
    try {
      await apiPost("/_local/api/config", { workspace_root: chosen });
      closeModal("folder-dialog");
      showToast(tr().toastWsUpdated);
      refresh(false);
    } catch (e) { setDlgErr("fp-err", e.message); }
  } else if (folderTarget === "onboarding") {
    document.getElementById("ob-ws-input").value = chosen;
    closeModal("folder-dialog");
  } else if (folderTarget === "mount") {
    document.getElementById("mdlg-path").value = chosen;
    const aliasEl = document.getElementById("mdlg-alias");
    if (!aliasEl.value.trim()) {
      const base = chosen.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "";
      aliasEl.value = base.toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24);
    }
    closeModal("folder-dialog");
  } else if (folderTarget === "hub-cwd") {
    document.getElementById("ha-cwd").value = chosen;
    closeModal("folder-dialog");
  }
}

// Hub Discover Controller
async function openHubDiscover() {
  const L = tr();
  setDlgErr("hd-err", "");
  discoveredSources = [];
  document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdScanning) + '</div>';
  openModal("hub-discover-dialog");
  try {
    const res = await apiPost("/_local/api/hub/discover", {});
    const list = Array.isArray(res) ? res : (res.sources || res.discovered || []);
    discoveredSources = list.filter(g => g && Array.isArray(g.servers) && g.servers.length > 0);
    if (!discoveredSources.length) {
      document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdEmpty) + '</div>';
      return;
    }
    document.getElementById("hd-list").innerHTML = discoveredSources.map((g, gi) =>
      '<div class="disc-group">' +
        '<div class="disc-source"><span>' + esc(g.source || "Local Client") + '</span><span class="mono" style="font-weight:400;color:var(--muted);font-size:0.74rem">' + esc(g.path || "") + '</span></div>' +
        g.servers.map((s, si) => {
          const added = !!s.already_added;
          const cmdStr = [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
          const keys = Array.isArray(s.env_keys) ? s.env_keys : [];
          return '<label class="disc-row">' +
            '<input type="checkbox" data-disc-pick="' + gi + ':' + si + '"' + (added ? ' disabled' : ' checked') + ' style="margin-top:3px">' +
            '<div class="disc-info">' +
              '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><strong>' + esc(s.name) + '</strong>' +
              (added ? '<span class="pill ok">' + esc(L.hdAlready) + '</span>' : '') + '</div>' +
              '<div class="mono" style="font-size:0.75rem;color:var(--muted);word-break:break-all">' + esc(cmdStr) + '</div>' +
              (keys.length ? '<div class="chip-row">' + keys.map(k => '<span class="chip">ENV: ' + esc(k) + '</span>').join("") + '</div>' : '') +
            '</div>' +
          '</label>';
        }).join("") +
      '</div>'
    ).join("");
  } catch (e) {
    setDlgErr("hd-err", e.message);
    document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

async function doHubImport() {
  setDlgErr("hd-err", "");
  const picks = Array.from(document.querySelectorAll('[data-disc-pick]:checked:not(:disabled)'));
  if (!picks.length) {
    setDlgErr("hd-err", tr().hdNeedPick);
    return;
  }
  const bySource = new Map();
  picks.forEach(cb => {
    const [gi, si] = cb.dataset.discPick.split(":").map(Number);
    const g = discoveredSources[gi];
    const s = g && g.servers && g.servers[si];
    if (!g || !s) return;
    if (!bySource.has(g.path)) bySource.set(g.path, []);
    bySource.get(g.path).push(s.name);
  });
  let totalImported = 0;
  try {
    for (const [source_path, names] of bySource.entries()) {
      await apiPost("/_local/api/hub/import", { source_path, names, mode: hdImportMode });
      totalImported += names.length;
    }
    closeModal("hub-discover-dialog");
    showToast(tr().toastHubImported(totalImported));
    refresh(false);
    loadHubPresets(false);
    setTimeout(() => refresh(false), 3000);
  } catch (e) {
    setDlgErr("hd-err", e.message);
  }
}

function parseSimpleArgs(raw) {
  const s = String(raw || "").trim();
  if (!s) return [];
  if (s.includes("\n")) return s.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(s)) !== null) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

async function doHubUpsert() {
  const L = tr();
  setDlgErr("ha-err", "");
  const mode = document.getElementById("ha-mode").value === "catalog" ? "catalog" : "direct";
  const read_only = !!document.getElementById("ha-ro").checked;

  let payload;
  if (haTab === "form") {
    const name = document.getElementById("ha-name").value.trim();
    const command = document.getElementById("ha-cmd").value.trim();
    if (!name || !command) { setDlgErr("ha-err", L.haNeedNameCmd); return; }
    const args = parseSimpleArgs(document.getElementById("ha-args").value);
    const cwd = document.getElementById("ha-cwd").value.trim();
    const env = {};
    document.getElementById("ha-env").value.split(/\r?\n/).forEach(line => {
      const idx = line.indexOf("=");
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k) env[k] = v;
      }
    });
    payload = { name, command, args, cwd, env, mode, read_only, enabled: true };
  } else {
    const rawJson = (document.getElementById("ha-json").value || "").trim();
    if (!rawJson) { setDlgErr("ha-err", L.haBadJson); return; }
    payload = { raw_json: rawJson, mode, read_only };
  }

  try {
    await apiPost("/_local/api/hub/upsert", payload);
    closeModal("hub-add-dialog");
    showToast(L.toastHubUpdated);
    refresh(false);
    loadHubPresets(false);
  } catch (e) {
    setDlgErr("ha-err", e.message);
  }
}

function renderDiffTextHtml(diffText) {
  return String(diffText || "").split(/\r?\n/).map(line => {
    let cls = "diff-line";
    if (line.startsWith("+") && !line.startsWith("+++")) cls += " diff-add";
    else if (line.startsWith("-") && !line.startsWith("---")) cls += " diff-del";
    else if (line.startsWith("@@")) cls += " diff-hunk";
    return '<div class="' + cls + '">' + esc(line || " ") + '</div>';
  }).join("");
}

async function openCheckpointDiff(cpId) {
  const L = tr();
  activeDiffCpId = cpId;
  setDlgErr("diff-err", "");
  setText("diff-sub", cpId);
  document.getElementById("diff-content").innerHTML = '<div style="color:var(--muted)">' + esc(L.diffLoading) + '</div>';
  openModal("diff-dialog");
  try {
    const res = await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/diff", {});
    const diffs = Array.isArray(res.diffs) ? res.diffs : [];
    const box = document.getElementById("diff-content");
    if (diffs.length) {
      box.innerHTML = diffs.map(item =>
        '<div class="diff-file-hdr">' + esc(item.path || "") + (item.status ? (' (' + esc(item.status) + ')') : '') + '</div>' +
        (item.diff ? renderDiffTextHtml(item.diff) : '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>')
      ).join("");
    } else if (res.diff) {
      box.innerHTML = renderDiffTextHtml(res.diff);
    } else {
      box.innerHTML = '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>';
    }
  } catch (e) {
    setDlgErr("diff-err", e.message);
    document.getElementById("diff-content").innerHTML = "";
  }
}

async function triggerCheckpointRestore(cpId) {
  const L = tr();
  openConfirm(L.cpRestoreConfirmTitle, L.cpRestoreConfirmDesc, L.cpRestoreBtn, async () => {
    await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/restore", {});
    closeModal("diff-dialog");
    showToast(L.toastRestored);
    refresh(false);
  });
}

let connectTab = "web";
function buildConnectSnippet(tab) {
  const url = (latestData && (latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp"))) || "http://127.0.0.1:8787/mcp";
  if (tab === "web") {
    return (currentLang === "zh"
      ? "# 在 Gemini 网页端 / Claude 网页端添加自定义 MCP：\n"
      : "# Add Custom MCP in Gemini Web / Claude Web:\n") +
      "URL: " + url + "\n" +
      (currentLang === "zh"
        ? "# 首次弹出 OAuth 授权页时，可生成 2 分钟配对码或点击「复制令牌」粘贴验证。"
        : "# On the OAuth consent prompt, use a 2-min pairing code or paste your access token.");
  }
  if (tab === "cli") {
    return 'claude mcp add --transport http gembridge "' + url + '" \\\n  --header "Authorization: Bearer <YOUR_TASK_GATEWAY_TOKEN>"';
  }
  return JSON.stringify({
    mcpServers: {
      gembridge: {
        url: url,
        headers: {
          Authorization: "Bearer <YOUR_TASK_GATEWAY_TOKEN>"
        }
      }
    }
  }, null, 2);
}

function renderConnectSnippet() {
  const pre = document.getElementById("connect-snippet");
  if (!pre) return;
  document.querySelectorAll("[data-conn-tab]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.connTab === connectTab));
  });
  pre.textContent = buildConnectSnippet(connectTab);
}

let activeJobLogId = "";
let jobLogTimer = null;

function stopJobLogPoll() {
  if (jobLogTimer) { clearInterval(jobLogTimer); jobLogTimer = null; }
}

async function fetchJobLogOnce(jid, initial) {
  const L = tr();
  const pre = document.getElementById("job-log-pre");
  const meta = document.getElementById("job-log-meta");
  const cmdEl = document.getElementById("job-log-cmd");
  const cancelBtn = document.getElementById("job-log-cancel");
  try {
    const r = await fetch("/_local/api/jobs/" + encodeURIComponent(jid) + "/output", { cache: "no-store" });
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (!r.ok || d.ok === false || !d.job) {
      throw new Error(d.error || ("HTTP " + r.status));
    }
    const j = d.job;
    setDlgErr("job-log-err", "");
    setText("job-log-sub", jid + (j.cwd ? (" · " + j.cwd) : ""));
    const active = j.status === "running" || j.status === "queued";
    cancelBtn.hidden = !active;
    meta.innerHTML = statusPillHtml(j.status, j.exit_code) +
      '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
      (j.elapsed_sec !== undefined && j.elapsed_sec !== null ? '<span class="pill mono">' + esc(j.elapsed_sec + "s") + '</span>' : '');
    const argStr = Array.isArray(j.args) && j.args.length ? (j.tool + " " + j.args.join(" ")) : "";
    cmdEl.hidden = !argStr;
    cmdEl.textContent = argStr;
    const combined = [j.stdout, j.stderr ? ("--- stderr ---\n" + j.stderr) : "", j.error ? ("--- error ---\n" + j.error) : ""].filter(Boolean).join("\n");
    const nextText = combined || L.jobLogEmpty;
    const atBottom = initial || (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 36;
    if (pre.textContent !== nextText) {
      pre.textContent = nextText;
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
    if (!active) stopJobLogPoll();
  } catch (e) {
    setDlgErr("job-log-err", e.message);
    stopJobLogPoll();
  }
}

async function openJobLog(jid) {
  const L = tr();
  activeJobLogId = jid;
  stopJobLogPoll();
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-sub", jid);
  document.getElementById("job-log-meta").innerHTML = "";
  document.getElementById("job-log-cmd").hidden = true;
  document.getElementById("job-log-cancel").hidden = true;
  setDlgErr("job-log-err", "");
  document.getElementById("job-log-pre").textContent = L.jobLogLoading;
  openModal("job-log-dialog");
  await fetchJobLogOnce(jid, true);
  const dlg = document.getElementById("job-log-dialog");
  if (dlg && dlg.open && !document.getElementById("job-log-cancel").hidden) {
    jobLogTimer = setInterval(() => {
      if (!dlg.open || activeJobLogId !== jid) { stopJobLogPoll(); return; }
      fetchJobLogOnce(jid, false);
    }, 1500);
  }
}
document.getElementById("job-log-dialog").addEventListener("close", () => {
  stopJobLogPoll();
  activeJobLogId = "";
});

// OAuth Grant Alias Dialog Controller
function openGrantAliasDialog(familyId, currentAlias, clientName) {
  const L = tr();
  activeGrantFamilyId = String(familyId || "");
  setDlgErr("ga-err", "");
  setText("ga-title", L.grantAliasTitle);
  const subParts = [clientName || "MCP Client", activeGrantFamilyId ? ("(" + activeGrantFamilyId.slice(0, 12) + ")") : ""].filter(Boolean).join(" ");
  setText("ga-sub", L.grantAliasSub + (subParts ? (" " + subParts) : ""));
  const inp = document.getElementById("ga-alias-input");
  if (inp) inp.value = String(currentAlias || "");
  openModal("grant-alias-dialog");
  if (inp) setTimeout(() => { inp.focus(); inp.select(); }, 20);
}

async function saveGrantAlias() {
  if (!activeGrantFamilyId) return;
  const L = tr();
  setDlgErr("ga-err", "");
  const inp = document.getElementById("ga-alias-input");
  const alias = inp ? inp.value.trim() : "";
  try {
    await apiPost("/_local/api/oauth/grants/" + encodeURIComponent(activeGrantFamilyId) + "/alias", { alias });
    closeModal("grant-alias-dialog");
    showToast(L.toastGrantAliasSaved);
    refresh(false);
  } catch (e) {
    setDlgErr("ga-err", e.message);
  }
}

// Memory & Multi-Client Collab Board Controller
function isBuiltinMemoryEnabled(d) {
  if (!d) return true;
  if (typeof d.builtin_memory_enabled === "boolean") return d.builtin_memory_enabled;
  if (d.memory_summary && typeof d.memory_summary.enabled === "boolean") return d.memory_summary.enabled;
  return true;
}

function getExternalMemoryServers(d) {
  const list = d && d.memory_summary && Array.isArray(d.memory_summary.external_memory_servers)
    ? d.memory_summary.external_memory_servers
    : [];
  return list.map(x => String(x || "").trim()).filter(Boolean);
}

function normalizeScopeName(s) {
  if (typeof s === "string") return s.trim();
  if (s && typeof s === "object") return String(s.scope || s.name || s.id || "").trim();
  return "";
}

function normalizeThreadItem(t) {
  if (typeof t === "string") return { id: t.trim(), count: null };
  if (t && typeof t === "object") {
    const id = String(t.thread_id || t.id || t.name || "").trim();
    const count = (typeof t.count === "number")
      ? t.count
      : ((typeof t.post_count === "number") ? t.post_count : null);
    return { id, count };
  }
  return { id: "", count: null };
}

function updateScopeOptions(scopes) {
  const L = tr();
  const sel = document.getElementById("mem-filter-scope");
  const dl = document.getElementById("mem-scope-datalist");
  const seen = new Set(["global"]);
  (Array.isArray(scopes) ? scopes : []).forEach(s => {
    const name = normalizeScopeName(s);
    if (name) seen.add(name);
  });
  memItems.forEach(it => {
    const sc = String(it.scope || "").trim();
    if (sc) seen.add(sc);
  });
  collabPosts.forEach(p => {
    const sc = String(p.scope || "").trim();
    if (sc) seen.add(sc);
  });
  const ordered = ["global", ...Array.from(seen).filter(x => x !== "global").sort()];

  if (sel) {
    const prev = sel.value;
    if (prev && !seen.has(prev)) ordered.push(prev);
    sel.innerHTML = '<option value="" id="mem-scope-opt-all">' + esc(L.memScopeAll) + '</option>' +
      ordered.map(sc => '<option value="' + esc(sc) + '">' + esc(sc) + '</option>').join("");
    sel.value = prev;
  }
  if (dl) {
    dl.innerHTML = ordered.map(sc => '<option value="' + esc(sc) + '"></option>').join("");
  }
}

function updateThreadDatalist(threads) {
  const dl = document.getElementById("collab-thread-datalist");
  if (!dl) return;
  const seen = new Set(["default"]);
  (Array.isArray(threads) ? threads : []).forEach(t => {
    const norm = normalizeThreadItem(t);
    if (norm.id) seen.add(norm.id);
  });
  collabPosts.forEach(p => {
    const tid = String(p.thread_id || "").trim();
    if (tid) seen.add(tid);
  });
  const ordered = ["default", ...Array.from(seen).filter(x => x !== "default").sort()];
  dl.innerHTML = ordered.map(tid => '<option value="' + esc(tid) + '"></option>').join("");
}

function syncMemorySubTabUI() {
  document.querySelectorAll("[data-mem-tab]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.memTab === memorySubTab));
  });
  const pMem = document.getElementById("mem-panel-memory");
  const pBoard = document.getElementById("mem-panel-board");
  if (pMem) pMem.hidden = memorySubTab !== "memory";
  if (pBoard) pBoard.hidden = memorySubTab !== "board";
}

function setMemorySubTab(tab) {
  memorySubTab = (tab === "board") ? "board" : "memory";
  try { localStorage.setItem("gembridge-mem-tab", memorySubTab); } catch (e) {}
  syncMemorySubTabUI();
  ensureMemoryViewLoaded();
}

function updateMemoryBadgesFromState() {
  const L = tr();
  const ms = (latestData && latestData.memory_summary) || {};
  const total = Number(ms.total ?? memItems.length) || 0;
  const pinned = Number(ms.pinned_count) || 0;
  const leases = collabLoaded ? collabLeases.length : (Number(ms.active_leases) || 0);
  const threads = Number(ms.threads_count) || 0;
  const boardCount = collabLoaded ? collabPosts.length : (Number(ms.board_max_seq) || 0);

  const navBadge = document.getElementById("nav-badge-memory");
  if (navBadge) {
    const navTot = total + leases;
    navBadge.hidden = navTot === 0;
    navBadge.textContent = String(navTot);
  }
  const memTabBadge = document.getElementById("mem-tab-memory-badge");
  if (memTabBadge) {
    memTabBadge.hidden = total === 0;
    memTabBadge.textContent = String(total);
  }
  const boardTabBadge = document.getElementById("mem-tab-board-badge");
  if (boardTabBadge) {
    if (leases > 0) {
      boardTabBadge.hidden = false;
      boardTabBadge.className = "seg-badge warn";
      boardTabBadge.textContent = String(leases) + " " + L.collabLeaseUnit;
    } else if (boardCount > 0) {
      boardTabBadge.hidden = false;
      boardTabBadge.className = "seg-badge";
      boardTabBadge.textContent = String(boardCount);
    } else {
      boardTabBadge.hidden = true;
    }
  }
  setText("mem-summary-meta", L.memSummaryText(total, pinned, threads, leases));
}

function renderMemorySummary(d) {
  const L = tr();
  const enabled = isBuiltinMemoryEnabled(d);
  const extSrvs = getExternalMemoryServers(d);
  const sw = document.getElementById("mem-enabled-switch");
  if (sw) sw.setAttribute("aria-checked", String(enabled));
  const banner = document.getElementById("mem-disabled-banner");
  if (banner) {
    banner.hidden = enabled;
    setText("mem-disabled-note", extSrvs.length ? L.memDisabledExtNote(extSrvs.join(", ")) : L.memDisabledNote);
  }
  const conflictBanner = document.getElementById("mem-ext-conflict-banner");
  if (conflictBanner) {
    const showConflict = enabled && extSrvs.length > 0;
    conflictBanner.hidden = !showConflict;
    if (showConflict) {
      setText("mem-ext-conflict-note", L.memExtConflictNote(extSrvs.join(", ")));
    }
  }

  updateMemoryBadgesFromState();

  const summarySig = JSON.stringify((d && d.memory_summary) || null) + "|" + String(enabled);
  if (summarySig !== lastMemSummarySig) {
    lastMemSummarySig = summarySig;
    memStale = true;
    collabStale = true;
    lastSig.memList = "";
    renderMemoryList();
  }
  if (currentView === "memory") {
    ensureMemoryViewLoaded();
  }
}

function ensureMemoryViewLoaded() {
  if (currentView !== "memory") return;
  if (memorySubTab === "memory") {
    if ((!memLoaded || memStale) && !memLoading) loadMemory(false);
  } else {
    if ((!collabLoaded || collabStale) && !collabLoading) loadCollab(false);
  }
}

async function loadMemory(showErrToast) {
  const reqId = ++memReqSeq;
  memLoading = true;
  memError = "";
  if (!memLoaded) {
    lastSig.memList = "";
    renderMemoryList();
  }
  try {
    const params = new URLSearchParams();
    const qEl = document.getElementById("mem-search");
    const scEl = document.getElementById("mem-filter-scope");
    const kdEl = document.getElementById("mem-filter-kind");
    const pinEl = document.getElementById("mem-filter-pinned");
    const q = qEl ? qEl.value.trim() : "";
    const sc = scEl ? scEl.value : "";
    const kd = kdEl ? kdEl.value : "";
    const pinned = !!(pinEl && pinEl.checked);
    if (q) params.set("q", q);
    if (sc) params.set("scope", sc);
    if (kd) params.set("kind", kd);
    if (pinned) params.set("pinned", "true");
    params.set("limit", "100");

    const r = await fetch("/_local/api/memory?" + params.toString(), { cache: "no-store" });
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (reqId !== memReqSeq) return;
    if (!r.ok || data.ok === false) {
      throw new Error(data.error || ("HTTP " + r.status));
    }
    memItems = Array.isArray(data.items) ? data.items : [];
    memScopes = Array.isArray(data.scopes) ? data.scopes : [];
    memStats = (data.stats && typeof data.stats === "object") ? data.stats : {};
    memLoaded = true;
    memStale = false;
    updateScopeOptions(memScopes);
    updateMemoryBadgesFromState();
  } catch (e) {
    if (reqId !== memReqSeq) return;
    memError = (e && e.message) ? e.message : "Failed to load memory";
    memLoaded = true;
    memStale = false;
    if (showErrToast) showToast(tr().toastErr(memError));
  } finally {
    if (reqId === memReqSeq) {
      memLoading = false;
      lastSig.memList = "";
      renderMemoryList();
    }
  }
}

function memKindPillClass(kind) {
  const k = String(kind || "").toLowerCase();
  if (k === "rule") return "info";
  if (k === "pitfall") return "warn";
  if (k === "decision") return "accent";
  return "";
}

function renderMemoryList() {
  const wrap = document.getElementById("mem-list-wrap");
  if (!wrap) return;
  const L = tr();
  const enabled = isBuiltinMemoryEnabled(latestData);
  const extSrvs = getExternalMemoryServers(latestData);
  const sig = currentLang + "|" + String(enabled) + "|" + extSrvs.join(",") + "|" + String(memLoading) + "|" + memError + "|" + JSON.stringify(memItems);
  if (sig === lastSig.memList) return;
  lastSig.memList = sig;

  if (memLoading && !memItems.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.memLoading) + '</div>';
    return;
  }
  if (memError && !memItems.length) {
    wrap.innerHTML = '<div class="empty">' + esc(memError) + '</div>';
    return;
  }
  if (!memItems.length) {
    const emptyMsg = enabled
      ? L.memEmpty
      : (extSrvs.length ? L.memEmptyDelegated(extSrvs.join(", ")) : L.memEmptyDisabled);
    wrap.innerHTML = '<div class="empty">' + esc(emptyMsg) + '</div>';
    return;
  }

  const validIds = new Set(memItems.map(it => String(it.id || "")).filter(Boolean));
  pruneSetTo(openMemIds, validIds, MAX_OPEN_MEM);

  wrap.innerHTML = '<div class="mem-list">' + memItems.map(it => {
    const id = String(it.id || "");
    const pinned = !!it.pinned;
    const isHuman = String(it.trust_tier || "").toLowerCase() === "human";
    const kind = String(it.kind || "fact").toLowerCase();
    const kindLbl = (L.memKinds && L.memKinds[kind]) || kind;
    const scope = String(it.scope || "global");
    const author = String(it.author || "").trim();
    const title = String(it.title || "(Untitled)");
    const rawContent = String(it.content || "");
    const rawSummary = String(it.summary || "").trim();
    const previewSummary = rawSummary || (rawContent.length > 150 ? (rawContent.slice(0, 150) + "...") : rawContent);
    const tags = Array.isArray(it.tags)
      ? it.tags.map(t => String(t).trim()).filter(Boolean)
      : (typeof it.tags === "string" ? it.tags.split(",").map(t => t.trim()).filter(Boolean) : []);
    const openAttr = openMemIds.has(id) ? " open" : "";
    const tsStr = fmtDateTime(it.updated_at || it.created_at);

    return '<article class="mem-card' + (pinned ? ' is-pinned' : '') + '">' +
      '<div class="mem-card-head">' +
        '<div class="mem-card-badges">' +
          (pinned ? '<span class="pill accent">★ ' + esc(L.memPinnedTag) + '</span>' : '') +
          '<span class="pill ' + (isHuman ? 'ok' : '') + '">' + esc(isHuman ? L.memTrustHuman : L.memTrustAgent) + '</span>' +
          '<span class="pill ' + memKindPillClass(kind) + '">' + esc(kindLbl) + '</span>' +
          '<span class="chip">' + esc(scope) + '</span>' +
          (author ? '<span class="meta-tag">@' + esc(author) + '</span>' : '') +
        '</div>' +
        '<div class="mem-card-acts">' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="mem-toggle-pin" data-id="' + esc(id) + '" data-next="' + String(!pinned) + '">' +
            esc(pinned ? L.memUnpinBtn : L.memPinBtn) +
          '</button>' +
          (!isHuman
            ? '<button type="button" class="btn btn-xs" data-action="mem-promote" data-id="' + esc(id) + '">' + esc(L.memPromoteBtn) + '</button>'
            : '') +
          '<button type="button" class="btn btn-xs" data-action="mem-edit" data-id="' + esc(id) + '">' + esc(L.memEditBtn) + '</button>' +
          '<button type="button" class="btn btn-danger btn-xs" data-action="mem-delete" data-id="' + esc(id) + '">' + esc(L.memDeleteBtn) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="mem-card-title">' + esc(title) + '</div>' +
      (previewSummary ? '<p class="mem-card-summary">' + esc(previewSummary) + '</p>' : '') +
      (rawContent
        ? '<details class="mem-details" data-mem-detail-id="' + esc(id) + '"' + openAttr + '>' +
            '<summary>' + esc(L.memViewContent) + '</summary>' +
            '<div class="mem-content-body">' + esc(rawContent) + '</div>' +
          '</details>'
        : '') +
      '<div class="mem-card-foot">' +
        '<div class="chip-row">' + tags.map(tg => '<span class="chip">#' + esc(tg) + '</span>').join("") + '</div>' +
        '<span class="meta-tag">' + (it.seq ? ('#' + esc(it.seq) + ' · ') : '') + esc(tsStr) + '</span>' +
      '</div>' +
    '</article>';
  }).join("") + '</div>';
}

async function loadCollab(showErrToast) {
  const reqId = ++collabReqSeq;
  collabLoading = true;
  collabError = "";
  if (!collabLoaded) {
    lastSig.collabPosts = "";
    renderCollabPosts();
  }
  try {
    const params = new URLSearchParams();
    const kindEl = document.getElementById("collab-filter-kind");
    const kind = kindEl ? kindEl.value : "";
    if (collabFilterThread) params.set("thread_id", collabFilterThread);
    if (kind) params.set("kind", kind);
    params.set("limit", "80");

    const r = await fetch("/_local/api/collab?" + params.toString(), { cache: "no-store" });
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (reqId !== collabReqSeq) return;
    if (!r.ok || data.ok === false) {
      throw new Error(data.error || ("HTTP " + r.status));
    }
    collabPosts = Array.isArray(data.posts) ? data.posts : [];
    collabThreads = Array.isArray(data.threads) ? data.threads : [];
    collabLeases = Array.isArray(data.leases) ? data.leases : [];
    collabFetchedAtMs = Date.now();
    collabLoaded = true;
    collabStale = false;
    updateScopeOptions(memScopes);
    updateThreadDatalist(collabThreads);
    updateMemoryBadgesFromState();
  } catch (e) {
    if (reqId !== collabReqSeq) return;
    collabError = (e && e.message) ? e.message : "Failed to load collab board";
    collabLoaded = true;
    collabStale = false;
    if (showErrToast) showToast(tr().toastErr(collabError));
  } finally {
    if (reqId === collabReqSeq) {
      collabLoading = false;
      lastSig.collabLeases = "";
      lastSig.collabThreads = "";
      lastSig.collabPosts = "";
      renderCollabLeases();
      renderCollabThreads();
      renderCollabPosts();
    }
  }
}

function calcLeaseRemainingSec(lease) {
  const baseRem = Number(lease.remaining_sec);
  if (isFinite(baseRem) && collabFetchedAtMs > 0) {
    const elapsed = (Date.now() - collabFetchedAtMs) / 1000;
    return Math.max(0, Math.ceil(baseRem - elapsed));
  }
  if (lease.lease_until) {
    const raw = Number(lease.lease_until);
    const ms = isFinite(raw) ? (raw > 1e12 ? raw : raw * 1000) : Date.parse(lease.lease_until);
    if (isFinite(ms)) return Math.max(0, Math.ceil((ms - Date.now()) / 1000));
  }
  return 0;
}

function renderCollabLeases() {
  const panel = document.getElementById("collab-leases-panel");
  const wrap = document.getElementById("collab-leases-wrap");
  if (!panel || !wrap) return;
  const L = tr();
  const leases = Array.isArray(collabLeases) ? collabLeases : [];
  panel.hidden = leases.length === 0;
  setText("collab-leases-count", String(leases.length));
  if (!leases.length) {
    wrap.innerHTML = "";
    lastSig.collabLeases = "";
    return;
  }
  const sig = currentLang + "|" + JSON.stringify(leases);
  if (sig === lastSig.collabLeases) return;
  lastSig.collabLeases = sig;

  wrap.innerHTML = leases.map((ls, idx) => {
    const lid = String(ls.lease_id || "");
    const pkey = String(ls.path_key || "");
    const owner = String(ls.owner_author || ls.owner_principal || "agent");
    const rem = calcLeaseRemainingSec(ls);
    const note = String(ls.note || "").trim();
    const tid = String(ls.thread_id || "").trim();
    return '<div class="lease-row">' +
      '<div class="lease-main">' +
        '<span class="lease-path">' + esc(pkey) + '</span>' +
        (ls.is_prefix ? '<span class="pill">' + esc(L.collabLeasePrefix) + '</span>' : '') +
        '<span class="pill info">@' + esc(owner) + '</span>' +
        '<span class="pill warn mono" data-lease-rem="' + idx + '">' + esc(fmtCountdown(rem)) + '</span>' +
        (tid ? '<span class="chip">' + esc(tid) + '</span>' : '') +
        (note ? '<span class="lease-note">' + esc(note) + '</span>' : '') +
      '</div>' +
      '<button type="button" class="btn btn-danger btn-xs" data-action="lease-release" data-lease-id="' + esc(lid) + '" data-path-key="' + esc(pkey) + '" data-owner="' + esc(owner) + '">' +
        esc(L.collabLeaseReleaseBtn) +
      '</button>' +
    '</div>';
  }).join("");
}

function tickLeaseCountdowns() {
  if (currentView !== "memory" || memorySubTab !== "board" || !collabLeases.length) return;
  let expiredAny = false;
  collabLeases.forEach((ls, idx) => {
    const rem = calcLeaseRemainingSec(ls);
    const el = document.querySelector('[data-lease-rem="' + idx + '"]');
    if (el) el.textContent = fmtCountdown(rem);
    if (rem <= 0) expiredAny = true;
  });
  if (expiredAny && !collabLoading) {
    loadCollab(false);
  }
}

function renderCollabThreads() {
  const wrap = document.getElementById("collab-thread-pills");
  if (!wrap) return;
  const L = tr();
  const normalized = [];
  const seen = new Set();
  (Array.isArray(collabThreads) ? collabThreads : []).forEach(t => {
    const norm = normalizeThreadItem(t);
    if (norm.id && !seen.has(norm.id)) {
      seen.add(norm.id);
      normalized.push(norm);
    }
  });
  if (collabFilterThread && !seen.has(collabFilterThread)) {
    normalized.push({ id: collabFilterThread, count: null });
  }

  const sig = currentLang + "|" + collabFilterThread + "|" + JSON.stringify(normalized);
  if (sig === lastSig.collabThreads) return;
  lastSig.collabThreads = sig;

  wrap.innerHTML =
    '<button type="button" class="thread-pill" data-collab-thread="" aria-pressed="' + String(!collabFilterThread) + '">' +
      esc(L.collabThreadAll) +
    '</button>' +
    normalized.map(t =>
      '<button type="button" class="thread-pill" data-collab-thread="' + esc(t.id) + '" aria-pressed="' + String(collabFilterThread === t.id) + '">' +
        esc(t.id) + (t.count !== null ? (' (' + esc(t.count) + ')') : '') +
      '</button>'
    ).join("");
}

function collabKindPillClass(kind) {
  const k = String(kind || "").toLowerCase();
  if (k === "directive") return "warn";
  if (k === "handoff") return "info";
  if (k === "finding") return "ok";
  return "";
}

function renderCollabPosts() {
  const wrap = document.getElementById("collab-posts-wrap");
  if (!wrap) return;
  const L = tr();
  const sig = currentLang + "|" + String(collabLoading) + "|" + collabError + "|" + JSON.stringify(collabPosts);
  if (sig === lastSig.collabPosts) return;
  lastSig.collabPosts = sig;

  if (collabLoading && !collabPosts.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.collabLoading) + '</div>';
    return;
  }
  if (collabError && !collabPosts.length) {
    wrap.innerHTML = '<div class="empty">' + esc(collabError) + '</div>';
    return;
  }
  if (!collabPosts.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.collabEmpty) + '</div>';
    return;
  }

  wrap.innerHTML = '<div class="collab-list">' + collabPosts.map(p => {
    const seq = Number(p.seq) || 0;
    const isHuman = String(p.trust_tier || "").toLowerCase() === "human";
    const author = String(p.author || p.principal_id || (isHuman ? "human" : "agent"));
    const kind = String(p.kind || "note").toLowerCase();
    const kindLbl = (L.collabKinds && L.collabKinds[kind]) || kind;
    const tid = String(p.thread_id || "default");
    const scope = String(p.scope || "global");
    const toAuthor = String(p.to_author || "").trim();
    const wt = String(p.worktree_path || "").trim();
    const branch = String(p.branch || "").trim();
    const refs = Array.isArray(p.refs)
      ? p.refs.map(r => String(r).trim()).filter(Boolean)
      : (typeof p.refs === "string" && p.refs.trim() ? [p.refs.trim()] : []);
    const hasFoot = !!(wt || branch || refs.length);

    return '<article class="collab-post' + (isHuman ? ' is-human' : '') + '">' +
      '<div class="collab-post-head">' +
        '<div class="collab-post-meta">' +
          '<span class="meta-tag">#' + esc(seq) + '</span>' +
          '<span class="pill ' + (isHuman ? 'ok' : 'info') + '">' + esc(isHuman ? L.collabTrustHuman : L.collabTrustAgent) + '</span>' +
          '<span class="collab-author">' + esc(author) + '</span>' +
          (toAuthor ? '<span class="chip">-&gt; @' + esc(toAuthor.replace(/^@+/, "")) + '</span>' : '') +
          '<span class="pill ' + collabKindPillClass(kind) + '">' + esc(kindLbl) + '</span>' +
          '<span class="chip">' + esc(tid) + '</span>' +
          '<span class="chip">' + esc(scope) + '</span>' +
        '</div>' +
        '<div class="collab-post-acts">' +
          '<span class="meta-tag">' + esc(fmtDateTime(p.created_at)) + '</span>' +
          '<button type="button" class="btn btn-xs" data-action="collab-promote" data-seq="' + esc(seq) + '">' + esc(L.collabPromoteBtn) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="collab-post-body">' + esc(p.body || "") + '</div>' +
      (hasFoot
        ? '<div class="collab-post-foot">' +
            (branch ? '<span class="chip">branch: ' + esc(branch) + '</span>' : '') +
            (wt ? '<span class="chip">wt: ' + esc(wt) + '</span>' : '') +
            refs.map(r => '<span class="chip">ref: ' + esc(r) + '</span>').join("") +
          '</div>'
        : '') +
    '</article>';
  }).join("") + '</div>';
}

function openMemoryDialog(mode, data) {
  const L = tr();
  const d = data || {};
  memDialogState = {
    mode: mode || "create",
    id: String(d.id || ""),
    seq: Number(d.seq) || 0
  };
  setDlgErr("mem-dlg-err", "");
  if (mode === "edit") {
    setText("mem-dlg-title", L.memDlgEditTitle);
    setText("mem-dlg-sub", L.memDlgSub);
  } else if (mode === "promote") {
    setText("mem-dlg-title", L.memDlgPromoteTitle);
    setText("mem-dlg-sub", L.memDlgPromoteSub);
  } else {
    setText("mem-dlg-title", L.memDlgAddTitle);
    setText("mem-dlg-sub", L.memDlgSub);
  }

  const summaryField = document.getElementById("mem-dlg-summary-field");
  if (summaryField) summaryField.hidden = false;
  const tagsField = document.getElementById("mem-dlg-tags-field");
  if (tagsField) tagsField.hidden = false;

  const activeScopeFilter = (document.getElementById("mem-filter-scope") && document.getElementById("mem-filter-scope").value) || "global";
  document.getElementById("mem-dlg-scope").value = String(d.scope || activeScopeFilter || "global");
  document.getElementById("mem-dlg-kind").value = String(d.kind || "rule");
  document.getElementById("mem-dlg-title-in").value = String(d.title || "");
  document.getElementById("mem-dlg-summary").value = String(d.summary || "");
  document.getElementById("mem-dlg-content").value = String(d.content || "");
  const tagsStr = Array.isArray(d.tags) ? d.tags.join(", ") : String(d.tags || "");
  document.getElementById("mem-dlg-tags").value = tagsStr;
  document.getElementById("mem-dlg-pinned").checked = (mode === "promote") ? true : !!d.pinned;

  openModal("memory-dialog");
  const titleEl = document.getElementById("mem-dlg-title-in");
  if (titleEl) setTimeout(() => titleEl.focus(), 20);
}

async function saveMemoryDialog() {
  const L = tr();
  setDlgErr("mem-dlg-err", "");
  const scope = (document.getElementById("mem-dlg-scope").value || "").trim() || "global";
  const kind = document.getElementById("mem-dlg-kind").value || "rule";
  const title = (document.getElementById("mem-dlg-title-in").value || "").trim();
  const summary = (document.getElementById("mem-dlg-summary").value || "").trim();
  const content = (document.getElementById("mem-dlg-content").value || "").trim();
  const pinned = !!document.getElementById("mem-dlg-pinned").checked;
  const tagsRaw = (document.getElementById("mem-dlg-tags").value || "").trim();
  const tags = tagsRaw ? tagsRaw.split(",").map(s => s.trim()).filter(Boolean) : [];

  if (!title || !content) {
    setDlgErr("mem-dlg-err", L.memDlgNeedFields);
    return;
  }

  try {
    if (memDialogState.mode === "promote") {
      await apiPost("/_local/api/collab/promote", {
        seq: memDialogState.seq,
        title,
        summary,
        body: content,
        scope,
        kind,
        tags,
        pinned
      });
      closeModal("memory-dialog");
      showToast(L.toastCollabPromoted);
      memStale = true;
      await Promise.all([loadCollab(false), refresh(false)]);
    } else {
      const payload = { title, content, summary, scope, kind, tags, pinned };
      if (memDialogState.mode === "edit" && memDialogState.id) {
        payload.id = memDialogState.id;
      }
      await apiPost("/_local/api/memory", payload);
      closeModal("memory-dialog");
      showToast(L.toastMemSaved);
      await Promise.all([loadMemory(false), refresh(false)]);
    }
  } catch (e) {
    setDlgErr("mem-dlg-err", e.message);
  }
}

async function exportMemoryMarkdown() {
  const L = tr();
  const scEl = document.getElementById("mem-filter-scope");
  const sc = scEl ? scEl.value.trim() : "";
  const qs = sc ? ("?scope=" + encodeURIComponent(sc)) : "";
  const r = await fetch("/_local/api/memory/export" + qs, { cache: "no-store" });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (!r.ok || data.ok === false) {
    throw new Error(data.error || ("HTTP " + r.status));
  }
  await copyText(String(data.markdown || ""));
  showToast(L.toastMemExported);
}

async function submitCollabPost() {
  const L = tr();
  const scopeEl = document.getElementById("collab-post-scope");
  const threadEl = document.getElementById("collab-post-thread");
  const kindEl = document.getElementById("collab-post-kind");
  const toEl = document.getElementById("collab-post-to");
  const bodyEl = document.getElementById("collab-post-body");
  const submitBtn = document.getElementById("collab-post-submit");
  if (!bodyEl) return;

  const body = bodyEl.value.trim();
  if (!body) {
    showToast(L.collabNeedBody);
    bodyEl.focus();
    return;
  }
  const scope = (scopeEl && scopeEl.value.trim()) || "global";
  const thread_id = (threadEl && threadEl.value.trim()) || "default";
  const kind = (kindEl && kindEl.value) || "directive";
  const to_author = (toEl && toEl.value.trim().replace(/^@+/, "")) || "";

  if (submitBtn) submitBtn.disabled = true;
  try {
    await apiPost("/_local/api/collab/post", { body, scope, thread_id, kind, to_author });
    bodyEl.value = "";
    boardDraft.body = "";
    showToast(L.toastCollabPosted);
    await Promise.all([loadCollab(false), refresh(false)]);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
}

function buildHandoffPrompt() {
  const scopeEl = document.getElementById("collab-post-scope");
  const scope = (scopeEl && scopeEl.value.trim()) || "global";
  const tid = collabFilterThread || "";
  const args = ['action="resume"'];
  if (scope && scope !== "global") args.push('scope="' + scope + '"');
  if (tid) args.push('thread_id="' + tid + '"');
  const resumeCall = "collab_board(" + args.join(", ") + ")";
  const builtinOn = isBuiltinMemoryEnabled(latestData);
  const extSrvs = getExternalMemoryServers(latestData);

  if (builtinOn) {
    const memCall = (scope && scope !== "global")
      ? ('memory_manage(action="search", scope="' + scope + '", pinned=true)')
      : 'memory_manage(action="search", pinned=true)';
    if (currentLang === "zh") {
      return "请先调用 " + resumeCall + " 拉取最新协作板指令与交接状态，并调用 " + memCall + " 同步项目置顶记忆，然后再继续当前任务。";
    }
    return "First call " + resumeCall + " to read the latest directives and handoff context, and call " + memCall + " to sync pinned project memory before continuing.";
  }

  if (extSrvs.length > 0) {
    const extLabel = extSrvs.slice(0, 2).join(", ");
    if (currentLang === "zh") {
      return "请先调用 " + resumeCall + " 拉取最新协作板指令与交接状态，并按需通过外置记忆服务（" + extLabel + "）同步项目规则，然后再继续当前任务。";
    }
    return "First call " + resumeCall + " to read the latest directives and handoff context, and sync project rules from external memory (" + extLabel + ") as needed before continuing.";
  }

  if (currentLang === "zh") {
    return "请先调用 " + resumeCall + " 拉取最新协作板指令、最近轨迹与交接状态，然后再继续当前任务。";
  }
  return "First call " + resumeCall + " to read the latest directives, recent activity, and handoff context before continuing.";
}

// Central Event Delegation
document.addEventListener("click", async (ev) => {
  const themeBtn = ev.target.closest("[data-theme-btn]");
  if (themeBtn) { applyTheme(themeBtn.dataset.themeBtn, true); return; }

  const langBtn = ev.target.closest("[data-lang-btn]");
  if (langBtn) { setLang(langBtn.dataset.langBtn); return; }

  const navBtn = ev.target.closest(".nav-btn");
  if (navBtn && !navBtn.disabled) { setView(navBtn.dataset.view); return; }

  const filterBtn = ev.target.closest("[data-filter]");
  if (filterBtn) {
    auditFilter = filterBtn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.filter === auditFilter)));
    renderAuditOnly();
    return;
  }

  const hdModeBtn = ev.target.closest("[data-hd-mode]");
  if (hdModeBtn) {
    const m = hdModeBtn.dataset.hdMode;
    hdImportMode = (m === "catalog" || m === "direct") ? m : "auto";
    document.querySelectorAll("[data-hd-mode]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.hdMode === hdImportMode)));
    return;
  }

  const haTabBtn = ev.target.closest("[data-ha-tab]");
  if (haTabBtn) {
    haTab = haTabBtn.dataset.haTab === "json" ? "json" : "form";
    document.querySelectorAll("[data-ha-tab]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.haTab === haTab)));
    document.getElementById("ha-panel-form").hidden = haTab !== "form";
    document.getElementById("ha-panel-json").hidden = haTab !== "json";
    setDlgErr("ha-err", "");
    return;
  }

  const connTabBtn = ev.target.closest("[data-conn-tab]");
  if (connTabBtn) {
    connectTab = connTabBtn.dataset.connTab;
    renderConnectSnippet();
    return;
  }

  const memTabBtn = ev.target.closest("[data-mem-tab]");
  if (memTabBtn) {
    setMemorySubTab(memTabBtn.dataset.memTab);
    return;
  }

  const threadPillBtn = ev.target.closest("[data-collab-thread]");
  if (threadPillBtn) {
    collabFilterThread = threadPillBtn.dataset.collabThread || "";
    renderCollabThreads();
    loadCollab(true);
    return;
  }

  const actEl = ev.target.closest("[data-action]");
  if (!actEl) return;
  const act = actEl.dataset.action;
  const L = tr();

  if (act === "cancel-job" || act === "job-log") { ev.preventDefault(); ev.stopPropagation(); }

  try {
    if (act === "hide-toast") { hideToast(); return; }
    if (act === "close-dialog") { closeModal(actEl.dataset.dialog); return; }
    if (act === "manual-refresh") { await refresh(true); return; }
    if (act === "jump-view") { setView(actEl.dataset.view); return; }
    if (act === "open-revoke") { openModal("revoke-dialog"); return; }

    if (act === "copy-mcp") {
      if (!latestData) return;
      const u = latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp");
      await copyText(u);
      showToast(L.toastCopiedUrl(u));
      return;
    }

    if (act === "copy-token") {
      const d = await apiPost("/_local/api/token", {});
      await copyText(d.token);
      showToast(L.toastCopiedTok);
      return;
    }

    if (act === "gen-pairing-code") {
      await generatePairingCode(actEl);
      return;
    }

    if (act === "copy-pairing-code") {
      if (!pairingState.code) return;
      if (Date.now() >= pairingState.expiresAtMs) {
        renderPairingState();
        return;
      }
      await copyText(pairingState.code);
      showToast(L.toastPairCopied);
      return;
    }

    if (act === "toggle-pause") {
      if (!latestData || latestData.read_only) return;
      const next = !latestData.writes_paused;
      await apiPost("/_local/api/pause", { paused: next });
      showToast(next ? L.toastPaused : L.toastResumed);
      refresh(false);
      return;
    }

    if (act === "switch-mode") {
      const mode = actEl.dataset.mode;
      await apiPost("/_local/api/config", { security_profile: mode });
      const mObj = L.modes.find(x => x.id === mode);
      showToast(L.toastModeSwitched(mObj ? mObj.name : mode));
      refresh(false);
      return;
    }

    if (act === "select-ob-mode") {
      obSelectedMode = actEl.dataset.mode;
      renderOnboardingModes();
      return;
    }

    if (act === "complete-onboarding") {
      setDlgErr("ob-err", "");
      const ws = (document.getElementById("ob-ws-input").value || "").trim();
      if (!ws) { setDlgErr("ob-err", L.obNeedWs); return; }
      await apiPost("/_local/api/config", { workspace_root: ws, security_profile: obSelectedMode, complete_setup: true });
      showToast(L.obDone);
      await refresh(false);
      setView("overview");
      return;
    }

    if (act === "open-folder") {
      const target = actEl.dataset.target || "workspace";
      const initP = target === "onboarding"
        ? document.getElementById("ob-ws-input").value.trim()
        : (target === "mount" ? document.getElementById("mdlg-path").value.trim()
        : (target === "hub-cwd" ? document.getElementById("ha-cwd").value.trim() : undefined));
      await openFolderPicker(target, initP);
      return;
    }
    if (act === "fp-up") { await loadFolderPath(fpState.parent); return; }
    if (act === "fp-go") { await loadFolderPath(document.getElementById("fp-path-input").value.trim()); return; }
    if (act === "fp-enter") { await loadFolderPath(actEl.dataset.path); return; }
    if (act === "fp-select") { await selectCurrentFolder(); return; }

    if (act === "toggle-broad-roots") {
      const next = !(latestData && latestData.allow_broad_roots);
      await apiPost("/_local/api/config", { allow_broad_roots: next });
      showToast(next ? L.toastBroadOn : L.toastBroadOff);
      refresh(false);
      return;
    }
    if (act === "mount-all-drives") {
      await apiPost("/_local/api/config", { mount_all_drives: true });
      showToast(L.toastDrivesMounted);
      refresh(false);
      return;
    }
    if (act === "toggle-desktop-handoff") {
      const next = !(latestData && latestData.allow_desktop_handoff);
      const body = next
        ? { allow_desktop_handoff: true }
        : { allow_desktop_handoff: false, allow_clipboard_read: false };
      await apiPost("/_local/api/config", body);
      showToast(next ? L.toastDesktopOn : L.toastDesktopOff);
      refresh(false);
      return;
    }
    if (act === "toggle-clipboard-read") {
      if (!latestData || !latestData.allow_desktop_handoff) return;
      const next = !latestData.allow_clipboard_read;
      await apiPost("/_local/api/config", { allow_clipboard_read: next });
      showToast(next ? L.toastClipReadOn : L.toastClipReadOff);
      refresh(false);
      return;
    }
    if (act === "open-vision-dialog") {
      setDlgErr("vdlg-err", "");
      const d = latestData || {};
      const provEl = document.getElementById("vdlg-provider");
      const urlEl = document.getElementById("vdlg-url");
      const modelEl = document.getElementById("vdlg-model");
      const keyEl = document.getElementById("vdlg-key");
      const clearEl = document.getElementById("vdlg-clear-key");
      const autoEl = document.getElementById("vdlg-auto");
      if (provEl) provEl.value = String(d.vision_provider || "off");
      if (urlEl) urlEl.value = String(d.vision_base_url || "");
      if (modelEl) modelEl.value = String(d.vision_model || "");
      if (keyEl) {
        keyEl.value = "";
        keyEl.placeholder = d.vision_has_api_key ? L.vdlgKeyPhSaved : L.vdlgKeyPhNew;
      }
      if (clearEl) clearEl.checked = false;
      const clearWrap = document.getElementById("vdlg-clear-key-wrap");
      if (clearWrap) clearWrap.hidden = !d.vision_has_api_key;
      if (autoEl) autoEl.checked = d.vision_auto !== false;
      syncVisionDialogFields();
      openModal("vision-dialog");
      return;
    }
    if (act === "vision-preset") {
      const vp = actEl.dataset.vp || "";
      const provEl = document.getElementById("vdlg-provider");
      const urlEl = document.getElementById("vdlg-url");
      const modelEl = document.getElementById("vdlg-model");
      const autoEl = document.getElementById("vdlg-auto");
      if (vp === "ollama") {
        if (provEl) provEl.value = "openai";
        if (urlEl) urlEl.value = "http://127.0.0.1:11434/v1";
        if (modelEl && !modelEl.value.trim()) modelEl.value = "qwen2.5vl:7b";
      } else if (vp === "lmstudio") {
        if (provEl) provEl.value = "openai";
        if (urlEl) urlEl.value = "http://127.0.0.1:1234/v1";
        if (modelEl && !modelEl.value.trim()) modelEl.value = "local-vision-model";
      } else if (vp === "gemini") {
        if (provEl) provEl.value = "gemini";
        if (urlEl) urlEl.value = "https://generativelanguage.googleapis.com/v1beta";
        if (modelEl) modelEl.value = "gemini-2.5-flash";
      } else if (vp === "ocr") {
        if (provEl) provEl.value = "ocr";
      }
      if (autoEl) autoEl.checked = true;
      syncVisionDialogFields();
      return;
    }
    if (act === "save-vision-dialog") {
      setDlgErr("vdlg-err", "");
      const prov = (document.getElementById("vdlg-provider") || {}).value || "off";
      const baseUrl = ((document.getElementById("vdlg-url") || {}).value || "").trim();
      const model = ((document.getElementById("vdlg-model") || {}).value || "").trim();
      const apiKey = ((document.getElementById("vdlg-key") || {}).value || "").trim();
      const clearKey = !!((document.getElementById("vdlg-clear-key") || {}).checked);
      const autoOn = !!((document.getElementById("vdlg-auto") || {}).checked);
      const hasSaved = !!(latestData && latestData.vision_has_api_key);
      if (prov === "openai" && !model) {
        setDlgErr("vdlg-err", L.vdlgNeedModel);
        return;
      }
      if (prov === "gemini" && !apiKey && (!hasSaved || clearKey)) {
        setDlgErr("vdlg-err", L.vdlgNeedKey);
        return;
      }
      const payload = {
        vision_provider: prov,
        vision_base_url: baseUrl,
        vision_model: model,
        vision_auto: autoOn,
      };
      if (clearKey) payload.vision_clear_api_key = true;
      else if (apiKey) payload.vision_api_key = apiKey;
      try {
        await apiPost("/_local/api/config", payload);
        closeModal("vision-dialog");
        showToast(L.toastVisionSaved);
        refresh(false);
      } catch (e) { setDlgErr("vdlg-err", e.message); }
      return;
    }

    if (act === "open-add-mount") {
      setDlgErr("mdlg-err", "");
      document.getElementById("mdlg-path").value = "";
      document.getElementById("mdlg-alias").value = "";
      document.getElementById("mdlg-mode").value = "rw";
      openModal("mount-dialog");
      return;
    }

    if (act === "save-mount") {
      setDlgErr("mdlg-err", "");
      const path = document.getElementById("mdlg-path").value.trim();
      const alias = document.getElementById("mdlg-alias").value.trim();
      const mode = document.getElementById("mdlg-mode").value === "ro" ? "ro" : "rw";
      if (!path || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(alias)) {
        setDlgErr("mdlg-err", L.mdlgNeedBoth);
        return;
      }
      const mounts = normalizeMounts(latestData);
      if (mounts.some(m => m.alias.toLowerCase() === alias.toLowerCase())) {
        setDlgErr("mdlg-err", L.mdlgDupAlias);
        return;
      }
      mounts.push({ alias, path, mode });
      try {
        await apiPost("/_local/api/config", { extra_mounts: mounts });
        closeModal("mount-dialog");
        showToast(L.toastMountsUpdated);
        refresh(false);
      } catch (e) { setDlgErr("mdlg-err", e.message); }
      return;
    }

    if (act === "toggle-mount-mode") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).map(m =>
        m.alias === alias ? { ...m, mode: (m.mode === "ro" ? "rw" : "ro") } : m
      );
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "remove-mount") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).filter(m => m.alias !== alias);
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "hub-refresh-presets") {
      await loadHubPresets(true);
      return;
    }

    if (act === "hub-add-preset") {
      const presetId = actEl.dataset.presetId;
      if (!presetId || addingPresets.has(presetId)) return;
      addingPresets.add(presetId);
      lastSig.hubPresets = "";
      renderHubPresets();
      try {
        await apiPost("/_local/api/hub/preset", { preset_id: presetId, probe: true });
        const meta = (L.hubPresetMeta && L.hubPresetMeta[presetId]) || {};
        showToast(L.toastPresetAdded(meta.label || presetId));
        await Promise.all([refresh(false), loadHubPresets(false)]);
        setTimeout(() => refresh(false), 3000);
      } finally {
        addingPresets.delete(presetId);
        lastSig.hubPresets = "";
        renderHubPresets();
      }
      return;
    }

    if (act === "open-hub-discover") { await openHubDiscover(); return; }
    if (act === "hub-do-import") { await doHubImport(); return; }

    if (act === "open-hub-add") {
      setDlgErr("ha-err", "");
      document.getElementById("ha-name").value = "";
      document.getElementById("ha-cmd").value = "";
      document.getElementById("ha-args").value = "";
      document.getElementById("ha-cwd").value = "";
      document.getElementById("ha-env").value = "";
      document.getElementById("ha-json").value = "";
      document.getElementById("ha-mode").value = "direct";
      document.getElementById("ha-ro").checked = false;
      openModal("hub-add-dialog");
      return;
    }
    if (act === "hub-do-upsert") { await doHubUpsert(); return; }

    if (act === "hub-toggle-enable") {
      const name = actEl.dataset.name;
      const enabled = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { enabled });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-set-mode") {
      const name = actEl.dataset.name;
      const mode = actEl.dataset.mode === "catalog" ? "catalog" : "direct";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { mode });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-toggle-ro") {
      const name = actEl.dataset.name;
      const read_only = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { read_only });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-batch") {
      const batchAct = actEl.dataset.batch || "optimize_smart";
      actEl.disabled = true;
      try {
        const res = await apiPost("/_local/api/hub/batch", { action: batchAct });
        if (batchAct === "refresh_all") {
          showToast(L.toastHubRefreshAll(res.succeeded ?? 0, res.total ?? 0));
        } else {
          showToast(L.toastHubOptimized(res.changed_count ?? 0));
        }
        refresh(false);
      } finally {
        actEl.disabled = false;
      }
      return;
    }
    if (act === "hub-refresh") {
      const name = actEl.dataset.name;
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/refresh", {});
      showToast(L.toastHubRefreshed(name));
      refresh(false);
      return;
    }
    if (act === "hub-delete") {
      const name = actEl.dataset.name;
      openConfirm(L.hubDelConfirmTitle(name), L.hubDelConfirmDesc, L.hubDelete, async () => {
        await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/delete", {});
        showToast(L.toastHubDeleted(name));
        await refresh(false);
        loadHubPresets(false);
      });
      return;
    }

    if (act === "proc-ctrlc") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: "", send_ctrl_c: true });
      showToast(L.toastProcCtrlC);
      refresh(false);
      return;
    }
    if (act === "proc-stop") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/stop", {});
      showToast(L.toastProcStopped);
      refresh(false);
      return;
    }
    if (act === "copy-snippet") {
      await copyText(buildConnectSnippet(connectTab));
      showToast(L.toastCopiedSnippet);
      return;
    }

    if (act === "job-log") {
      await openJobLog(actEl.dataset.id);
      return;
    }

    if (act === "job-log-copy") {
      const txt = document.getElementById("job-log-pre").textContent || "";
      await copyText(txt);
      showToast(L.toastCopiedLog);
      return;
    }

    if (act === "job-log-cancel" && activeJobLogId) {
      await apiPost("/_local/api/jobs/" + encodeURIComponent(activeJobLogId) + "/cancel", {});
      showToast(L.toastCancelled(activeJobLogId));
      await fetchJobLogOnce(activeJobLogId, false);
      refresh(false);
      return;
    }

    if (act === "cancel-job") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/jobs/" + encodeURIComponent(id) + "/cancel", {});
      showToast(L.toastCancelled(id));
      refresh(false);
      return;
    }
    if (act === "cp-diff") { await openCheckpointDiff(actEl.dataset.id); return; }
    if (act === "cp-restore") { await triggerCheckpointRestore(actEl.dataset.id); return; }
    if (act === "diff-trigger-restore" && activeDiffCpId) { await triggerCheckpointRestore(activeDiffCpId); return; }

    // OAuth Grant Alias & Single-Grant Revoke
    if (act === "grant-alias") {
      openGrantAliasDialog(actEl.dataset.familyId, actEl.dataset.alias, actEl.dataset.clientName);
      return;
    }
    if (act === "save-grant-alias") {
      await saveGrantAlias();
      return;
    }
    if (act === "grant-revoke") {
      const fid = actEl.dataset.familyId;
      const lbl = actEl.dataset.label || fid || "client";
      openConfirm(L.grantRevokeTitle(lbl), L.grantRevokeDesc, L.grantRevokeBtn, async () => {
        const res = await apiPost("/_local/api/oauth/grants/" + encodeURIComponent(fid) + "/revoke", {});
        showToast(L.toastGrantRevoked(res.revoked ?? 0));
        refresh(false);
      });
      return;
    }

    // Built-in Memory & Collab Board Actions
    if (act === "toggle-builtin-memory" || act === "disable-builtin-memory" || act === "enable-builtin-memory") {
      const next = act === "disable-builtin-memory"
        ? false
        : (act === "enable-builtin-memory" ? true : !isBuiltinMemoryEnabled(latestData));
      await apiPost("/_local/api/config", { builtin_memory_enabled: next });
      showToast(next ? L.toastMemEnabledOn : L.toastMemEnabledOff);
      memStale = true;
      collabStale = true;
      await refresh(false);
      return;
    }
    if (act === "refresh-memory-view") {
      memStale = true;
      collabStale = true;
      await refresh(true);
      return;
    }
    if (act === "open-memory-add") {
      openMemoryDialog("create", {});
      return;
    }
    if (act === "save-memory-dialog") {
      await saveMemoryDialog();
      return;
    }
    if (act === "mem-export") {
      await exportMemoryMarkdown();
      return;
    }
    if (act === "mem-toggle-pin") {
      const id = actEl.dataset.id;
      const pinned = actEl.dataset.next === "true";
      await apiPost("/_local/api/memory/" + encodeURIComponent(id) + "/pin", { pinned });
      showToast(pinned ? L.toastMemPinned : L.toastMemUnpinned);
      await Promise.all([loadMemory(false), refresh(false)]);
      return;
    }
    if (act === "mem-promote") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/memory/" + encodeURIComponent(id) + "/promote", { pinned: true });
      showToast(L.toastMemPromoted);
      await Promise.all([loadMemory(false), refresh(false)]);
      return;
    }
    if (act === "mem-edit") {
      const id = actEl.dataset.id;
      const item = memItems.find(it => String(it.id || "") === String(id));
      if (item) openMemoryDialog("edit", item);
      return;
    }
    if (act === "mem-delete") {
      const id = actEl.dataset.id;
      const item = memItems.find(it => String(it.id || "") === String(id));
      const title = (item && item.title) || id;
      openConfirm(L.memDelConfirmTitle(title), L.memDelConfirmDesc, L.memDeleteBtn, async () => {
        await apiDelete("/_local/api/memory/" + encodeURIComponent(id));
        showToast(L.toastMemDeleted);
        await Promise.all([loadMemory(false), refresh(false)]);
      });
      return;
    }
    if (act === "lease-release") {
      const lid = actEl.dataset.leaseId;
      const pkey = actEl.dataset.pathKey || lid;
      const owner = actEl.dataset.owner || "";
      openConfirm(L.collabLeaseReleaseTitle(pkey), L.collabLeaseReleaseDesc(pkey, owner), L.collabLeaseReleaseBtn, async () => {
        await apiPost("/_local/api/collab/leases/" + encodeURIComponent(lid) + "/release", {});
        showToast(L.toastLeaseReleased);
        await Promise.all([loadCollab(false), refresh(false)]);
      });
      return;
    }
    if (act === "collab-promote") {
      const seq = Number(actEl.dataset.seq) || 0;
      const post = collabPosts.find(p => Number(p.seq) === seq);
      if (!post) return;
      const bodyStr = String(post.body || "").trim();
      const firstLine = bodyStr.split(/\r?\n/)[0].slice(0, 72);
      const suggestedKind = (post.kind === "directive") ? "rule" : ((post.kind === "finding") ? "fact" : "decision");
      openMemoryDialog("promote", {
        seq,
        scope: post.scope || "global",
        kind: suggestedKind,
        title: firstLine || ("Post #" + seq),
        summary: "",
        content: bodyStr,
        pinned: true
      });
      return;
    }
    if (act === "copy-handoff-prompt") {
      await copyText(buildHandoffPrompt());
      showToast(L.toastHandoffCopied);
      return;
    }
    const ngTabBtn = ev.target.closest("[data-node-guide-tab]");
    if (ngTabBtn) {
      nodeGuideTab = ngTabBtn.dataset.nodeGuideTab || "easytier";
      document.querySelectorAll("[data-node-guide-tab]").forEach(b => {
        b.setAttribute("aria-pressed", String(b.dataset.nodeGuideTab === nodeGuideTab));
      });
      renderNodeGuideSnippet();
      return;
    }
    if (act === "refresh-nodes") {
      await loadNodesView();
      return;
    }
    if (act === "probe-all-nodes") {
      const activeNodes = ((latestNodesData && latestNodesData.nodes) || []).filter(n => !n.revoked_at && n.status !== "revoked");
      if (!activeNodes.length || nodesProbingAll) return;
      nodesProbingAll = true;
      setText("btn-probe-all-nodes", L.nodesProbingBtn);
      const pAllBtn = document.getElementById("btn-probe-all-nodes");
      if (pAllBtn) pAllBtn.disabled = true;
      try {
        const results = await Promise.allSettled(
          activeNodes.map(n => apiPost("/_local/api/nodes/" + encodeURIComponent(n.node_id) + "/probe", {}))
        );
        let okCnt = 0, failCnt = 0;
        results.forEach(r => {
          if (r.status === "fulfilled" && r.value && r.value.ok) okCnt += 1;
          else failCnt += 1;
        });
        showToast(L.toastNodeProbeBatch(okCnt, failCnt));
      } finally {
        nodesProbingAll = false;
        setText("btn-probe-all-nodes", L.nodesProbeAllBtn);
        await loadNodesView();
      }
      return;
    }
    if (act === "node-pair") {
      const nidEl = document.getElementById("node-pair-id");
      const alEl = document.getElementById("node-pair-alias");
      const nid = (nidEl && nidEl.value || "").trim().toLowerCase();
      const alias = (alEl && alEl.value || "").trim();
      if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(nid) || nid === "local" || nid === "all") {
        showToast(L.toastNodeIdRequired);
        if (nidEl) nidEl.focus();
        return;
      }
      const res = await apiPost("/_local/api/nodes/pair", { node_id: nid, alias });
      const ttl = Number(res.ttl_sec) || 120;
      activeNodePair = {
        code: String(res.code || ""),
        node_id: String(res.node_id || nid),
        alias: String(res.alias || alias || ""),
        expiresAtMs: Date.now() + ttl * 1000
      };
      startNodePairTimer();
      renderNodePairState();
      renderNodeGuideSnippet();
      showToast(L.toastNodePairGen);
      return;
    }
    if (act === "copy-node-cmd") {
      if (!activeNodePair || !activeNodePair.code) return;
      try {
        await copyText(buildNodeJoinCommand(activeNodePair.code, nodeGuideTab));
        showToast(L.toastNodeCmdCopied);
      } catch (e) {
        showToast(L.toastCopyErr || L.toastErr(e.message));
      }
      return;
    }
    if (act === "copy-node-code") {
      if (!activeNodePair || !activeNodePair.code) return;
      try {
        await copyText(activeNodePair.code);
        showToast(L.toastNodeCodeCopied);
      } catch (e) {
        showToast(L.toastCopyErr || L.toastErr(e.message));
      }
      return;
    }
    if (act === "copy-node-guide") {
      const pre = document.getElementById("node-guide-snippet");
      try {
        await copyText(pre ? pre.textContent : "");
        showToast(L.toastNodeCmdCopied);
      } catch (e) {
        showToast(L.toastCopyErr || L.toastErr(e.message));
      }
      return;
    }
    if (act === "node-revoke") {
      const nid = actEl.dataset.nodeId || "";
      const label = actEl.dataset.nodeLabel || nid;
      if (!nid) return;
      openConfirm(
        L.nodesRevokeConfirmTitle(label),
        L.nodesRevokeConfirmDesc,
        L.nodesRevokeBtn,
        async () => {
          await apiPost("/_local/api/nodes/" + encodeURIComponent(nid) + "/revoke", {});
          showToast(L.toastNodeRevoked(nid));
          await loadNodesView();
        }
      );
      return;
    }
    if (act === "node-probe") {
      const nid = actEl.dataset.nodeId || "";
      if (!nid) return;
      actEl.disabled = true;
      try {
        const res = await apiPost("/_local/api/nodes/" + encodeURIComponent(nid) + "/probe", {});
        showToast(res.ok ? L.toastNodeProbeOk(res.rtt_ms || 0) : L.toastNodeProbeFail(res.error || ""));
      } finally {
        actEl.disabled = false;
        await loadNodesView();
      }
      return;
    }
    if (act === "acl-toggle-gw") {
      const row = actEl.closest("[data-grant-acl-row]");
      const fid = row ? (row.dataset.familyId || "") : "";
      const next = actEl.getAttribute("aria-checked") !== "true";
      actEl.setAttribute("aria-checked", String(next));
      if (fid && row) {
        const nodesIn = row.querySelector("input[data-acl-nodes]");
        dirtyGrantAcls.set(fid, { nodesRaw: nodesIn ? nodesIn.value : "local", globalWrite: next });
        const saveBtn = row.querySelector('[data-action="grant-acl-save"]');
        if (saveBtn) saveBtn.classList.add("btn-primary");
      }
      return;
    }
    if (act === "grant-acl-save") {
      const fid = actEl.dataset.familyId || "";
      const row = actEl.closest("[data-grant-acl-row]");
      if (!fid || !row) return;
      const nodesIn = row.querySelector("input[data-acl-nodes]");
      const gwBtn = row.querySelector("[data-acl-gw]");
      const allowedNodes = (nodesIn ? nodesIn.value : "local").split(/[,;\s]+/).map(s => s.trim()).filter(Boolean);
      const globalWrite = !!(gwBtn && gwBtn.getAttribute("aria-checked") === "true");
      await apiPost("/_local/api/oauth/grants/" + encodeURIComponent(fid) + "/acl", {
        allowed_nodes: allowedNodes,
        global_write: globalWrite
      });
      dirtyGrantAcls.delete(fid);
      showToast(L.toastGrantAclSaved);
      await loadNodesView();
      return;
    }
    if (act === "edge-kill-toggle") {
      const paused = !!(latestNodesData && latestNodesData.edge && latestNodesData.edge.remote_rpc_paused);
      await apiPost("/_local/api/edge/kill-switch", { action: paused ? "resume" : "pause" });
      showToast(paused ? L.toastEdgeResumed : L.toastEdgePaused);
      await loadNodesView();
      return;
    }
    if (act === "edge-kill-revoke") {
      openConfirm(
        L.edgeRevokeConfirmTitle,
        L.edgeRevokeConfirmDesc,
        L.edgeKsRevoke,
        async () => {
          await apiPost("/_local/api/edge/kill-switch", { action: "revoke" });
          showToast(L.toastEdgeRevoked);
          await loadNodesView();
        }
      );
      return;
    }
  } catch (e) {
    if (act === "complete-onboarding") setDlgErr("ob-err", e.message);
    else showToast(L.toastErr(e.message));
  }
});

// Input & Form Handlers
document.getElementById("audit-search").addEventListener("input", renderAuditOnly);
document.getElementById("fp-filter-input").addEventListener("input", renderFolderList);
document.getElementById("fp-path-input").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    loadFolderPath(ev.target.value.trim());
  }
});

const gaAliasInput = document.getElementById("ga-alias-input");
if (gaAliasInput) {
  gaAliasInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      saveGrantAlias();
    }
  });
}

const memSearchInput = document.getElementById("mem-search");
if (memSearchInput) {
  memSearchInput.addEventListener("input", () => {
    clearTimeout(memSearchTimer);
    memSearchTimer = setTimeout(() => { loadMemory(false); }, 250);
  });
}
["mem-filter-scope", "mem-filter-kind", "mem-filter-pinned"].forEach(id => {
  const el = document.getElementById(id);
  if (el) el.addEventListener("change", () => { loadMemory(false); });
});

const collabFilterKindEl = document.getElementById("collab-filter-kind");
if (collabFilterKindEl) {
  collabFilterKindEl.addEventListener("change", () => { loadCollab(false); });
}

// Preserve Human Overseer quick-post draft across refreshes
const collabForm = document.getElementById("collab-post-form");
if (collabForm) {
  const syncBoardDraft = () => {
    const s = document.getElementById("collab-post-scope");
    const t = document.getElementById("collab-post-thread");
    const k = document.getElementById("collab-post-kind");
    const to = document.getElementById("collab-post-to");
    const b = document.getElementById("collab-post-body");
    if (s) boardDraft.scope = s.value;
    if (t) boardDraft.thread_id = t.value;
    if (k) boardDraft.kind = k.value;
    if (to) boardDraft.to_author = to.value;
    if (b) boardDraft.body = b.value;
  };
  collabForm.addEventListener("input", syncBoardDraft);
  collabForm.addEventListener("change", syncBoardDraft);
  collabForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await submitCollabPost();
    } catch (e) {
      showToast(tr().toastErr(e.message));
    }
  });
  const bodyTa = document.getElementById("collab-post-body");
  if (bodyTa) {
    bodyTa.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
        ev.preventDefault();
        collabForm.requestSubmit();
      }
    });
  }
}

document.addEventListener("input", (ev) => {
  const inp = ev.target.closest("[data-proc-input]");
  if (inp) setCappedMap(procDrafts, inp.dataset.procInput, inp.value, MAX_PROC_DRAFTS);
});

document.addEventListener("submit", async (ev) => {
  const form = ev.target.closest("[data-proc-form]");
  if (!form) return;
  ev.preventDefault();
  const id = form.dataset.procForm;
  const inp = form.querySelector("[data-proc-input]");
  if (!inp) return;
  const val = inp.value;
  try {
    await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: val + "\n", send_ctrl_c: false });
    inp.value = "";
    setCappedMap(procDrafts, id, "", MAX_PROC_DRAFTS);
    showToast(tr().toastProcSent);
    refresh(false);
  } catch (e) {
    showToast(tr().toastErr(e.message));
  }
});

// Track <details> open states across polls (bounded)
document.addEventListener("toggle", (ev) => {
  const el = ev.target;
  if (!(el instanceof HTMLDetailsElement)) return;
  if (el.dataset.jobId) {
    if (el.open) addCappedSet(openJobIds, el.dataset.jobId, MAX_OPEN_JOBS);
    else openJobIds.delete(el.dataset.jobId);
  }
  if (el.dataset.auditKey) {
    if (el.open) addCappedSet(openAuditKeys, el.dataset.auditKey, MAX_OPEN_AUDIT);
    else openAuditKeys.delete(el.dataset.auditKey);
  }
  if (el.dataset.memDetailId) {
    if (el.open) addCappedSet(openMemIds, el.dataset.memDetailId, MAX_OPEN_MEM);
    else openMemIds.delete(el.dataset.memDetailId);
  }
}, true);

// Cross-tab Sync & Smart Visibility/Dialog-Aware Polling
window.addEventListener("storage", (ev) => {
  if (ev.key === "gembridge-theme") applyTheme(ev.newValue || "light", false);
  if (ev.key === "gembridge-lang") {
    currentLang = (ev.newValue === "en") ? "en" : "zh";
    resetSigs();
    applyStaticLabels();
    if (latestData) render(latestData);
    renderHubPresets();
    renderMemoryList();
    renderCollabLeases();
    renderCollabThreads();
    renderCollabPosts();
  }
});

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !document.querySelector("dialog[open]")) {
    refresh(false);
  }
});

function syncVisionDialogFields() {
  const provEl = document.getElementById("vdlg-provider");
  const prov = provEl ? provEl.value : "off";
  const apiFields = document.getElementById("vdlg-api-fields");
  const autoWrap = document.getElementById("vdlg-auto-wrap");
  const urlEl = document.getElementById("vdlg-url");
  const modelEl = document.getElementById("vdlg-model");
  if (apiFields) apiFields.hidden = (prov !== "gemini" && prov !== "openai");
  if (autoWrap) autoWrap.hidden = (prov === "off");
  if (urlEl) {
    urlEl.placeholder = prov === "gemini"
      ? "https://generativelanguage.googleapis.com/v1beta"
      : "http://127.0.0.1:11434/v1";
  }
  if (modelEl) {
    modelEl.placeholder = prov === "gemini" ? "gemini-2.5-flash" : "qwen2.5vl:7b";
  }
}

const visionProvSelect = document.getElementById("vdlg-provider");
if (visionProvSelect) {
  visionProvSelect.addEventListener("change", syncVisionDialogFields);
}

let latestNodesData = null;
let activeNodePair = null;
let nodePairTimer = null;
let nodeGuideTab = "easytier";
let nodesProbingAll = false;
const dirtyGrantAcls = new Map();

function shQuote(val) {
  const s = String(val ?? "");
  if (/^[a-zA-Z0-9._:/-]+$/.test(s)) return s;
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

function buildNodeJoinCommand(code, mode) {
  const pubUrl = (latestNodesData && latestNodesData.public_url) || window.location.origin;
  const c = code || "<JOIN_CODE>";
  const meshFlag = mode === "reverse_sse" ? "off" : (mode || "easytier");
  return "gembridge node join " + shQuote(pubUrl) + " --code " + shQuote(c) + " --mesh " + shQuote(meshFlag);
}

function renderNodeGuideSnippet() {
  const pre = document.getElementById("node-guide-snippet");
  if (!pre) return;
  const code = activeNodePair ? activeNodePair.code : "<JOIN_CODE>";
  const meshFlag = nodeGuideTab === "reverse_sse" ? "off" : nodeGuideTab;
  const joinCmd = buildNodeJoinCommand(code, nodeGuideTab);
  const upCmd = "gembridge node up --mesh " + shQuote(meshFlag);
  pre.textContent = joinCmd + "\n" + upCmd;
}

function clearNodePairState() {
  if (nodePairTimer) {
    clearInterval(nodePairTimer);
    nodePairTimer = null;
  }
  activeNodePair = null;
  renderNodePairState();
  renderNodeGuideSnippet();
}

function startNodePairTimer() {
  if (nodePairTimer) {
    clearInterval(nodePairTimer);
    nodePairTimer = null;
  }
  nodePairTimer = setInterval(() => {
    if (!activeNodePair) {
      clearNodePairState();
      return;
    }
    const remSec = Math.max(0, Math.ceil((activeNodePair.expiresAtMs - Date.now()) / 1000));
    if (remSec <= 0) {
      clearNodePairState();
      return;
    }
    const cdEl = document.getElementById("node-pairing-countdown");
    if (cdEl) {
      const m = Math.floor(remSec / 60);
      const s = remSec % 60;
      cdEl.textContent = m + ":" + String(s).padStart(2, "0");
    }
  }, 1000);
}

function renderNodePairState() {
  const idleEl = document.getElementById("node-pairing-idle");
  const actEl = document.getElementById("node-pairing-active");
  const codeEl = document.getElementById("node-pairing-code-val");
  const cdEl = document.getElementById("node-pairing-countdown");
  const tagEl = document.getElementById("node-pairing-tag");
  if (!idleEl || !actEl) return;

  if (!activeNodePair || Date.now() >= activeNodePair.expiresAtMs) {
    idleEl.hidden = false;
    actEl.hidden = true;
    if (codeEl) codeEl.textContent = "----";
    if (tagEl) tagEl.hidden = true;
    return;
  }
  idleEl.hidden = true;
  actEl.hidden = false;
  if (codeEl) codeEl.textContent = activeNodePair.code;
  const remSec = Math.max(0, Math.ceil((activeNodePair.expiresAtMs - Date.now()) / 1000));
  if (cdEl) {
    cdEl.textContent = Math.floor(remSec / 60) + ":" + String(remSec % 60).padStart(2, "0");
  }
  if (tagEl) {
    tagEl.textContent = activeNodePair.node_id;
    tagEl.hidden = false;
  }
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && activeNodePair) {
    if (Date.now() >= activeNodePair.expiresAtMs) clearNodePairState();
    else renderNodePairState();
  }
});

document.addEventListener("input", (ev) => {
  const inp = ev.target.closest("input[data-acl-nodes]");
  if (!inp) return;
  const row = inp.closest("[data-grant-acl-row]");
  const fid = row ? (row.dataset.familyId || "") : "";
  if (!fid || !row) return;
  const gwBtn = row.querySelector("[data-acl-gw]");
  dirtyGrantAcls.set(fid, {
    nodesRaw: inp.value,
    globalWrite: !!(gwBtn && gwBtn.getAttribute("aria-checked") === "true")
  });
  const saveBtn = row.querySelector('[data-action="grant-acl-save"]');
  if (saveBtn) saveBtn.classList.add("btn-primary");
});

document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Enter") return;
  const inp = ev.target.closest("input[data-acl-nodes]");
  if (!inp) return;
  const row = inp.closest("[data-grant-acl-row]");
  const saveBtn = row ? row.querySelector('[data-action="grant-acl-save"]') : null;
  if (saveBtn) {
    ev.preventDefault();
    saveBtn.click();
  }
});

async function loadNodesView() {
  try {
    const resp = await fetch("/_local/api/nodes", { cache: "no-store" });
    if (!resp.ok) return;
    latestNodesData = await resp.json();
    renderNodesView(latestNodesData);
    renderNodeGuideSnippet();
  } catch (e) {}
}

function renderNodesView(data) {
  if (!data) return;
  const L = tr();
  const warnEl = document.getElementById("nodes-wildcard-warn");
  if (warnEl) warnEl.hidden = !data.static_token_wildcard_warning;

  const nodes = Array.isArray(data.nodes) ? data.nodes : [];
  const activeNodes = nodes.filter(n => !n.revoked_at && n.status !== "revoked");
  const onlineCnt = activeNodes.filter(n => n.status === "online").length;
  const directCnt = activeNodes.filter(n => n.status === "online" && n.active_transport === "direct_mesh").length;
  const sseCnt = activeNodes.filter(n => n.status === "online" && n.active_transport !== "direct_mesh").length;

  const badge = document.getElementById("nav-badge-nodes");
  if (badge) {
    badge.textContent = String(activeNodes.length);
    badge.hidden = activeNodes.length === 0;
  }

  const pAllBtn = document.getElementById("btn-probe-all-nodes");
  if (pAllBtn) {
    pAllBtn.disabled = nodesProbingAll || activeNodes.length === 0;
    pAllBtn.textContent = nodesProbingAll ? L.nodesProbingBtn : L.nodesProbeAllBtn;
  }

  const edge = data.edge || {};
  const isEdge = !!edge.enrolled;
  const edgePaused = isEdge && !!edge.remote_rpc_paused;

  const heroCard = document.getElementById("nodes-hero-card");
  if (heroCard) heroCard.classList.toggle("is-paused", edgePaused);
  const heroDot = document.getElementById("nodes-hero-dot");
  if (heroDot) heroDot.className = "dot " + (edgePaused ? "paused" : "ok");
  setText("nodes-hero-heading", edgePaused ? L.nodesHeroPaused : L.nodesHeroReady);
  setText("nodes-role-pill", isEdge ? L.nodesRoleEdge(edge.node_id || "edge") : L.nodesRoleHubOnly);
  setText("nodes-hero-count", L.nodesHeroCount(onlineCnt, activeNodes.length));

  const ksInline = document.getElementById("edge-ks-inline");
  if (ksInline) ksInline.hidden = !isEdge;
  const ksBox = document.getElementById("edge-ks-box");
  if (ksBox) ksBox.classList.toggle("active", edgePaused);
  const ksSw = document.getElementById("edge-ks-switch");
  if (ksSw) ksSw.setAttribute("aria-checked", String(edgePaused));
  setText("edge-ks-sub", edgePaused ? L.edgeKsSubPaused : L.edgeKsSub);

  setText("nodes-list-count-pill", L.nodesListCount(activeNodes.length));
  const sumEl = document.getElementById("nodes-summary-bar");
  if (sumEl) {
    if (nodes.length) {
      sumEl.hidden = false;
      sumEl.innerHTML = '<div class="hub-stats"><span class="mono">' +
        esc(L.nodesSummaryBar(onlineCnt, activeNodes.length, directCnt, sseCnt)) +
        '</span></div>';
    } else {
      sumEl.hidden = true;
      sumEl.innerHTML = "";
    }
  }

  // Populate datalist for ACL input autocomplete
  const dl = document.getElementById("acl-nodes-datalist");
  if (dl) {
    const opts = ["local", ...activeNodes.map(n => n.node_id).filter(Boolean)];
    dl.innerHTML = opts.map(v => '<option value="' + esc(v) + '"></option>').join("");
  }

  const listWrap = document.getElementById("nodes-list-wrap");
  if (listWrap) {
    if (!nodes.length) {
      listWrap.innerHTML = '<div class="panel"><div class="empty">' + esc(L.nodesListEmpty) + '</div></div>';
    } else {
      listWrap.innerHTML = '<div class="hub-list">' + nodes.map(n => {
        const nid = String(n.node_id || "");
        const alias = String(n.alias || "").trim();
        const displayLabel = alias || nid;
        const isRevoked = !!(n.revoked_at || n.status === "revoked");
        const isOnline = !isRevoked && n.status === "online";
        const dotCls = isOnline ? "ok" : (isRevoked ? "danger" : "offline");
        const stText = isRevoked ? L.nodesStatusRevoked : (isOnline ? L.nodesStatusOnline : L.nodesStatusOffline);
        const isDirect = n.active_transport === "direct_mesh";
        const trPillCls = isDirect ? "ok" : "info";
        const trText = isDirect ? L.nodesTrDirect(n.active_mesh_provider || "") : L.nodesTrSse;
        const prof = String(n.profile || "power").toLowerCase();
        const profText = prof === "readonly" ? L.nodesProfileReadonly : (prof === "standard" ? L.nodesProfileStandard : L.nodesProfilePower);
        const rtt = (n.probe_rtt_ms !== null && n.probe_rtt_ms !== undefined) ? (Number(n.probe_rtt_ms).toFixed(1) + " ms") : "-";
        const subMeta = [n.os || "", n.shell_dialect || "", n.active_mesh_url || ""].filter(Boolean).join(" · ");
        const detailObj = {
          node_id: nid,
          mesh_endpoints: n.mesh_endpoints || [],
          conn_gen: n.conn_gen || "",
          lease_epoch: n.lease_epoch ?? 1,
          capabilities: n.capabilities || {}
        };
        return '<article class="hub-row' + (isRevoked ? ' is-disabled' : '') + '">' +
          '<div class="hub-row-main">' +
            '<div class="hub-row-id">' +
              '<span class="dot ' + dotCls + '" aria-hidden="true"></span>' +
              '<span class="hub-srv-name">' + esc(displayLabel) + '</span>' +
              (alias && alias !== nid ? '<span class="meta-tag mono">' + esc(nid) + '</span>' : '') +
              '<span class="meta-tag' + (isOnline ? ' ok' : (isRevoked ? ' err' : '')) + '">' + esc(stText) + '</span>' +
              '<span class="pill ' + trPillCls + '">' + esc(trText) + '</span>' +
              '<span class="meta-tag">' + esc(profText) + '</span>' +
              '<span class="meta-tag mono">' + esc(rtt) + '</span>' +
            '</div>' +
            '<div class="hub-row-acts">' +
              (!isRevoked
                ? '<button type="button" class="btn btn-ghost btn-xs" data-action="node-probe" data-node-id="' + esc(nid) + '"' + (nodesProbingAll ? ' disabled' : '') + '>' + esc(L.nodesProbeBtn) + '</button>' +
                  '<button type="button" class="btn btn-danger btn-xs" data-action="node-revoke" data-node-id="' + esc(nid) + '" data-node-label="' + esc(displayLabel) + '">' + esc(L.nodesRevokeBtn) + '</button>'
                : '') +
            '</div>' +
          '</div>' +
          '<div class="hub-row-sub">' +
            (subMeta ? '<span class="hub-cmd">' + esc(subMeta) + '</span>' : '') +
            '<details class="raw-details"><summary>' + esc(L.nodesDetailsDrawer) + '</summary><pre>' + esc(JSON.stringify(detailObj, null, 2)) + '</pre></details>' +
          '</div>' +
        '</article>';
      }).join("") + '</div>';
    }
  }

  const grantsWrap = document.getElementById("nodes-grants-wrap");
  const grants = Array.isArray(data.grants) ? data.grants : [];
  setText("nodes-grants-count-pill", L.nodesGrantsCount(grants.length));
  if (grantsWrap) {
    if (!grants.length) {
      grantsWrap.innerHTML = '<div class="empty">' + esc(L.nodesGrantsEmpty) + '</div>';
    } else {
      grantsWrap.innerHTML =
        '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="nodes-grants-title"><table class="resp-table"><thead><tr>' +
          '<th>' + esc(L.thClient) + '</th>' +
          '<th>' + esc(L.nodesThNodes) + '</th>' +
          '<th>' + esc(L.nodesThGlobalWrite) + '</th>' +
          '<th>' + esc(L.thActions) + '</th>' +
        '</tr></thead><tbody>' +
        grants.map(g => {
          const fid = String(g.family_id || "");
          const alias = String(g.alias || "").trim();
          const cname = String(g.client_name || "MCP Client");
          const rhost = String(g.redirect_host || "").trim();
          const shortId = fid.length > 18 ? (fid.slice(0, 10) + "..." + fid.slice(-4)) : fid;
          const subParts = [rhost, shortId].filter(Boolean).join(" · ");
          const draft = dirtyGrantAcls.get(fid);
          const anodes = draft ? draft.nodesRaw : (Array.isArray(g.allowed_nodes) ? g.allowed_nodes.join(",") : "local");
          const gwVal = draft ? !!draft.globalWrite : !!g.global_write;
          const isDirty = !!draft;
          return '<tr data-grant-acl-row data-family-id="' + esc(fid) + '">' +
            '<td>' +
              '<div class="oauth-client-line">' +
                (alias
                  ? ('<strong>' + esc(alias) + '</strong><span class="pill">' + esc(cname) + '</span>')
                  : ('<strong>' + esc(cname) + '</strong>')) +
              '</div>' +
              (subParts ? '<span class="client-sub client-sub-clip" title="' + esc(subParts) + '">' + esc(subParts) + '</span>' : '') +
            '</td>' +
            '<td class="stack-val" data-label="' + esc(L.nodesThNodes) + '">' +
              '<input type="text" class="input mono acl-nodes-input" data-acl-nodes list="acl-nodes-datalist" value="' + esc(anodes) + '" placeholder="local,win-gpu">' +
            '</td>' +
            '<td class="acl-switch-cell" data-label="' + esc(L.nodesThGlobalWrite) + '">' +
              '<button type="button" class="switch sm" role="switch" data-acl-gw aria-checked="' + String(gwVal) + '" aria-label="' + esc(L.nodesThGlobalWrite) + '" data-action="acl-toggle-gw"></button>' +
            '</td>' +
            '<td data-label="' + esc(L.thActions) + '">' +
              '<div class="oauth-acts">' +
                '<button type="button" class="btn ' + (isDirty ? 'btn-primary ' : '') + 'btn-xs" data-action="grant-acl-save" data-family-id="' + esc(fid) + '">' + esc(L.nodesSaveAclBtn) + '</button>' +
              '</div>' +
            '</td>' +
          '</tr>';
        }).join("") +
        '</tbody></table></div>';
    }
  }
}

wireAllDialogs();
applyTheme(document.documentElement.dataset.theme || "light", false);
applyStaticLabels();
syncVisibleView();
syncMemorySubTabUI();
refresh(false);
if (currentView === "hub") {
  loadHubPresets(false);
}
if (currentView === "nodes") {
  loadNodesView();
}
if (currentView === "memory") {
  ensureMemoryViewLoaded();
}
setInterval(() => {
  if (document.hidden || document.querySelector("dialog[open]")) return;
  tickLeaseCountdowns();
  refresh(false);
}, 2000);
