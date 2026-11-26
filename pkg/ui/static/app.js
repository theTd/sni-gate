"use strict";

const ATTR = {
  tls_sni: { label: "TLS SNI", cls: "attr-tls" },
  quic_sni: { label: "QUIC SNI", cls: "attr-quic" },
  http_host: { label: "HTTP Host", cls: "attr-http" },
  ech_outer: { label: "ECH 外层", cls: "attr-ech", title: "ECH 外层名称可能不是真实目标，请谨慎批准" },
  ip_only: { label: "纯 IP", cls: "attr-ip" },
  stun: { label: "STUN", cls: "attr-ip" },
};

// Work mode buttons in the topbar. "" is the strict approval mode; every other
// value bypasses the queue for unmatched domains through that action.
const WORK_MODES = ["", "exit-default", "socks5://127.0.0.1:7898"];

const MATCH_LABEL = {
  domain: "精确域名",
  domain_wildcard: "通配符",
  domain_suffix: "主域后缀",
  ip_cidr: "纯 IP / CIDR",
};

const state = {
  status: null,
  groups: [],
  rules: [],
  // Rule IDs the server reports as DoH-protection rules: "清空所有规则" always
  // keeps them, so the table badges them and the confirm dialog warns.
  protectedRuleIDs: new Set(),
  rulesNow: 0,
  rulesFetchedAt: 0,
  connections: [],
  tab: "queue",
  failedPolls: 0,
  // Last /api/sandbox snapshot; null until the first load.
  sandbox: null,
  // Set when a poll arrives while a sandbox table holds focus/pointer, so a
  // re-render never swaps out the button the operator is clicking.
  sandboxRenderDeferred: false,
  sandboxPointerUntil: 0,
  // Per-item / per-group user edits, so an auto-refresh re-render never
  // discards a pending granularity, wildcard or TTL choice.
  drafts: new Map(),
  // Set when a poll arrives while the queue list holds focus/pointer; the DOM
  // is rebuilt only after the user leaves it.
  queueRenderDeferred: false,
  queuePointerUntil: 0,
};

const STORAGE = {
  match: "sni_gate_default_match",
  ttl: "sni_gate_default_ttl",
  auto: "sni_gate_auto_refresh",
};
const MATCH_VALUES = ["domain_suffix", "domain_wildcard", "domain", "ip_cidr"];
const TTL_VALUES = ["0", "3600", "86400", "604800"];

const $ = (id) => document.getElementById(id);

function storageGet(key, fallback) {
  try {
    const v = window.localStorage.getItem(key);
    return v === null ? fallback : v;
  } catch {
    return fallback;
  }
}

function storageSet(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Private mode / blocked storage: keep the in-memory control value.
  }
}

function defaultMatchType() {
  const sel = $("default-match-type");
  const v = sel ? sel.value : storageGet(STORAGE.match, "domain_suffix");
  return MATCH_VALUES.includes(v) ? v : "domain_suffix";
}

function defaultTTL() {
  const sel = $("default-ttl");
  const v = sel ? sel.value : storageGet(STORAGE.ttl, "0");
  return TTL_VALUES.includes(v) ? v : "0";
}

function autoRefreshEnabled() {
  const box = $("auto-refresh");
  return box ? box.checked : storageGet(STORAGE.auto, "1") !== "0";
}

function itemDraft(key) {
  return state.drafts.get(key) || null;
}

function setDraft(key, patch) {
  const cur = state.drafts.get(key) || {};
  state.drafts.set(key, Object.assign(cur, patch));
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
}

function attrBadge(attr) {
  const a = ATTR[attr] || ATTR.ip_only;
  const b = el("span", "badge " + a.cls, a.label);
  if (a.title) b.title = a.title;
  return b;
}

function actionLabel(action) {
  if (action === "exit-deny") return "拒绝";
  if (action === "exit-direct") return "直连";
  return action.replace(/^exit-/, "");
}

function fmtDuration(sec) {
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}天${h}小时`;
  if (h > 0) return `${h}小时${m}分`;
  if (m > 0) return `${m}分${s}秒`;
  return `${s}秒`;
}

function fmtAgo(sec) {
  if (!sec) return "—";
  const delta = Math.max(0, Date.now() / 1000 - sec);
  if (delta < 45) return "刚刚";
  if (delta < 3600) return `${Math.floor(delta / 60)} 分钟前`;
  if (delta < 86400) return `${Math.floor(delta / 3600)} 小时前`;
  return `${Math.floor(delta / 86400)} 天前`;
}

function fmtClock(sec) {
  if (!sec) return "—";
  const d = new Date(sec * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

let toastTimer = 0;
function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (kind ? " " + kind : "");
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, kind === "err" ? 6000 : 3200);
}

async function api(path, options = {}) {
  const opts = Object.assign({ headers: { "Content-Type": "application/json" } }, options);
  const res = await fetch(path, opts);
  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = null; }
  }
  if (!res.ok) {
    const msg = data && data.error ? data.error : `HTTP ${res.status}`;
    const err = new Error(msg);
    err.data = data;
    throw err;
  }
  return data;
}

function setTabs() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === state.tab);
    btn.setAttribute("aria-selected", btn.dataset.tab === state.tab ? "true" : "false");
  });
  for (const name of ["queue", "rules", "sandbox", "status"]) {
    $("tab-" + name).hidden = name !== state.tab;
  }
  if (state.tab === "queue") loadQueue();
  if (state.tab === "rules") loadRules();
  if (state.tab === "sandbox") loadSandbox();
  if (state.tab === "status") loadConnections();
}

async function loadStatus() {
  try {
    const s = await api("/api/status");
    state.status = s;
    state.failedPolls = 0;
    renderStats();
    renderStatusCards();
    renderIPOnlySelect();
    renderUnmatchedSelect();
    renderSTUNSelect();
    renderWorkMode();
    renderModeBanner();
    // Never rebuild/reselect a control the operator is currently using.
    const ruleAction = $("new-rule-action");
    if (document.activeElement !== ruleAction) fillActionSelect(ruleAction);
    const force = $("force-quic");
    if (document.activeElement !== force) force.checked = !!s.force_quic_reject;
    $("badge-queue").textContent = s.pending;
    $("badge-rules").textContent = s.rules;
    const sboxBadge = $("badge-sandbox");
    if (sboxBadge) sboxBadge.textContent = s.sandbox_count || 0;
    const sboxTab = document.querySelector('.tab[data-tab="sandbox"]');
    if (sboxTab) {
      sboxTab.classList.toggle("tab-dim", !s.sandbox_enabled);
      sboxTab.title = s.sandbox_enabled ? "查看/编辑沙箱网段与设备" : "沙箱管理未启用（config.yaml 中 sandbox.enabled）";
    }
  } catch (err) {
    state.failedPolls++;
    if (state.failedPolls === 1) toast("无法连接 sni-gate: " + err.message, "err");
  }
}

function renderStatusCards() {
  const root = $("status-cards");
  const s = state.status;
  if (!root || !s) return;
  root.textContent = "";
  const cards = [
    ["运行时长", fmtDuration(s.uptime_seconds), "网关进程已运行"],
    ["待审批条目", String(s.pending), "同步写入 state.jsonl"],
    ["已生效规则", String(s.rules), "含临时 TTL 规则"],
    ["活跃连接", String(s.active_connections), "已批准的 TCP / UDP 流"],
    ["出口动作", `${s.exits.length} 个`, s.exits.map(actionLabel).join(" · ")],
  ];
  for (const [label, value, sub] of cards) {
    const card = el("div", "card");
    card.append(el("div", "label", label));
    card.append(el("div", "value", value));
    card.append(el("div", "sub", sub));
    root.append(card);
  }
}

function renderStats() {
  const s = state.status;
  const box = $("stats");
  box.textContent = "";
  if (!s) return;
  const items = [
    ["运行时长", fmtDuration(s.uptime_seconds)],
    ["活跃连接", s.active_connections],
    ["待审批", s.pending],
    ["规则", s.rules],
  ];
  if (s.default_direct_count > 0) {
    items.push(["默认直连", s.default_direct_count]);
  }
  for (const [label, value] of items) {
    const chip = el("span", "chip");
    chip.append(label + " ");
    chip.append(el("b", null, String(value)));
    box.append(chip);
  }
}

function exitOptionLabel(action) {
  if (action === "exit-direct") return "宽带直连 (exit-direct)";
  if (action === "exit-deny") return "静默拒绝 (exit-deny)";
  if (action === "exit-default") return "默认出口 (exit-default)";
  return `${actionLabel(action)} (${action})`;
}

function syncSelect(sel, options) {
  const values = options.map(([value]) => value);
  const current = Array.from(sel.options).map((o) => o.value);
  if (values.length !== current.length || values.some((v, i) => v !== current[i])) {
    sel.textContent = "";
    for (const [value, label] of options) {
      const o = el("option", null, label);
      o.value = value;
      sel.append(o);
    }
  }
}

function fillActionSelect(sel) {
  if (!sel) return;
  const prev = sel.value;
  const exits = state.status && state.status.exits ? state.status.exits : [];
  syncSelect(sel, exits.map((action) => [action, exitOptionLabel(action)]));
  if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
}

function renderIPOnlySelect() {
  const sel = $("ip-only-action");
  if (!sel || !state.status) return;
  if (document.activeElement === sel && sel.options.length > 0) return;
  const current = state.status.ip_only_action || "";
  const opts = [["socks5://127.0.0.1:7898", "默认分流 (socks5://127.0.0.1:7898)"]];
  for (const action of state.status.exits || []) {
    if (action === "exit-direct" || action === "exit-deny") continue;
    opts.push([action, exitOptionLabel(action)]);
  }
  opts.push(["exit-direct", "宽带直连 (exit-direct)"]);
  opts.push(["exit-deny", "静默拒绝 (exit-deny)"]);
  opts.push(["", "进入审批队列（严格白名单）"]);
  if (current && !opts.some(([value]) => value === current)) {
    opts.unshift([current, `当前自定义 (${current})`]);
  }
  syncSelect(sel, opts);
  sel.value = current;
}

// unmatchedOptions lists the work-mode choices for the Status tab select: strict
// approval first, then configured exits, then the inline airport SOCKS5 and the
// two built-in actions.
function unmatchedOptions() {
  const opts = [["", "严格审批（进入审批队列）"]];
  for (const action of state.status && state.status.exits ? state.status.exits : []) {
    if (action === "exit-direct" || action === "exit-deny") continue;
    opts.push([action, exitOptionLabel(action)]);
  }
  opts.push(["socks5://127.0.0.1:7898", "机场分流（socks5://127.0.0.1:7898）"]);
  opts.push(["exit-direct", "宽带直连（exit-direct）"]);
  opts.push(["exit-deny", "静默拒绝（exit-deny）"]);
  return opts;
}

function currentUnmatchedAction() {
  return (state.status && state.status.unmatched_action) || "";
}

function renderUnmatchedSelect() {
  const sel = $("unmatched-action");
  if (!sel || !state.status) return;
  if (document.activeElement === sel && sel.options.length > 0) return;
  const current = currentUnmatchedAction();
  const opts = unmatchedOptions();
  if (current && !opts.some(([value]) => value === current)) {
    opts.unshift([current, `当前自定义（${current}）`]);
  }
  syncSelect(sel, opts);
  sel.value = current;
}

// renderWorkMode keeps the 1-click topbar switcher in sync with the live status:
// the active segment is highlighted, bypass mode uses the warning accent, and a
// custom exit picked elsewhere shows as a pill instead of silently highlighting
// nothing.
function renderWorkMode() {
  const bar = $("work-mode-bar");
  if (!bar || !state.status) return;
  const current = currentUnmatchedAction();
  const builtin = WORK_MODES.includes(current);
  bar.querySelectorAll(".wm-btn").forEach((btn) => {
    const active = btn.dataset.mode === current;
    btn.classList.toggle("active", active);
    btn.classList.toggle("bypass", active && current !== "");
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  });
  const pill = $("work-mode-custom");
  if (pill) {
    pill.hidden = !current || builtin;
    pill.textContent = current && builtin === false ? `自定义出口：${actionLabel(current)}` : "";
    pill.title = current && !builtin ? `未命中域名 → ${current}` : "";
  }
}

function renderModeBanner() {
  const banner = $("mode-banner");
  if (!banner) return;
  const current = currentUnmatchedAction();
  banner.hidden = current === "";
  if (!current) return;
  const text = $("mode-banner-text");
  if (text) {
    text.textContent = `未命中规则与默认直连列表的新域名将直接走 ${actionLabel(current)}（${current}），不再进入审批队列，也不会留下待审批记录。切换回「严格审批」后新建连接才恢复审批；已建立的连接不受影响。`;
  }
}

async function setUnmatchedAction(value) {
  const sel = $("unmatched-action");
  if (sel) sel.disabled = true;
  try {
    const res = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({ unmatched_action: value }),
    });
    toast(res.unmatched_action
      ? `工作模式：免审批 → ${actionLabel(res.unmatched_action)}`
      : "工作模式：严格审批", "ok");
    await loadStatus();
  } catch (err) {
    toast("设置工作模式失败: " + err.message, "err");
    await loadStatus();
  } finally {
    if (sel) sel.disabled = false;
  }
}

// stunOptions lists the STUN policies: blocking first, then the exits that can
// carry STUN, then the inline airport SOCKS5, and finally "inherit pure-IP".
function stunOptions() {
  const opts = [["exit-deny", "阻断 STUN（防 WebRTC IP 不匹配）"]];
  for (const action of state.status && state.status.exits ? state.status.exits : []) {
    if (action === "exit-direct" || action === "exit-deny") continue;
    opts.push([action, exitOptionLabel(action)]);
  }
  opts.push(["socks5://127.0.0.1:7898", "机场分流（socks5://127.0.0.1:7898）"]);
  opts.push(["exit-direct", "宽带直连（exit-direct）"]);
  opts.push(["", "跟随纯 IP 默认策略"]);
  return opts;
}

function renderSTUNSelect() {
  const sel = $("stun-action");
  if (!sel || !state.status) return;
  if (document.activeElement === sel && sel.options.length > 0) return;
  const current = state.status.stun_action || "";
  const opts = stunOptions();
  if (current && !opts.some(([value]) => value === current)) {
    opts.unshift([current, `当前自定义（${current}）`]);
  }
  syncSelect(sel, opts);
  sel.value = current;
}

async function setSTUNAction(value) {
  const sel = $("stun-action");
  sel.disabled = true;
  try {
    const res = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({ stun_action: value }),
    });
    toast(res.stun_action
      ? `STUN 策略：${actionLabel(res.stun_action)}`
      : "STUN 策略：跟随纯 IP 默认策略", "ok");
    await loadStatus();
  } catch (err) {
    toast("设置 STUN 策略失败: " + err.message, "err");
    await loadStatus();
  } finally {
    sel.disabled = false;
  }
}

async function setIPOnlyAction(value) {
  const sel = $("ip-only-action");
  sel.disabled = true;
  try {
    const res = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({ ip_only_action: value }),
    });
    toast(`纯 IP 默认策略：${res.ip_only_action || "严格白名单"}`, "ok");
    await loadStatus();
  } catch (err) {
    toast("设置失败: " + err.message, "err");
    await loadStatus();
  } finally {
    sel.disabled = false;
  }
}

async function addManualRule() {
  const btn = $("new-rule-add");
  const matchType = $("new-rule-type").value;
  const pattern = $("new-rule-pattern").value.trim();
  const action = $("new-rule-action").value;
  const ttl = Number($("new-rule-ttl").value);
  const note = $("new-rule-note").value.trim();
  if (!pattern) {
    toast("请填写匹配内容", "err");
    return;
  }
  if (!action) {
    toast("请选择动作", "err");
    return;
  }
  btn.disabled = true;
  try {
    await api("/api/rules", {
      method: "POST",
      body: JSON.stringify({
        match_type: matchType,
        pattern,
        action,
        ttl_seconds: ttl,
        note,
      }),
    });
    toast(`已添加规则 ${pattern} → ${actionLabel(action)}`, "ok");
    $("new-rule-pattern").value = "";
    $("new-rule-note").value = "";
    if ($("auto-sync").checked) {
      await api("/api/sync", { method: "POST" }).catch(() => {});
    }
    await Promise.all([loadStatus(), loadRules(), loadQueue()]);
  } catch (err) {
    toast("添加规则失败: " + err.message, "err");
  } finally {
    btn.disabled = false;
  }
}

async function loadQueue(opts = {}) {
  try {
    const data = await api("/api/queue?group=etld");
    state.groups = data.groups || [];
    pruneDrafts();
    if (!opts.force && queueBusy()) {
      // The operator is typing/clicking inside the list: rebuilding it now
      // would discard focus and in-progress approvals. Keep the fresh data and
      // flush on focusout / manual refresh.
      state.queueRenderDeferred = true;
      return;
    }
    renderQueue();
  } catch (err) {
    toast("加载队列失败: " + err.message, "err");
  }
}

// queueBusy reports whether #queue-list currently owns focus or a fresh
// pointer interaction.
function queueBusy() {
  const root = $("queue-list");
  if (!root) return false;
  if (Date.now() < state.queuePointerUntil) return true;
  const active = document.activeElement;
  return !!(active && root.contains(active));
}

function pruneDrafts() {
  if (state.drafts.size === 0) return;
  const live = new Set();
  for (const g of state.groups) {
    live.add("group:" + g.etld);
    for (const it of g.items) live.add(it.key);
  }
  for (const key of Array.from(state.drafts.keys())) {
    if (!live.has(key)) state.drafts.delete(key);
  }
}

// flushQueueRender rebuilds the list after a deferred poll, unless the
// operator is still interacting with it.
function flushQueueRender() {
  if (!state.queueRenderDeferred) return;
  if (queueBusy()) return;
  state.queueRenderDeferred = false;
  renderQueue();
}

function queueMatches(item, q) {
  if (!q) return true;
  return [item.host, item.dst_ip, item.src_ip, item.etld_plus_one, item.attribution]
    .filter(Boolean)
    .some((v) => v.toLowerCase().includes(q));
}

function renderQueue() {
  state.queueRenderDeferred = false;
  const root = $("queue-list");
  const q = $("queue-search").value.trim().toLowerCase();
  root.textContent = "";
  const groups = state.groups
    .map((g) => ({ ...g, items: g.items.filter((it) => queueMatches(it, q)) }))
    .filter((g) => g.items.length > 0);
  if (groups.length === 0) {
    root.append(el("p", "empty", q ? "没有匹配的待审批条目。" : "队列为空：当前没有待审批的 SNI 连接。"));
    return;
  }
  for (const g of groups) {
    root.append(renderGroup(g));
  }
}

function isDomainName(v) {
  if (!v || !v.includes(".")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return false;
  return !v.includes(":");
}

function ttlSelect(defaultValue) {
  const ttl = el("select");
  ttl.className = "ttl";
  const opts = [
    ["0", "永久"],
    ["3600", "临时 · 1 小时"],
    ["86400", "临时 · 24 小时"],
    ["604800", "临时 · 7 天"],
  ];
  for (const [value, label] of opts) {
    const o = el("option", null, label);
    o.value = value;
    ttl.append(o);
  }
  ttl.value = TTL_VALUES.includes(String(defaultValue)) ? String(defaultValue) : "0";
  return ttl;
}

// groupMatch derives the rule a group approval writes from the default
// granularity: wildcard keeps subdomains one level down, suffix covers all of
// them; a pure-IP group becomes a single-host CIDR.
function groupMatch(g) {
  if (!isDomainName(g.etld)) {
    return { matchType: "ip_cidr", pattern: g.etld + (g.etld && g.etld.includes(":") ? "/128" : "/32") };
  }
  if (defaultMatchType() === "domain_wildcard") {
    return { matchType: "domain_wildcard", pattern: "*." + g.etld };
  }
  return { matchType: "domain_suffix", pattern: g.etld };
}

function renderGroup(g) {
  const box = el("section", "group");
  const head = el("div", "group-head");
  head.append(el("h3", null, g.etld || "未知目标"));
  head.append(el("span", "muted", `${g.count} 条待审批 · ${g.hits} 次命中`));
  const gm = groupMatch(g);
  const patternHint = el("span", "muted group-pattern", `整组批准 → ${gm.pattern}`);
  patternHint.title = gm.matchType === "domain_wildcard" ? "默认粒度：通配符（不含主域本身）" : "默认粒度：主域后缀";
  head.append(patternHint);
  head.append(renderGroupActions(g, gm));
  box.append(head);
  for (const item of g.items) box.append(renderQueueItem(item));
  return box;
}

function renderGroupActions(g, gm) {
  const key = "group:" + g.etld;
  const wrap = el("div", "group-actions");
  const draft = itemDraft(key) || {};
  const ttl = ttlSelect(draft.ttl !== undefined ? draft.ttl : defaultTTL());
  ttl.title = "整组批准的有效期";
  ttl.addEventListener("change", () => setDraft(key, { ttl: ttl.value }));
  wrap.append(ttl);
  const buttons = el("div", "exit-buttons");
  const exits = (state.status && state.status.exits ? state.status.exits : []).filter((a) => a !== "exit-deny");
  for (const action of exits) {
    const b = el("button", "btn ghost", actionLabel(action));
    b.type = "button";
    b.title = `整组批准 ${gm.pattern} → ${action}`;
    b.addEventListener("click", () => approveGroup(g, action, gm, ttl.value, buttons));
    buttons.append(b);
  }
  const deny = el("button", "btn deny", "拒绝");
  deny.type = "button";
  deny.title = `整组拒绝 ${gm.pattern}`;
  deny.addEventListener("click", () => approveGroup(g, "exit-deny", gm, ttl.value, buttons));
  buttons.append(deny);
  wrap.append(buttons);
  return wrap;
}

async function approveGroup(g, action, gm, ttl, buttonBox) {
  const buttons = buttonBox.querySelectorAll("button");
  buttons.forEach((b) => { b.disabled = true; });
  try {
    await api("/api/rules", {
      method: "POST",
      body: JSON.stringify({
        match_type: gm.matchType,
        pattern: gm.pattern,
        action,
        ttl_seconds: Number(ttl),
        note: "整组批准",
      }),
    });
    state.drafts.delete("group:" + g.etld);
    toast(`已整组批准 ${gm.pattern} → ${actionLabel(action)}`, "ok");
    if ($("auto-sync").checked) {
      await api("/api/sync", { method: "POST" }).catch(() => {});
    }
    await Promise.all([loadStatus(), loadQueue({ force: true })]);
    if (state.tab === "rules") loadRules();
  } catch (err) {
    toast("整组批准失败: " + err.message, "err");
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
  }
}

function granularitySelect(item) {
  const sel = el("select");
  sel.className = "granularity";
  const draft = itemDraft(item.key) || {};
  const wanted = draft.matchType || defaultMatchType();
  let wild = null;
  if (item.host) {
    for (const [value, label] of [["domain_suffix", "主域后缀"], ["domain_wildcard", "通配符"], ["domain", "精确域名"]]) {
      const o = el("option", null, label);
      o.value = value;
      sel.append(o);
    }
    wild = el("input", "pattern-input");
    wild.type = "text";
    wild.spellcheck = false;
    wild.placeholder = "*." + (item.etld_plus_one || item.host);
    wild.value = draft.wildcard !== undefined ? draft.wildcard : wild.placeholder;
    wild.title = "可编辑通配符，如 derp*.tailscale.com";
    wild.addEventListener("input", () => setDraft(item.key, { wildcard: wild.value }));
    sel.addEventListener("change", () => {
      wild.hidden = sel.value !== "domain_wildcard";
      setDraft(item.key, { matchType: sel.value });
    });
  }
  const ip = el("option", null, "纯 IP");
  ip.value = "ip_cidr";
  sel.append(ip);
  const selected = item.host && MATCH_VALUES.includes(wanted) ? wanted : "ip_cidr";
  sel.value = selected;
  if (wild) wild.hidden = selected !== "domain_wildcard";

  const ttl = ttlSelect(draft.ttl !== undefined ? draft.ttl : defaultTTL());
  ttl.addEventListener("change", () => setDraft(item.key, { ttl: ttl.value }));
  return { sel, ttl, wild };
}

function patternFor(item, matchType) {
  if (matchType === "ip_cidr") {
    if (!item.dst_ip) return "";
    return item.dst_ip + (item.dst_ip.includes(":") ? "/128" : "/32");
  }
  if (matchType === "domain") return item.host || "";
  if (matchType === "domain_wildcard") {
    return item.host ? "*." + (item.etld_plus_one || item.host) : "";
  }
  return item.etld_plus_one || item.host || "";
}

function renderQueueItem(item) {
  const card = el("article", "qitem");
  card.dataset.key = item.key;

  const main = el("div", "qmain");
  const hostRow = el("div", "qhost");
  hostRow.append(attrBadge(item.attribution));
  hostRow.append(el("strong", null, item.host || item.dst_ip || "未知目标"));
  if (item.host && item.etld_plus_one && item.etld_plus_one !== item.host) {
    hostRow.append(el("span", "muted", item.etld_plus_one));
  }
  main.append(hostRow);

  const meta = el("div", "qmeta");
  meta.append(`${item.src_ip} → `);
  meta.append(el("code", null, `${item.dst_ip}:${item.dst_port}`));
  meta.append(` · ${(item.proto || "").toUpperCase()} · 命中 ${item.hit_count} 次 · 最近 ${fmtAgo(item.last_seen)}`);
  main.append(meta);
  if (item.attribution === "ech_outer") {
    const warn = el("div", "qmeta");
    warn.textContent = "ECH 外层名称可能不是真实目标，批准即信任该外层域名。";
    main.append(warn);
  }
  card.append(main);

  const controls = el("div", "qcontrols");
  const { sel, ttl, wild } = granularitySelect(item);
  const row = el("div", "qrow");
  row.append(sel, ttl);
  controls.append(row);
  if (wild) controls.append(wild);

  const exits = (state.status && state.status.exits ? state.status.exits : []).filter((a) => a !== "exit-deny");
  const buttons = el("div", "exit-buttons");
  for (const action of exits) {
    const b = el("button", "btn ghost", actionLabel(action));
    b.type = "button";
    b.title = `批准：${action}`;
    b.addEventListener("click", () => approve(item, action, sel.value, ttl.value, buttons, wild));
    buttons.append(b);
  }
  const deny = el("button", "btn deny", "拒绝");
  deny.type = "button";
  deny.addEventListener("click", () => approve(item, "exit-deny", sel.value, ttl.value, buttons, wild));
  buttons.append(deny);
  controls.append(buttons);
  card.append(controls);
  return card;
}

async function approve(item, action, matchType, ttl, buttonBox, wildInput) {
  const pattern = matchType === "domain_wildcard" && wildInput
    ? (wildInput.value.trim() || patternFor(item, matchType))
    : patternFor(item, matchType);
  if (!pattern) {
    toast("无法推导匹配内容，请改用其他粒度。", "err");
    return;
  }
  const buttons = buttonBox.querySelectorAll("button");
  buttons.forEach((b) => { b.disabled = true; });
  try {
    const autoSync = $("auto-sync").checked;
    const resp = await api("/api/queue/approve", {
      method: "POST",
      body: JSON.stringify({
        key: item.key,
        match_type: matchType,
        pattern,
        action,
        ttl_seconds: Number(ttl),
        sync_mihomo: autoSync,
      }),
    });
    toast(`已写入规则 ${pattern} → ${actionLabel(action)}`, "ok");
    if (resp.sync_error) toast("批准成功，但 Mihomo 同步失败: " + resp.sync_error, "err");
    state.drafts.delete(item.key);
    await Promise.all([loadStatus(), loadQueue({ force: true })]);
    if (state.tab === "rules") loadRules();
  } catch (err) {
    toast("批准失败: " + err.message, "err");
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
  }
}

async function loadRules() {
  try {
    const data = await api("/api/rules");
    state.rules = data.rules || [];
    state.protectedRuleIDs = new Set(data.protected_ids || []);
    state.rulesNow = data.now || Math.floor(Date.now() / 1000);
    state.rulesFetchedAt = Date.now();
    renderRules();
  } catch (err) {
    toast("加载规则失败: " + err.message, "err");
  }
}

function ruleMatches(rule, q) {
  if (!q) return true;
  return [rule.pattern, rule.action, rule.note, rule.match_type, rule.src_cidr]
    .filter(Boolean)
    .some((v) => String(v).toLowerCase().includes(q));
}

function remainingSeconds(rule) {
  if (!rule.expires_at) return 0;
  const elapsed = Math.floor((Date.now() - state.rulesFetchedAt) / 1000);
  return rule.expires_at - (state.rulesNow + elapsed);
}

function renderRules() {
  const body = $("rules-body");
  const ruleAction = $("new-rule-action");
  if (document.activeElement !== ruleAction) fillActionSelect(ruleAction);
  const q = $("rules-search").value.trim().toLowerCase();
  body.textContent = "";
  const rows = state.rules.filter((r) => ruleMatches(r, q));
  $("rules-empty").hidden = rows.length > 0;
  $("rules-empty").textContent = state.rules.length === 0
    ? "还没有生效规则。批准队列中的条目后会出现在这里。"
    : "没有匹配的规则。";
  for (const rule of rows) {
    const tr = el("tr");
    tr.append(el("td", null, MATCH_LABEL[rule.match_type] || rule.match_type));
    tr.append(el("td", "mono", rule.pattern));
    const act = el("td");
    const cls = rule.action === "exit-deny" ? "attr-ech" : rule.action === "exit-direct" ? "attr-http" : "attr-tls";
    act.append(el("span", "badge " + cls, actionLabel(rule.action)));
    if (state.protectedRuleIDs.has(rule.id)) {
      const kept = el("span", "rule-badge", "DoH 保护");
      kept.title = "清空所有规则时自动保留";
      act.append(kept);
    }
    tr.append(act);
    const rem = remainingSeconds(rule);
    const expires = el("td", "nowrap");
    if (!rule.expires_at) expires.textContent = "永久";
    else if (rem <= 0) { expires.textContent = "已过期"; expires.classList.add("muted"); }
    else expires.textContent = fmtDuration(rem);
    tr.append(expires);
    tr.append(el("td", "nowrap muted", fmtClock(rule.created_at)));
    const note = el("td", "muted", rule.note || "—");
    if (rule.dst_port || rule.proto || rule.src_cidr) {
      const extra = [rule.src_cidr, rule.proto, rule.dst_port ? ":" + rule.dst_port : ""].filter(Boolean).join(" ");
      note.textContent = (rule.note ? rule.note + " · " : "") + extra;
    }
    tr.append(note);
    const actTd = el("td", "actions");
    const btn = el("button", "btn danger ghost", "撤销并断开");
    btn.type = "button";
    btn.addEventListener("click", () => revoke(rule));
    actTd.append(btn);
    tr.append(actTd);
    body.append(tr);
  }
}

async function revoke(rule) {
  if (!confirm(`撤销规则 ${rule.pattern} 并立即断开相关连接？`)) return;
  try {
    await api("/api/rules/" + encodeURIComponent(rule.id), { method: "DELETE" });
    toast("规则已撤销，相关连接已断开", "ok");
    await Promise.all([loadStatus(), loadRules()]);
  } catch (err) {
    toast("撤销失败: " + err.message, "err");
  }
}

async function syncRules() {
  const btn = $("rules-sync");
  btn.disabled = true;
  const out = $("sync-result");
  try {
    const res = await api("/api/sync", { method: "POST" });
    out.hidden = false;
    out.className = "hint ok";
    const counts = Object.entries(res.files || {}).map(([k, v]) => `${k}: ${v}`).join("，");
    if (state.status && state.status.sync_enabled) {
      out.textContent = res.verified
        ? `已同步 ${res.total} 条规则（${counts}），Mihomo 校验通过。`
        : `已写入 ${res.total} 条规则，但 Mihomo 校验未通过。`;
      if (!res.verified) out.className = "hint err";
    } else {
      out.textContent = `已写入 ${res.total} 条规则到规则文件（${counts || "空"}）；未配置 Mihomo API。`;
    }
    toast("规则文件已导出", "ok");
  } catch (err) {
    out.hidden = false;
    out.className = "hint err";
    out.textContent = "同步失败: " + err.message;
  } finally {
    btn.disabled = false;
  }
}

// clearAllRules is the rules tab's destructive reset: every clearable rule goes
// away, the connections bound to them are closed, and Mihomo's providers are
// updated. The server always keeps the DoH-protection rules, so they are
// excluded from the count and called out in the confirm dialog.
async function clearAllRules() {
  const protectedCount = state.rules.filter((r) => state.protectedRuleIDs.has(r.id)).length;
  const clearableCount = state.rules.length > 0
    ? state.rules.length - protectedCount
    : (state.status ? state.status.rules : 0);
  if (clearableCount <= 0) {
    toast(protectedCount > 0
      ? `当前没有可清空的规则（已保留 ${protectedCount} 条 DoH 保护规则）`
      : "当前没有可清空的规则");
    return;
  }
  const syncEnabled = !!(state.status && state.status.sync_enabled);
  let msg = `清空 ${clearableCount} 条规则？`;
  if (protectedCount > 0) {
    msg += `将自动保留 ${protectedCount} 条 DoH 保护规则不被删除。`;
  }
  msg += syncEnabled
    ? "绑定到这些规则的活跃连接将立即断开，并同步到 Mihomo。"
    : "绑定到这些规则的活跃连接将立即断开。";
  msg += "该操作不可撤销。";
  if (!confirm(msg)) return;
  const btn = $("rules-clear");
  btn.disabled = true;
  try {
    const res = await api("/api/rules/clear", { method: "POST", body: "{}" });
    const out = $("sync-result");
    if (out) out.hidden = true;
    const keptNote = res.kept > 0 ? `（已保留 ${res.kept} 条 DoH 保护规则）` : "";
    if (syncEnabled) {
      toast(`已清空 ${res.cleared} 条规则${keptNote}并同步到 Mihomo`, "ok");
    } else {
      toast(`已清空 ${res.cleared} 条规则${keptNote}，相关连接已断开`, "ok");
    }
    await Promise.all([loadStatus(), loadRules(), loadConnections()]);
  } catch (err) {
    toast("清空规则失败: " + err.message, "err");
  } finally {
    btn.disabled = false;
  }
}

async function loadConnections() {
  try {
    const data = await api("/api/connections");
    state.connections = data.connections || [];
    renderConnections();
  } catch (err) {
    toast("加载连接失败: " + err.message, "err");
  }
}

// ruleBadgeText labels synthetic rules so an operator can tell a bypassed or
// policy-handled flow from an explicitly approved one.
function ruleBadgeText(ruleID) {
  if (ruleID === "unmatched-default") return "免审批";
  if (ruleID === "stun-default") return "STUN";
  if (ruleID === "ip-only-default") return "纯IP";
  return "";
}

function renderConnections() {
  const body = $("conn-body");
  body.textContent = "";
  $("conn-empty").hidden = state.connections.length > 0;
  for (const c of state.connections) {
    const tr = el("tr");
    tr.append(el("td", null, (c.proto || "").toUpperCase()));
    tr.append(el("td", "mono", c.src_ip));
    tr.append(el("td", "mono", c.host || "—"));
    tr.append(el("td", "mono", `${c.dst_ip}:${c.dst_port}`));
    const act = el("td");
    const cls = c.action === "exit-direct" ? "attr-http" : "attr-tls";
    act.append(el("span", "badge " + cls, actionLabel(c.action)));
    const ruleBadge = ruleBadgeText(c.rule_id);
    if (ruleBadge) act.append(el("span", "rule-badge", ruleBadge));
    tr.append(act);
    tr.append(el("td", "nowrap muted", fmtClock(c.since)));
    const td = el("td", "actions");
    const btn = el("button", "btn danger ghost", "断开");
    btn.type = "button";
    btn.addEventListener("click", () => closeConn(c));
    td.append(btn);
    tr.append(td);
    body.append(tr);
  }
}

async function closeConn(conn) {
  try {
    await api("/api/connections/" + encodeURIComponent(conn.id), { method: "DELETE" });
    toast("连接已断开", "ok");
    await Promise.all([loadStatus(), loadConnections()]);
  } catch (err) {
    toast("断开失败: " + err.message, "err");
  }
}

async function toggleQUIC(enabled) {
  try {
    const res = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({ force_quic_reject: enabled }),
    });
    $("force-quic").checked = !!res.force_quic_reject;
    toast(res.force_quic_reject ? "已开启强制 QUIC 退回 TCP" : "已关闭强制 QUIC 退回 TCP", "ok");
    loadStatus();
  } catch (err) {
    $("force-quic").checked = !enabled;
    toast("设置失败: " + err.message, "err");
  }
}

async function clearQueue() {
  if (!confirm("清空全部待审批条目？该操作不会删除已生效规则。")) return;
  try {
    await api("/api/queue/clear", { method: "POST", body: "{}" });
    toast("待审批队列已清空", "ok");
    await Promise.all([loadStatus(), loadQueue()]);
  } catch (err) {
    toast("清空失败: " + err.message, "err");
  }
}

// --------------------------------------------------------------- 沙箱范围

function sandboxEnabled() {
  return !!(state.sandbox && state.sandbox.enabled);
}

function sandboxCaller() {
  return (state.sandbox && state.sandbox.caller_ip) || "";
}

function ipv4ToInt(v) {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(v || "")) return null;
  const parts = String(v).split(".").map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] * 16777216) + (parts[1] * 65536) + (parts[2] * 256) + parts[3]) >>> 0;
}

// cidrCovers mirrors the server-side containment check closely enough to warn
// before a confirm dialog ("this range covers you").
function cidrCovers(cidr, ip) {
  const slash = String(cidr || "").indexOf("/");
  const net = slash < 0 ? cidr : cidr.slice(0, slash);
  const bits = slash < 0 ? 32 : Number(cidr.slice(slash + 1));
  const n = ipv4ToInt(net);
  const a = ipv4ToInt(ip);
  if (n === null || a === null || !(bits >= 0 && bits <= 32)) return false;
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0;
  return ((n & mask) >>> 0) === ((a & mask) >>> 0);
}

function cidrPrefixLen(cidr) {
  const slash = String(cidr || "").lastIndexOf("/");
  if (slash < 0) return 32;
  const bits = Number(cidr.slice(slash + 1));
  return Number.isFinite(bits) ? bits : 32;
}

// workModeText states, in the operator's words, what the current work mode does
// to a newly sandboxed range.
function workModeText() {
  const action = currentUnmatchedAction();
  if (!action) return "严格审批（该网段所有未放行连接将被拦截）";
  return `免审批（未命中域名直走 ${actionLabel(action)}，不在默认直连列表的其余连接仍按审批链路处理）`;
}

function isTailscaleCIDR(cidr) {
  const host = String(cidr || "").split("/")[0];
  const ip = ipv4ToInt(host);
  if (ip === null) return false;
  return ((ip & 0xffc00000) >>> 0) === 0x64400000;
}

function macNoteFor(cidr, mac) {
  if (isTailscaleCIDR(cidr)) return "Tailscale 为三层接口（无 MAC），无需按 MAC 阻断 IPv6";
  if (mac) return `IPv6 阻断 MAC：${mac}`;
  if (cidrPrefixLen(cidr) === 32) return "MAC 留空 → 从邻居表自动发现该设备（设备不在线就等它上线后点「刷新 IPv6 MAC」）";
  return "网段条目不在 config 里写单个 MAC → apply 时收集该网段内全部 MAC 做 IPv6 阻断";
}

function renderSandboxHint() {
  const hint = $("sandbox-hint");
  if (!hint) return;
  const s = state.sandbox;
  if (!s) {
    hint.textContent = "正在加载沙箱状态…";
    return;
  }
  if (!s.enabled) {
    hint.className = "hint";
    hint.textContent = `当前访问端 IP：${s.caller_ip || "未知"} · 沙箱管理未启用（config.yaml 中 sandbox.enabled: false），此处只读，加入/移出/刷新都不会执行`;
    return;
  }
  const caller = s.caller_ip || "未知";
  const guarded = (s.protected_ips || []).join("、");
  hint.className = "hint";
  hint.textContent = `当前访问端 IP：${caller} · 仅允许内网与 Tailscale (100.64.0.0/10) /16～/32` +
    (guarded ? `，自动保护网关 ${guarded}（任何覆盖它的网段都会被拒绝）` : "");
}

function renderSandboxOutput(out) {
  const box = $("sandbox-output");
  if (!box) return;
  const text = (out || "").trim();
  box.hidden = !text;
  box.textContent = text ? "脚本输出：" + text : "";
  box.className = "hint";
}

function sandboxMacCell(entry) {
  const td = el("td");
  if (entry.is_tailscale) {
    const badge = el("span", "badge attr-tls", "Tailscale（三层接口，无 MAC）");
    badge.title = "Tailscale 为三层虚拟接口，无 L2 MAC，无需按 MAC 阻断 IPv6";
    td.append(badge);
    if (entry.matched_devices > 0) {
      td.append(el("div", "muted small", `${entry.matched_devices} 台节点匹配`));
    }
    return td;
  }
  const macs = entry.ipv6_macs || [];
  if (macs.length === 0) {
    const badge = el("span", "badge attr-ech", "未发现 MAC，IPv6 未阻断");
    badge.title = entry.is_subnet
      ? "该网段内暂时没有任何 MAC：设备上线后点「刷新 IPv6 MAC」重试"
      : "该设备不在邻居表、也没有 DHCP 租约：上线后点「刷新 IPv6 MAC」重试";
    td.append(badge);
    return td;
  }
  const head = el("span", "mono", macs.length === 1 ? macs[0] : `${macs[0]} +${macs.length - 1}`);
  head.title = macs.join("\n");
  td.append(head);
  if (entry.is_subnet || macs.length > 1) {
    td.append(el("div", "muted small", `${entry.matched_devices || 0} 台设备 · ${macs.length} 个 MAC`));
  }
  return td;
}

function renderSandboxEntries(entries) {
  const body = $("sandbox-entries-body");
  body.textContent = "";
  $("sandbox-entries-empty").hidden = entries.length > 0;
  for (const entry of entries) {
    const tr = el("tr");
    const cidrTd = el("td", "mono", entry.cidr);
    if (entry.is_subnet) {
      const badge = el("span", "badge attr-ip", "网段");
      badge.title = entry.is_tailscale
        ? `Tailscale 网段（当前匹配 ${entry.matched_devices || 0} 台节点）`
        : `apply 时收集该网段内全部 MAC（当前匹配 ${entry.matched_devices || 0} 台设备）`;
      cidrTd.append(document.createTextNode(" "), badge);
    }
    tr.append(cidrTd);
    tr.append(entry.mac ? el("td", "mono", entry.mac) : el("td", "muted", entry.is_tailscale ? "—" : "自动发现"));
    tr.append(sandboxMacCell(entry));
    const act = el("td", "actions");
    const btn = el("button", "btn danger ghost", "移出沙箱");
    btn.type = "button";
    btn.disabled = !sandboxEnabled();
    btn.addEventListener("click", () => deleteSandboxEntry(entry));
    act.append(btn);
    tr.append(act);
    body.append(tr);
  }
}

function sandboxStateClass(state) {
  if (state === "REACHABLE") return "attr-http";
  if (state === "TAILSCALE") return "attr-tls";
  if (state === "DHCP") return "attr-quic";
  if (state === "STALE" || state === "DELAY" || state === "PROBE") return "attr-ip";
  return "attr-ip";
}

function sandboxDeviceMatches(d, q) {
  if (!q) return true;
  return [d.ip, d.hostname, d.mac, d.state, d.interface, d.matched_cidr]
    .filter(Boolean)
    .some((v) => String(v).toLowerCase().includes(q));
}

function renderSandboxDevices(devices) {
  const body = $("sandbox-devices-body");
  const q = $("sandbox-search").value.trim().toLowerCase();
  body.textContent = "";
  const rows = devices.filter((d) => sandboxDeviceMatches(d, q));
  $("sandbox-devices-empty").hidden = rows.length > 0;
  $("sandbox-devices-empty").textContent = devices.length === 0
    ? "没有发现局域网或 Tailscale 设备。"
    : "没有匹配的设备。";
  for (const d of rows) {
    const tr = el("tr");
    const isTS = d.interface === "tailscale0";
    const ipTd = el("td", "mono", d.ip);
    if (d.is_caller) {
      const badge = el("span", "badge attr-tls", "当前设备");
      badge.title = "这就是正在操作本页的那台设备";
      ipTd.append(document.createTextNode(" "), badge);
    }
    tr.append(ipTd);
    tr.append(el("td", d.hostname ? "mono" : "muted", d.hostname || "—"));
    if (isTS) {
      const macTd = el("td");
      macTd.append(el("span", "badge attr-tls", "Tailscale"));
      tr.append(macTd);
    } else {
      tr.append(el("td", "mono", d.mac || "—"));
    }
    const stTd = el("td");
    stTd.append(el("span", "badge " + sandboxStateClass(d.state), d.state || "UNKNOWN"));
    tr.append(stTd);
    tr.append(renderSandboxDeviceState(d));
    const act = el("td", "actions");
    act.append(renderSandboxDeviceAction(d));
    tr.append(act);
    body.append(tr);
  }
}

function renderSandboxDeviceState(d) {
  const td = el("td");
  if (!d.in_sandbox) {
    td.append(el("span", "muted", "未加入"));
    return td;
  }
  const badge = el("span", "badge attr-http", "沙箱内");
  badge.title = `匹配 ${d.matched_cidr}`;
  td.append(badge);
  td.append(el("div", "muted small", "匹配 " + d.matched_cidr));
  return td;
}

function renderSandboxDeviceAction(d) {
  const exact = d.matched_cidr === d.ip + "/32";
  if (d.in_sandbox && !exact) {
    return el("span", "muted small", `由 ${d.matched_cidr} 覆盖`);
  }
  const btn = el("button", d.in_sandbox ? "btn danger ghost" : "btn ghost", d.in_sandbox ? "移出沙箱" : "加入沙箱");
  btn.type = "button";
  btn.disabled = !sandboxEnabled();
  btn.title = d.in_sandbox
    ? `把 ${d.matched_cidr} 移出沙箱`
    : (d.interface === "tailscale0"
        ? `把 Tailscale 节点 ${d.ip}/32 加入沙箱`
        : `把 ${d.ip}/32 以 MAC ${d.mac} 加入沙箱`);
  btn.addEventListener("click", () => toggleSandboxDevice(d));
  return btn;
}

// sandboxBusy reports whether a sandbox table currently owns focus or a fresh
// pointer interaction: a poll must not swap out that button mid-click.
function sandboxBusy() {
  if (Date.now() < state.sandboxPointerUntil) return true;
  const active = document.activeElement;
  if (!active) return false;
  return ["sandbox-entries-body", "sandbox-devices-body"].some((id) => {
    const root = $(id);
    return !!(root && root.contains(active));
  });
}

// renderSandbox rebuilds the sandbox tables. A background poll passes no
// argument and yields to an in-progress click; a mutation passes true because
// its snapshot is authoritative and must not wait for focus to leave the table.
function renderSandbox(force) {
  const s = state.sandbox;
  renderSandboxHint();
  const enabled = sandboxEnabled();
  for (const id of ["sandbox-add", "sandbox-apply", "sandbox-refresh", "sandbox-cidr", "sandbox-mac"]) {
    const node = $(id);
    if (node) node.disabled = !enabled && id !== "sandbox-refresh";
  }
  if (!s) {
    $("sandbox-entries-body").textContent = "";
    $("sandbox-devices-body").textContent = "";
    $("sandbox-entry-count").textContent = "";
    return;
  }
  const entries = s.entries || [];
  const devices = s.devices || [];
  $("sandbox-entry-count").textContent = `${entries.length} 条规则 · ${devices.length} 台设备在线`;
  if (!force && sandboxBusy()) {
    state.sandboxRenderDeferred = true;
    return;
  }
  state.sandboxRenderDeferred = false;
  renderSandboxEntries(entries);
  renderSandboxDevices(devices);
  renderSandboxOutput(s.output);
}

function flushSandboxRender() {
  if (!state.sandboxRenderDeferred) return;
  if (sandboxBusy()) return;
  renderSandbox();
}

async function loadSandbox() {
  try {
    state.sandbox = await api("/api/sandbox");
    renderSandbox();
  } catch (err) {
    toast("加载沙箱失败: " + err.message, "err");
  }
}

// sandboxMutate posts one mutation, adopts the returned snapshot and reports
// whether it succeeded (callers only clear their form on success).
async function sandboxMutate(path, payload, okMessage) {
  let ok = false;
  try {
    const res = await api(path, { method: "POST", body: JSON.stringify(payload) });
    state.sandbox = res;
    renderSandbox(true);
    toast(okMessage, "ok");
    ok = true;
  } catch (err) {
    toast(err.message, "err");
    await loadSandbox();
  }
  loadStatus();
  return ok;
}

function confirmSandboxAdd(cidr, mac) {
  const bits = cidrPrefixLen(cidr);
  const caller = sandboxCaller();
  if (bits < 32) {
    let msg = `把网段 ${cidr} 加入沙箱？\n\n当前工作模式：${workModeText()}\n${macNoteFor(cidr, mac)}`;
    if (caller && cidrCovers(cidr, caller)) {
      msg += `\n\n⚠ 这个网段包含你当前使用的设备（${caller}），确认后本页的连接也会被拦截，需要重新审批。`;
    }
    return confirm(msg);
  }
  const host = String(cidr).split("/")[0];
  if (caller && host === caller) {
    return confirm(`把当前正在操作本页的设备 ${caller} 加入沙箱？\n\n加入后这台设备的 IPv4 流量改走审批链路、IPv6 直出被按 MAC 阻断，本页可能需要重新审批才能继续访问。`);
  }
  return confirm(`把 ${cidr} 加入沙箱？\n\n${workModeText()}\n${macNoteFor(cidr, mac)}`);
}

async function addSandbox() {
  const cidr = $("sandbox-cidr").value.trim();
  const mac = $("sandbox-mac").value.trim();
  if (!cidr) {
    toast("请填写 IP 或网段", "err");
    return;
  }
  if (!confirmSandboxAdd(cidr, mac)) return;
  $("sandbox-add").disabled = true;
  try {
    if (await sandboxMutate("/api/sandbox/add", { cidr, mac }, `已加入沙箱 ${cidr}`)) {
      $("sandbox-cidr").value = "";
      $("sandbox-mac").value = "";
    }
  } finally {
    $("sandbox-add").disabled = !sandboxEnabled();
  }
}

async function deleteSandboxEntry(entry) {
  if (!confirm(`把 ${entry.cidr} 移出沙箱？\n\n移出后该范围不再强制走审批链路，也不再做 IPv6 MAC 阻断；已在名单里的其他条目不受影响。`)) {
    return;
  }
  await sandboxMutate("/api/sandbox/delete", { cidr: entry.cidr }, `已移出沙箱 ${entry.cidr}`);
}

async function toggleSandboxDevice(d) {
  const exact = d.matched_cidr === d.ip + "/32";
  const isTS = d.interface === "tailscale0";
  if (!d.in_sandbox) {
    const caller = sandboxCaller();
    const self = d.is_caller || (caller && d.ip === caller);
    let msg;
    if (self) {
      msg = isTS
        ? `把当前正在操作本页的 Tailscale 设备 ${d.ip} 加入沙箱？\n\n加入后这台设备的 IPv4 流量改走审批链路，本页可能需要重新审批才能继续访问。`
        : `把当前正在操作本页的设备 ${d.ip} 加入沙箱？\n\n加入后这台设备的 IPv4 流量改走审批链路、IPv6 直出被按 MAC 阻断，本页可能需要重新审批才能继续访问。`;
    } else if (isTS) {
      msg = `把 Tailscale 节点 ${d.ip}（${d.hostname || "无主机名"}）加入沙箱？\n\n${workModeText()}\nTailscale 为三层接口，无 MAC。`;
    } else {
      msg = `把 ${d.ip}（${d.hostname || "无主机名"}）加入沙箱？\n\n${workModeText()}\n指定 MAC ${d.mac || "（未发现）"}${d.mac ? "，它的 IPv6 直出会被阻断" : ""}。`;
    }
    if (!confirm(msg)) return;
    const payload = isTS ? { cidr: d.ip + "/32" } : { cidr: d.ip + "/32", mac: d.mac || "" };
    await sandboxMutate("/api/sandbox/add", payload, `已加入沙箱 ${d.ip}`);
    return;
  }
  if (!exact) return;
  if (!confirm(`把 ${d.matched_cidr} 移出沙箱？\n\n该设备不再强制走审批链路。`)) return;
  await sandboxMutate("/api/sandbox/delete", { cidr: d.matched_cidr }, `已移出沙箱 ${d.ip}`);
}

async function applySandbox() {
  $("sandbox-apply").disabled = true;
  try {
    const res = await api("/api/sandbox/apply", { method: "POST" });
    state.sandbox = res;
    renderSandbox(true);
    toast("已按名单重建规则，IPv6 MAC 已刷新", "ok");
  } catch (err) {
    toast("刷新失败: " + err.message, "err");
  } finally {
    $("sandbox-apply").disabled = !sandboxEnabled();
  }
  loadStatus();
}

function initPreferences() {
  const match = $("default-match-type");
  const ttl = $("default-ttl");
  const auto = $("auto-refresh");
  const m = storageGet(STORAGE.match, "domain_suffix");
  match.value = MATCH_VALUES.includes(m) ? m : "domain_suffix";
  const t = storageGet(STORAGE.ttl, "0");
  ttl.value = TTL_VALUES.includes(t) ? t : "0";
  auto.checked = storageGet(STORAGE.auto, "1") !== "0";
  updateDefaultsHint();
}

function updateDefaultsHint() {
  const hint = $("queue-defaults-hint");
  if (!hint) return;
  hint.textContent = defaultMatchType() === "domain_wildcard"
    ? "整组批准写入 *.<主域>"
    : "整组批准写入 <主域>（后缀匹配）";
}

function wire() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = btn.dataset.tab;
      setTabs();
    });
  });
  $("queue-search").addEventListener("input", renderQueue);
  $("queue-refresh").addEventListener("click", () => { loadStatus(); loadQueue({ force: true }); });
  $("queue-clear").addEventListener("click", clearQueue);
  $("default-match-type").addEventListener("change", () => {
    storageSet(STORAGE.match, $("default-match-type").value);
    updateDefaultsHint();
    renderQueue();
  });
  $("default-ttl").addEventListener("change", () => {
    storageSet(STORAGE.ttl, $("default-ttl").value);
    renderQueue();
  });
  $("auto-refresh").addEventListener("change", () => {
    storageSet(STORAGE.auto, $("auto-refresh").checked ? "1" : "0");
    if ($("auto-refresh").checked) loadQueue({ force: true });
  });
  const list = $("queue-list");
  // A fresh click inside the list must survive the next poll even before it
  // moves focus (buttons/touch targets do not always take focus).
  list.addEventListener("pointerdown", () => { state.queuePointerUntil = Date.now() + 1500; }, true);
  list.addEventListener("focusout", (e) => {
    if (list.contains(e.relatedTarget)) return;
    flushQueueRender();
  });
  $("rules-search").addEventListener("input", renderRules);
  $("rules-refresh").addEventListener("click", () => { loadStatus(); loadRules(); });
  $("rules-sync").addEventListener("click", syncRules);
  $("rules-clear").addEventListener("click", clearAllRules);
  $("conn-refresh").addEventListener("click", () => { loadStatus(); loadConnections(); });
  $("force-quic").addEventListener("change", (e) => toggleQUIC(e.target.checked));
  $("ip-only-action").addEventListener("change", (e) => setIPOnlyAction(e.target.value));
  $("unmatched-action").addEventListener("change", (e) => setUnmatchedAction(e.target.value));
  $("stun-action").addEventListener("change", (e) => setSTUNAction(e.target.value));
  $("work-mode-bar").addEventListener("click", (e) => {
    const btn = e.target.closest(".wm-btn");
    if (!btn) return;
    const mode = btn.dataset.mode || "";
    if (mode === currentUnmatchedAction()) return;
    setUnmatchedAction(mode);
  });
  $("new-rule-add").addEventListener("click", addManualRule);
  $("new-rule-pattern").addEventListener("keydown", (e) => {
    if (e.key === "Enter") addManualRule();
  });
  $("sandbox-add").addEventListener("click", addSandbox);
  $("sandbox-apply").addEventListener("click", applySandbox);
  $("sandbox-refresh").addEventListener("click", () => { loadStatus(); loadSandbox(); });
  $("sandbox-cidr").addEventListener("keydown", (e) => {
    if (e.key === "Enter") addSandbox();
  });
  $("sandbox-mac").addEventListener("keydown", (e) => {
    if (e.key === "Enter") addSandbox();
  });
  $("sandbox-search").addEventListener("input", () => renderSandbox(true));
  const sboxPanel = $("tab-sandbox");
  // A fresh click inside a sandbox table must survive the next poll even before
  // it moves focus (buttons/touch targets do not always take focus). Inputs
  // (#sandbox-cidr / #sandbox-mac / #sandbox-search) are never rewritten by a
  // render, so only the two tbody elements need the guard.
  sboxPanel.addEventListener("pointerdown", (e) => {
    const t = e.target;
    if (t && t.closest && t.closest("#sandbox-entries-body, #sandbox-devices-body")) {
      state.sandboxPointerUntil = Date.now() + 1500;
    }
  }, true);
  sboxPanel.addEventListener("focusout", (e) => {
    if (sboxPanel.contains(e.relatedTarget)) return;
    flushSandboxRender();
  });
  initPreferences();
  setTabs();
  loadStatus();
  loadQueue();
}

setInterval(() => {
  loadStatus();
  if (state.tab === "queue") {
    if (autoRefreshEnabled()) loadQueue();
    else flushQueueRender();
  } else if (state.tab === "rules") loadRules();
  else if (state.tab === "sandbox") loadSandbox();
  else loadConnections();
}, 5000);

setInterval(() => {
  if (state.tab === "rules" && state.rules.length > 0) renderRules();
}, 1000);

document.addEventListener("DOMContentLoaded", wire);
