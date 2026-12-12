"use strict";
// cowguard page: plain JS, no dependencies. Every value from the server goes
// through esc() before it reaches innerHTML.

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtN = (n) => (n ?? 0).toLocaleString("en-GB");

// fixed rule → colour slot order (never cycled; unknown rules share the last slot)
const RULE_ORDER = [3, 4, 5, 1, 2, 9, 10, 6];
const slot = (rule) => { const i = RULE_ORDER.indexOf(Number(rule)); return "s" + (i < 0 ? 8 : i + 1); };
let ruleNames = {};
const ruleName = (r) => ruleNames[r] || "rule " + r;

const state = { bans: [], summary: null, tab: "bans" };

async function api(method, path, body) {
  const opt = { method, headers: {} };
  if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch { /* not json */ }
  if (!r.ok) throw new Error((data && data.error) || r.status + " " + r.statusText);
  if (data && data.warning) toast(data.warning, true);
  return data;
}

let toastTimer;
function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (err ? " err" : "");
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), err ? 7000 : 3500);
}

// ---- time
const pad = (n) => String(n).padStart(2, "0");
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function fmtTime(ts, withYear = false) {
  if (!ts) return "–";
  const d = new Date(ts * 1000);
  const y = withYear || d.getFullYear() !== new Date().getFullYear() ? " " + d.getFullYear() : "";
  return `${d.getDate()} ${MONTHS[d.getMonth()]}${y} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function fmtDate(ts) {
  const d = new Date(ts * 1000);
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}
function ago(ts) {
  if (!ts) return "–";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return "just now";
  if (s < 5400) return Math.round(s / 60) + " min ago";
  if (s < 129600) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " days ago";
}
function dateToTs(v) { // yyyy-mm-dd → end of that local day
  if (!v) return null;
  const [y, m, d] = v.split("-").map(Number);
  return Math.floor(new Date(y, m - 1, d, 23, 59, 59).getTime() / 1000);
}
function tsToDate(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

const stamp = (c) => `<span class="stamp${!c || c === "??" ? " unknown" : ""}" title="country">${esc(c && c !== "??" ? c : "··")}</span>`;

// ---- tabs
function showTab(name) {
  state.tab = name;
  $$(".tabs button").forEach((b) => b.setAttribute("aria-selected", b.dataset.tab === name));
  $$(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + name));
  if (name === "stats") loadStats();
  if (name === "activity") loadActivity();
  if (name === "allow") loadAllow();
  if (name === "settings") loadSettings();
  if (name === "settings") loadNotify();
  if (name === "blocklists") loadBlocklists();
  if (name === "bans") loadBans();
}
$$(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
$$("[data-goto]").forEach((b) => b.addEventListener("click", () => {
  showTab(b.dataset.goto);
  if (b.dataset.scroll) $("#" + b.dataset.scroll).scrollIntoView({ behavior: "smooth" });
}));

// ---- summary
async function loadSummary() {
  try {
    const s = await api("GET", "/api/summary");
    state.summary = s;
    ruleNames = s.ruleNames || {};
    if (s.mailHost) $("#sub").textContent = `Keeps repeat attackers of ${s.mailHost} banned in mailcow`;
    $("#version").textContent = `cowguard ${s.version}.`;
    $("#cPerm").textContent = fmtN(s.permanent);
    $("#cTemp").textContent = s.temporary < 0 ? "?" : fmtN(s.temporary);
    $("#cAtt").textContent = fmtN(s.attempts24h);
    $("#cNew").textContent = fmtN(s.newBans24h);
    const last = s.lastCheck
      ? ` Last check ${esc(fmtTime(s.lastCheck))}` + (s.dryRun ? "." : s.lastNewBans ? `: added ${fmtN(s.lastNewBans)} ${s.lastNewBans === 1 ? "ban" : "bans"}.` : ": nothing new to ban.")
      : " First check is running.";
    $("#status").innerHTML = s.redisOK
      ? (s.dryRun ? "Rules are in dry run." : "Rules are enforcing.") + last
      : '<span class="bad">Can\'t reach mailcow\'s Redis.</span> Bans already in mailcow stay in place.';
    if (state.lastSeenCheck && s.lastCheck !== state.lastSeenCheck && s.lastNewBans && !s.dryRun) {
      toast(`The rules added ${fmtN(s.lastNewBans)} ${s.lastNewBans === 1 ? "ban" : "bans"} to mailcow.`);
      if (state.tab === "bans") loadBans();
    }
    state.lastSeenCheck = s.lastCheck;
    renderMailcow(s.mailcow);
    $("#dry").hidden = !s.dryRun;
    $("#dryText").textContent = s.pending
      ? `The rules found ${fmtN(s.pending)} addresses or ranges they would ban. Look through them, then start enforcing.`
      : "The rules have not found anything to ban yet.";
  } catch (e) {
    $("#status").innerHTML = '<span class="bad">cowguard is not answering:</span> ' + esc(e.message);
  }
}
$("#enforce").addEventListener("click", async () => {
  const n = state.summary ? state.summary.pending : 0;
  if (!confirm(`Start enforcing? ${n} addresses or ranges will be added to mailcow's denylist now. You can unban any of them afterwards.`)) return;
  const btn = $("#enforce");
  btn.disabled = true;
  btn.textContent = "Adding bans…";
  try {
    const st = await api("GET", "/api/settings");
    st.dryRun = false;
    const r = await api("PUT", "/api/settings", st);
    toast(`Enforcing. Added ${fmtN(r.banned)} ${r.banned === 1 ? "ban" : "bans"} to mailcow; its netfilter blocks them within a minute.`);
    await loadSummary();
    showTab("bans");
  } catch (e) { toast(e.message, true); }
  btn.disabled = false;
  btn.textContent = "Start enforcing";
});

// ---- ban list
async function loadBans() {
  try {
    state.bans = await api("GET", "/api/bans");
    renderBans();
  } catch (e) { toast(e.message, true); }
  loadPending();
}

function sourceLabel(b) {
  if (b.kind === "temporary") return '<span class="tag">temporary</span>';
  const s = { rule: "rule " + esc(b.rule), manual: "by hand", mailcow: "mailcow denylist" }[b.source] || esc(b.source);
  return `<span class="tag perm">${s}</span>`;
}

function renderBans() {
  const kind = $("#fKind").value, src = $("#fSource").value, q = $("#fText").value.trim().toLowerCase();
  const rows = state.bans.filter((b) =>
    (!kind || b.kind === kind) && (!src || b.source === src) &&
    (!q || [b.network, b.country, b.reason, b.note].join(" ").toLowerCase().includes(q)));
  $("#banCount").textContent = `${fmtN(rows.length)} of ${fmtN(state.bans.length)}`;
  const tb = $("#banTable tbody");
  if (!rows.length) {
    tb.innerHTML = `<tr><td colspan="8" class="muted">${state.bans.length ? "Nothing matches these filters." : "No bans yet. Add one above, or wait for the rules."}</td></tr>`;
    return;
  }
  tb.innerHTML = rows.map((b) => {
    const ends = b.kind === "temporary" || b.expires ? (b.expires ? fmtTime(b.expires) : "–") : "never";
    const step = b.strikes ? `<div class="muted">${esc(nth(b.strikes))} ban</div>` : "";
    const cov = b.coveredBy ? `<div class="muted">inside ${esc(b.coveredBy)}</div>` : "";
    const tmp = b.alsoTemporary ? `<div class="muted">netfilter ban too, until ${esc(fmtTime(b.alsoTemporary))}</div>` : "";
    const edit = b.kind === "permanent" ? `<button class="small" data-act="edit">Change</button>` : `<button class="small" data-act="keep">Ban for good</button>`;
    return `<tr data-net="${esc(b.network)}" class="${b.coveredBy ? "covered" : ""}">
      <td>${stamp(b.country)}<span class="net">${esc(b.network)}</span>${sourceLabel(b)}</td>
      <td>${esc(b.reason)}${cov}${tmp}</td>
      <td class="num">${fmtN(b.attempts)}</td>
      <td class="num">${fmtN(b.netfilterBans)}</td>
      <td title="${esc(fmtTime(b.lastSeen, true))}">${esc(ago(b.lastSeen))}</td>
      <td>${esc(ends)}${step}</td>
      <td>${esc(b.note)}</td>
      <td class="actions">${edit}<button class="small danger" data-act="unban">Unban</button></td></tr>`;
  }).join("");
}
["#fKind", "#fSource", "#fText"].forEach((s) => $(s).addEventListener("input", renderBans));

$("#banTable tbody").addEventListener("click", (ev) => {
  const tr = ev.target.closest("tr[data-net]");
  if (!tr) return;
  const net = tr.dataset.net;
  const b = state.bans.find((x) => x.network === net);
  const act = ev.target.closest("button")?.dataset.act;
  if (act === "unban") unban(net, b);
  else if (act === "edit") openEdit(b);
  else if (act === "keep") addBan(net, null, "kept from a temporary netfilter ban");
  else openDetail(net);
});

async function addBan(network, expires, note) {
  try {
    const r = await api("POST", "/api/bans", { network, expires, note });
    toast(`Banned ${r.ban.network}.`);
    loadBans(); loadSummary();
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

$("#addBan").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  if (await addBan(f.network.value.trim(), dateToTs(f.until.value), f.note.value.trim())) f.reset();
});

async function unban(net, b) {
  const what = b && b.kind === "temporary" ? "lift netfilter's temporary ban on" : "unban";
  const extra = b && b.kind === "permanent" ? " cowguard bans it again only if it attacks again." : "";
  if (!confirm(`${what[0].toUpperCase() + what.slice(1)} ${net}?${extra}`)) return;
  try {
    await api("DELETE", "/api/bans?network=" + encodeURIComponent(net));
    toast(`Unbanned ${net}.`);
    closeDrawer(); loadBans(); loadSummary();
  } catch (e) { toast(e.message, true); }
}

// edit dialog
let editing = null;
function openEdit(b) {
  editing = b;
  const f = $("#editForm");
  $("#eNet").textContent = b.network;
  f.until.value = tsToDate(b.expires);
  f.note.value = b.note || "";
  f.widen.checked = false;
  const v6 = b.network.includes(":");
  const bits = Number(b.network.split("/")[1]);
  const wideBits = v6 ? 64 : 24;
  f.widen.disabled = bits <= wideBits;
  $("#eWiden").textContent = bits <= wideBits ? `Already a /${bits}` : `Widen to the whole /${wideBits}`;
  $("#editDlg").showModal();
}
$("#editDlg").addEventListener("close", async () => {
  if ($("#editDlg").returnValue !== "save" || !editing) return;
  const f = $("#editForm");
  if (f.widen.checked && !confirm(`Ban the whole range around ${editing.network}? That blocks every address in it.`)) return;
  try {
    const r = await api("PUT", "/api/bans", { network: editing.network, expires: dateToTs(f.until.value), note: f.note.value.trim(), widen: f.widen.checked });
    toast(f.widen.checked ? `Widened to ${r.ban.network}.` : `Saved changes to ${r.ban.network}.`);
    closeDrawer(); loadBans();
  } catch (e) { toast(e.message, true); }
});

// pending (dry run) decisions
async function loadPending() {
  const box = $("#pending");
  if (!state.summary || !state.summary.dryRun) { box.hidden = true; return; }
  try {
    const rows = await api("GET", "/api/pending");
    box.hidden = !rows.length;
    $("#pendingTable tbody").innerHTML = rows.map((d) =>
      `<tr data-net="${esc(d.network)}"><td class="net">${esc(d.network)}</td><td>${esc(d.rule)}</td><td>${esc(d.reason)}</td><td>${esc(fmtTime(d.time))}</td></tr>`).join("");
  } catch (e) { toast(e.message, true); }
}
$("#pendingTable tbody").addEventListener("click", (ev) => {
  const tr = ev.target.closest("tr[data-net]");
  if (tr) openDetail(tr.dataset.net);
});

// ---- details drawer
async function openDetail(net) {
  const dr = $("#drawer");
  $("#dTitle").textContent = net;
  $("#dBody").innerHTML = '<p class="muted">Loading…</p>';
  dr.hidden = false;
  $("#dClose").focus();
  try {
    const d = await api("GET", "/api/bans/detail?network=" + encodeURIComponent(net));
    const row = state.bans.find((b) => b.network === d.network);
    const b = d.ban && d.ban.active ? d.ban : null;
    const evidence = new Set([...(b?.evidence || []), ...(d.decisions || []).flatMap((x) => x.evidence || [])]);
    const atts = d.events.filter((e) => e.kind === "attempt");
    const users = [...new Set(atts.map((e) => e.user).filter(Boolean))];
    const rulesSeen = [...new Set(atts.map((e) => e.rule))].map(ruleName);
    let html = `<dl>
      <dt>Country</dt><dd>${stamp(d.country)}</dd>
      <dt>Status</dt><dd>${b ? (b.expires ? "banned until " + esc(fmtTime(b.expires, true)) : "banned for good") + (b.strikes ? ` (${nth(b.strikes)} ban)` : "") : row?.kind === "temporary" ? "temporary netfilter ban until " + esc(fmtTime(row.expires)) : d.protected ? "protected, never banned" : "not banned"}</dd>
      ${b ? `<dt>Why</dt><dd>${esc(b.reason)}</dd><dt>Banned by</dt><dd>${esc({ rule: "rule " + b.rule, manual: "you, by hand", mailcow: "mailcow's denylist" }[b.source] || b.source)} on ${esc(fmtTime(b.created, true))}</dd>` : ""}
      ${b && b.note ? `<dt>Note</dt><dd>${esc(b.note)}</dd>` : ""}
      ${d.ban && !d.ban.active && d.ban.unbanned ? `<dt>Unbanned</dt><dd>${esc(fmtTime(d.ban.unbanned, true))}</dd>` : ""}
      <dt>Seen</dt><dd>${atts.length ? esc(fmtTime(atts[atts.length - 1].time, true)) + " to " + esc(fmtTime(atts[0].time, true)) : "no attempts stored"}</dd>
      <dt>Attempts</dt><dd>${fmtN(atts.length)}${rulesSeen.length ? " (" + esc(rulesSeen.join(", ")) + ")" : ""}</dd>
      <dt>Netfilter bans</dt><dd>${fmtN(d.events.filter((e) => e.kind === "ban").length)}</dd>
      ${users.length ? `<dt>Usernames tried</dt><dd>${users.slice(0, 30).map((u) => `<code>${esc(u)}</code>`).join(", ")}${users.length > 30 ? " and " + (users.length - 30) + " more" : ""}</dd>` : ""}
    </dl>`;
    html += `<div class="acts">`;
    if (b) html += `<button data-act="edit">Change</button><button class="danger" data-act="unban">Unban</button>`;
    else if (row?.kind === "temporary") html += `<button data-act="keep">Ban for good</button><button class="danger" data-act="unban">Lift temporary ban</button>`;
    else if (!d.protected) html += `<button data-act="keep">Ban for good</button>`;
    html += `</div>`;
    if (d.decisions?.length) {
      html += `<h3>Rule decisions</h3><ul class="evs">` + d.decisions.map((x) =>
        `<li><time>${esc(fmtTime(x.time))}</time>${esc(x.rule)}: ${esc(x.reason)}${x.applied ? "" : ' <span class="muted">(dry run)</span>'}</li>`).join("") + `</ul>`;
    }
    html += `<h3>Log lines (${d.events.length >= 1000 ? "newest 1,000" : fmtN(d.events.length)})</h3>`;
    html += evidence.size ? `<p class="muted">Lines marked in red are the evidence the ban is based on.</p>` : "";
    html += `<ul class="evs">` + (d.events.map((e) => `<li class="${evidence.has(e.id) ? "evidence" : ""}"><time>${esc(fmtTime(e.time, true))}</time>` +
      (e.kind === "attempt" ? `<span class="tag">${esc(ruleName(e.rule))}</span> <span class="raw">${esc(e.raw)}</span>` : `<span class="raw">${esc(e.message)}</span>`) + `</li>`).join("") || '<li class="muted">No log lines stored for this network.</li>') + `</ul>`;
    $("#dBody").innerHTML = html;
    $("#dBody .acts").addEventListener("click", (ev) => {
      const act = ev.target.closest("button")?.dataset.act;
      if (act === "edit") openEdit(row || { network: d.network, expires: b.expires, note: b.note });
      if (act === "unban") unban(d.network, row);
      if (act === "keep") addBan(d.network, null, row?.kind === "temporary" ? "kept from a temporary netfilter ban" : "").then((ok) => ok && openDetail(d.network));
    });
  } catch (e) { $("#dBody").innerHTML = `<p class="bad">${esc(e.message)}</p>`; }
}
function closeDrawer() { $("#drawer").hidden = true; }
$("#dClose").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#editDlg").open) closeDrawer(); });

// ---- statistics
const tip = $("#tip");
function showTip(ev, html) {
  tip.innerHTML = html;
  tip.hidden = false;
  const x = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8);
  const y = Math.min(ev.clientY + 14, innerHeight - tip.offsetHeight - 8);
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
const hideTip = () => (tip.hidden = true);

function niceMax(v) {
  if (v <= 5) return 5;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return v;
}

// stacked (or grouped) daily bars; series: [{key, cls, values[]}]
function barChart(el, days, series, { stacked = true } = {}) {
  const W = 900, H = 220, L = 40, B = 22, T = 8, R = 4;
  const n = days.length;
  const totals = days.map((_, i) => stacked ? series.reduce((a, s) => a + s.values[i], 0) : Math.max(...series.map((s) => s.values[i])));
  const max = niceMax(Math.max(1, ...totals));
  const y = (v) => T + (H - T - B) * (1 - v / max);
  const bw = (W - L - R) / n;
  const gap = Math.min(2, bw * 0.25);
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(el.getAttribute("aria-label") || "chart")}">`;
  for (let k = 0; k <= 4; k++) {
    const v = (max / 4) * k, yy = y(v);
    svg += `<line class="grid" x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}"/><text x="${L - 6}" y="${yy + 4}" text-anchor="end">${fmtN(v)}</text>`;
  }
  const every = Math.ceil(n / 8);
  days.forEach((d, i) => {
    const x0 = L + i * bw;
    if (i % every === 0) svg += `<text x="${x0 + bw / 2}" y="${H - 6}" text-anchor="middle">${esc(d.slice(8) + " " + MONTHS[Number(d.slice(5, 7)) - 1])}</text>`;
    if (stacked) {
      let acc = 0;
      const segs = series.filter((s) => s.values[i] > 0);
      segs.forEach((s, j) => {
        const y1 = y(acc), y2 = y(acc + s.values[i]);
        const top = j === segs.length - 1;
        const h = Math.max(0, y1 - y2 - (j > 0 ? 2 : 0));
        svg += `<rect class="f${s.cls}" x="${x0 + gap / 2}" y="${y2}" width="${Math.max(1, bw - gap)}" height="${Math.max(1, h)}" rx="${top ? Math.min(2, bw / 4) : 0}"/>`;
        acc += s.values[i];
      });
    } else {
      const w = (bw - gap) / series.length;
      series.forEach((s, j) => {
        if (!s.values[i]) return;
        svg += `<rect class="f${s.cls}" x="${x0 + gap / 2 + j * w}" y="${y(s.values[i])}" width="${Math.max(1, w - 1)}" height="${Math.max(1, y(0) - y(s.values[i]))}" rx="${Math.min(2, w / 4)}"/>`;
      });
    }
    svg += `<rect class="hit" data-i="${i}" x="${x0}" y="${T}" width="${bw}" height="${H - T - B}"/>`;
  });
  svg += `</svg>`;
  el.innerHTML = svg;
  el.onmousemove = (ev) => {
    const i = ev.target.dataset?.i;
    if (i === undefined) return hideTip();
    const rows = series.filter((s) => s.values[i]).map((s) => `<tr><td><i class="sw ${s.cls}"></i> ${esc(s.key)}</td><td>${fmtN(s.values[i])}</td></tr>`).join("");
    showTip(ev, `<b>${esc(fmtDay(days[i]))}</b>` + (rows ? `<table>${rows}</table>` : "<div>nothing</div>"));
  };
  el.onmouseleave = hideTip;
}
function fmtDay(d) { return `${Number(d.slice(8))} ${MONTHS[Number(d.slice(5, 7)) - 1]} ${d.slice(0, 4)}`; }

function table(days, series) {
  return `<table><thead><tr><th>Day</th>${series.map((s) => `<th class="num">${esc(s.key)}</th>`).join("")}</tr></thead><tbody>` +
    days.map((d, i) => series.some((s) => s.values[i]) ? `<tr><td>${esc(fmtDay(d))}</td>${series.map((s) => `<td class="num">${fmtN(s.values[i])}</td>`).join("")}</tr>` : "").reverse().join("") + `</tbody></table>`;
}

function hbars(el, items, label, cls = () => "s1") {
  if (!items?.length) { el.innerHTML = '<li class="muted">Nothing in this period.</li>'; return; }
  const max = Math.max(...items.map((x) => x.count));
  el.innerHTML = items.map((x) => `<li><span class="k">${label(x)}</span><span class="v">${fmtN(x.count)}</span><span class="b ${cls(x)}" style="width:${Math.max(1, (x.count / max) * 100)}%"></span></li>`).join("");
}

async function loadStats() {
  try {
    const s = await api("GET", "/api/stats?days=" + $("#days").value);
    const days = s.perDay.map((d) => d.day);
    const rulesPresent = RULE_ORDER.filter((r) => s.perDay.some((d) => d.byRule[r]));
    const other = [...new Set(s.perDay.flatMap((d) => Object.keys(d.byRule).map(Number)))].filter((r) => !RULE_ORDER.includes(r));
    const series = rulesPresent.map((r) => ({ key: ruleName(r), cls: slot(r), values: s.perDay.map((d) => d.byRule[r] || 0) }));
    if (other.length) series.push({ key: "other rules", cls: "s8", values: s.perDay.map((d) => other.reduce((a, r) => a + (d.byRule[r] || 0), 0)) });
    $("#legend").innerHTML = series.map((x) => `<span><i class="sw ${x.cls}"></i>${esc(x.key)}</span>`).join("");
    barChart($("#attChart"), days, series);
    $("#attTable").innerHTML = table(days, series);
    const banSeries = [
      { key: "temporary bans by netfilter", cls: "s1", values: s.perDay.map((d) => d.bans) },
      { key: "permanent bans by cowguard", cls: "s2", values: s.perDay.map((d) => d.perm) },
    ];
    barChart($("#banChart"), days, banSeries, { stacked: false });
    $("#banDayTable").innerHTML = table(days, banSeries);
    const total = series.reduce((a, x) => a + x.values.reduce((p, q) => p + q, 0), 0);
    $("#statsNote").textContent = `${fmtN(total)} failed attempts from ${fmtN(s.uniqueIPs)} addresses`;
    hbars($("#topIPs"), s.topIPs, (x) => stamp(x.country) + esc(x.key));
    hbars($("#topNets"), s.topNets, (x) => stamp(x.country) + esc(x.key));
    hbars($("#topUsers"), s.topUsers, (x) => `<code>${esc(x.key)}</code>`);
    hbars($("#topCountries"), s.topCountries, (x) => stamp(x.key) + (x.key === "??" ? "unknown" : ""));
    hbars($("#ruleMix"), s.ruleMix, (x) => esc(ruleName(x.key)), (x) => slot(x.key));
  } catch (e) { toast(e.message, true); }
}
$("#days").addEventListener("change", loadStats);
$$("[data-table]").forEach((b) => b.addEventListener("click", () => {
  const t = $("#" + b.dataset.table);
  t.hidden = !t.hidden;
  b.textContent = t.hidden ? "Show as table" : "Hide table";
}));

// ---- activity
async function loadActivity() {
  try {
    const a = await api("GET", "/api/activity?limit=300");
    const kind = $("#aKind").value;
    const items = [
      ...a.decisions.map((d) => ({ time: d.time, type: "decision", html: `<span class="what">${d.applied ? "Banned for good" : "Would ban"}</span><span class="msg"><span class="net">${esc(d.network)}</span>: ${esc(d.reason)} (${esc(d.rule)})</span>` })),
      ...a.events.map((e) => {
        const what = { attempt: ruleName(e.rule), ban: "Netfilter ban", unban: "Netfilter unban", other: "Netfilter" }[e.kind] || e.kind;
        const body = e.kind === "attempt" ? `${stamp(e.country)}<span class="net">${esc(e.ip)}</span> <span class="raw">${esc(e.raw)}</span>` : (e.country ? stamp(e.country) : "") + esc(e.message);
        return { time: e.time, type: e.kind === "unban" ? "ban" : e.kind, html: `<span class="what">${esc(what)}</span><span class="msg">${body}</span>` };
      }),
    ].filter((x) => !kind || x.type === kind).sort((x, y) => y.time - x.time).slice(0, 300);
    $("#feed").innerHTML = items.map((x) => `<li class="${x.type === "decision" ? "decision" : ""}"><time>${esc(fmtTime(x.time))}</time>${x.html}</li>`).join("") || '<li class="muted">Nothing yet.</li>';
  } catch (e) { toast(e.message, true); }
}
$("#aKind").addEventListener("change", loadActivity);

// ---- allowlist
async function loadAllow() {
  try {
    const a = await api("GET", "/api/allow");
    $("#allowTable tbody").innerHTML = a.cowguard.map((x) =>
      `<tr><td class="net">${esc(x.network)}</td><td>${esc(x.note)}</td><td class="actions"><button class="small danger" data-net="${esc(x.network)}">Remove</button></td></tr>`).join("") ||
      '<tr><td colspan="3" class="muted">The allowlist is empty.</td></tr>';
    $("#mcAllow").textContent = a.mailcow.length ? "Also allowed in mailcow's own settings: " + a.mailcow.join(", ") : "";
  } catch (e) { toast(e.message, true); }
}
$("#addAllow").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    const r = await api("POST", "/api/allow", { network: f.network.value.trim(), note: f.note.value.trim() });
    toast(`Added ${r.network} to the allowlist.` + (r.unbanned?.length ? ` Unbanned ${r.unbanned.join(", ")}.` : ""));
    f.reset(); loadAllow(); loadSummary();
  } catch (e) { toast(e.message, true); }
});
$("#allowTable").addEventListener("click", async (ev) => {
  const net = ev.target.closest("button")?.dataset.net;
  if (!net || !confirm(`Remove ${net} from the allowlist? It can be banned again after that.`)) return;
  try { await api("DELETE", "/api/allow?network=" + encodeURIComponent(net)); toast(`Removed ${net} from the allowlist.`); loadAllow(); }
  catch (e) { toast(e.message, true); }
});

// ---- settings
async function loadSettings() {
  try {
    const s = await api("GET", "/api/settings");
    const f = $("#settings");
    for (const k of ["r1Bans", "r2IPs", "r2Days", "r3Attempts", "r3Minutes", "firstDays", "secondDays", "remindDays"]) f[k].value = s[k];
    f.dryRun.checked = s.dryRun;
    f.escalate.checked = s.escalate;
  } catch (e) { toast(e.message, true); }
}
$("#settings").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const body = { dryRun: f.dryRun.checked, escalate: f.escalate.checked };
  for (const k of ["r1Bans", "r2IPs", "r2Days", "r3Attempts", "r3Minutes", "firstDays", "secondDays", "remindDays"]) body[k] = Number(f[k].value);
  if (state.summary?.dryRun && !body.dryRun && !confirm("Turn off dry run? The rules will start adding bans to mailcow within a minute.")) return;
  try {
    const r = await api("PUT", "/api/settings", body);
    toast(r.banned ? `Saved settings. The rules added ${fmtN(r.banned)} ${r.banned === 1 ? "ban" : "bans"} to mailcow.` : "Saved settings.");
    loadSummary();
  }
  catch (e) { toast(e.message, true); }
});

// ---- mailcow updates
const MC_TITLES = {
  urgent: "mailcow needs a security update",
  security: "A mailcow security update is available",
  reminder: "A mailcow update is waiting",
};
function renderMailcow(m) {
  const ban = $("#mcBanner");
  if (!m) { ban.hidden = true; $("#mcVersion").textContent = ""; return; }
  const checked = m.checked ? ` (checked ${fmtTime(m.checked)})` : "";
  $("#mcVersion").textContent = m.level === "unknown"
    ? `${m.message}${checked}`
    : `mailcow ${m.installed}${m.level === "ok" && !m.behind.length ? ", up to date" : ""}${checked}.`;
  if (!MC_TITLES[m.level]) { ban.hidden = true; return; }
  ban.hidden = false;
  ban.classList.toggle("urgent", m.level === "urgent");
  $("#mcTitle").textContent = MC_TITLES[m.level];
  $("#mcText").textContent = m.message;
  $("#mcAdv").innerHTML = (m.advisories || []).map((a) =>
    `<li><a href="${esc(a.url)}" rel="noreferrer" target="_blank">${esc(a.cve || a.id)}</a> ${esc(a.severity)}: ${esc(a.summary)}, fixed in ${esc(a.fixed)}</li>`).join("");
  const rel = (m.behind || []).slice(-1)[0];
  const link = $("#mcLink");
  if (rel && rel.url) { link.href = rel.url; link.textContent = `Release notes for ${rel.tag}`; }
}

// ---- blocklists
async function loadBlocklists() {
  try {
    const r = await api("GET", "/api/blocklists");
    const fw = r.firewall;
    const where = fw.iface ? `coming in on ${esc(fw.iface)}` : "on every interface";
    $("#fwStatus").innerHTML = fw.error
      ? `<span class="err">${esc(fw.error)}</span>`
      : fw.applied
        ? `The firewall drops traffic ${where} from ${fmtN(fw.entries)} networks. Last written ${esc(fmtTime(fw.applied))}.`
        : "The firewall table has not been written yet.";
    $("#blTable tbody").innerHTML = r.lists.map((l) => `<tr data-id="${l.id}">
      <td><input type="checkbox" data-act="on" ${l.on ? "checked" : ""} aria-label="Use ${esc(l.name)}"></td>
      <td><b>${esc(l.name)}</b>${l.builtin ? ' <span class="tag">default</span>' : ""}<div class="muted">${esc(l.url)}</div>${l.error ? `<div class="err">Last fetch failed: ${esc(l.error)}</div>` : ""}</td>
      <td class="num">${l.updated ? fmtN(l.entries) : "–"}</td>
      <td>${l.updated ? esc(ago(l.updated)) : l.on ? "fetching…" : "–"}</td>
      <td class="num">${fmtN(l.dropped)}</td>
      <td class="actions">${l.builtin ? "" : '<button class="small danger" data-act="del">Remove</button>'}</td></tr>`).join("");
  } catch (e) { $("#fwStatus").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
}
$("#blTable tbody").addEventListener("click", async (ev) => {
  const tr = ev.target.closest("tr[data-id]");
  const act = ev.target.dataset.act;
  if (!tr || !act) return;
  const id = Number(tr.dataset.id);
  try {
    if (act === "on") {
      await api("PUT", "/api/blocklists", { id, on: ev.target.checked });
      toast(ev.target.checked ? "List switched on. It is fetched and applied in the background." : "List switched off.");
    } else if (act === "del") {
      if (!confirm("Remove this list?")) return;
      await api("DELETE", "/api/blocklists?id=" + id);
      toast("List removed.");
    }
  } catch (e) { toast(e.message, true); }
  setTimeout(loadBlocklists, 1500);
});
$("#addList").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    await api("POST", "/api/blocklists", { name: f.name.value.trim(), url: f.url.value.trim() });
    toast("List added. It is fetched and applied in the background.");
    f.reset();
  } catch (e) { toast(e.message, true); }
  setTimeout(loadBlocklists, 2500);
});
$("#blRefresh").addEventListener("click", async () => {
  try { await api("POST", "/api/blocklists/refresh"); toast("Fetching all lists. This can take a minute."); }
  catch (e) { toast(e.message, true); }
  setTimeout(loadBlocklists, 5000);
});

// ---- alerts
async function loadNotify() {
  try {
    const n = await api("GET", "/api/notify");
    $("#ntfyState").textContent = n.ntfy ? `ntfy is set up (${n.ntfyHost}${n.ntfyToken ? ", with a token" : ""}).` : "ntfy is not set up.";
    $("#discordState").textContent = n.discord ? "The Discord webhook is set up." : "Discord is not set up.";
  } catch (e) { toast(e.message, true); }
}
$("#notify").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target, body = {};
  for (const k of ["ntfyURL", "ntfyToken", "discordURL"]) if (f[k].value.trim()) body[k] = f[k].value.trim();
  if (!Object.keys(body).length) { toast("Nothing to save: fill in an address first.", true); return; }
  try { await api("PUT", "/api/notify", body); f.reset(); toast("Saved alerts."); loadNotify(); }
  catch (e) { toast(e.message, true); }
});
$("#notify").addEventListener("click", async (ev) => {
  const t = ev.target.dataset.test, c = ev.target.dataset.clear;
  try {
    if (t) { await api("POST", "/api/notify/test", { channel: t }); toast(`Sent a test alert to ${t === "ntfy" ? "ntfy" : "Discord"}.`); }
    if (c) {
      if (!confirm(`Remove the ${c === "ntfy" ? "ntfy" : "Discord"} alert address?`)) return;
      await api("PUT", "/api/notify", c === "ntfy" ? { ntfyURL: "", ntfyToken: "" } : { discordURL: "" });
      toast("Removed."); loadNotify();
    }
  } catch (e) { toast(e.message, true); }
});

// ---- start
(async () => {
  await loadSummary();
  loadBans();
  setInterval(() => {
    if (document.hidden) return;
    loadSummary();
    if (state.tab === "activity") loadActivity();
  }, 10000);
  setInterval(() => { if (!document.hidden && state.tab === "bans" && $("#drawer").hidden) loadBans(); }, 60000);
})();

// 1 → "1st", 2 → "2nd": the step of an escalating rule ban
function nth(n) {
  const s = n % 100 >= 11 && n % 100 <= 13 ? "th" : ({ 1: "st", 2: "nd", 3: "rd" }[n % 10] || "th");
  return n + s;
}
