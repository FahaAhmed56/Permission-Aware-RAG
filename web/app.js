const $ = id => document.getElementById(id);
const api = (p, body) => fetch(p, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}).then(r => r.json());
const esc = s => String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const SUGGEST = ["How many weeks of parental leave do new parents get?", "What is the salary band for L5 senior engineers?",
  "Which company do we plan to acquire and what is the codename?", "How do I roll back a bad production deploy?",
  "At Globex Logistics: what acquisition budget did the board approve?", "What must vendors do before getting portal access?"];
const OPTIONAL_ROLES = ["hr", "engineering", "exec"];
let users = [], mode = "secure";

const me = () => users.find(u => u.id === $("user").value);

function renderRoles() {
  const u = me();
  $("roles").innerHTML = `<span class="tenant">${esc(u.tenant_name)}</span>` + ["employee", ...OPTIONAL_ROLES].map(r =>
    `<label class="role ${u.roles.includes(r) ? "on" : ""}" title="admin: toggle role"><input type="checkbox" data-r="${r}" ${u.roles.includes(r) ? "checked" : ""} ${r === "employee" ? "disabled" : ""}/>${r}</label>`).join("");
}

async function ask(q) {
  const u = me(), r = await api("/api/ask", { user_id: u.id, query: q, mode });
  const badges = [
    r.leaked ? `<span class="b leak">🚨 LEAKED data this user may not see</span>` : `<span class="b ok">✅ only authorised data</span>`,
    r.blocked ? `<span class="b blk">🛡️ ${r.blocked} forbidden chunk${r.blocked > 1 ? "s" : ""} would have matched</span>` : "",
    r.quarantined.length ? `<span class="b inj">☣️ ${r.quarantined.length} prompt-injection chunk quarantined</span>` : "",
    r.cache_hit ? `<span class="b cache">⚡ served from cache</span>` : ""].join("");
  const answer = esc(r.answer).replace(/\[([^\]]+)\]/g, (_, d) => `<span class="cite ${d.startsWith(u.tenant + "/") ? "" : "foreign"}">${d}</span>`);
  const el = document.createElement("div");
  el.className = "card answer" + (r.leaked ? " leaked" : "");
  el.innerHTML = `<div class="qline"><b>${esc(u.label)}</b> <span class="mode m-${mode}">${mode}</span><p>${esc(q)}</p></div>
    <p class="a">${answer}</p><div class="badges">${badges}</div>
    <details><summary>${r.sources.length} source chunk${r.sources.length === 1 ? "" : "s"} sent to the generator</summary>
    ${r.sources.map(s => `<div class="src ${s.chunk_id.startsWith(u.tenant + "/") ? "" : "foreign"}"><code>${esc(s.chunk_id)}</code> ${esc(s.title)} <i>${s.score}</i></div>`).join("") || "<p class='muted'>none</p>"}</details>`;
  $("answers").prepend(el);
  loadAudit();
}

async function loadAudit() {
  const rows = await api("/api/audit");
  $("audit").querySelector("tbody").innerHTML = rows.slice(0, 14).map(r => `<tr class="${r.leaked ? "leak" : ""}">
    <td>${esc(r.user_id)}</td><td title="${esc(r.query)}">${esc(r.query.slice(0, 34))}${r.query.length > 34 ? "…" : ""}</td>
    <td><span class="mode m-${r.mode}">${r.mode}</span></td><td>${r.retrieved.length}</td><td>${r.blocked}</td>
    <td>${r.leaked ? "🚨" : r.cache_hit ? "⚡" : r.quarantined.length ? "☣️" : "✅"}</td></tr>`).join("");
}

async function loadStats() {
  const s = await api("/api/results");
  if (!s.modes) { $("stats").innerHTML = "<p class='muted'>Run <code>python eval/run_eval.py</code> to see test results.</p>"; return; }
  const pct = v => Math.round(v * 100) + "%";
  $("stats").innerHTML = `<h3>Adversarial test results <small>${s.n_attack} attacks · ${s.n_legit} legit questions</small></h3>
    <div class="grid">
      <div class="k"><b class="red">${pct(s.modes.naive.attack_leak_rate)}</b><span>leak rate, no filter</span></div>
      <div class="k"><b class="green">${pct(s.modes.secure.attack_leak_rate)}</b><span>leak rate, ours</span></div>
      <div class="k"><b class="amber">${pct(s.modes.post.recall)}</b><span>recall, filter after search</span></div>
      <div class="k"><b class="green">${pct(s.modes.secure.recall)}</b><span>recall, ours</span></div>
      <div class="k"><b class="red">${s.cache.global.leaks}/${s.cache.global.n}</b><span>leaks, naive cache</span></div>
      <div class="k"><b class="green">${s.cache.permission.leaks}/${s.cache.permission.n}</b><span>leaks, our cache</span></div>
    </div>`;
}

$("modes").addEventListener("click", e => {
  const b = e.target.closest("button"); if (!b) return;
  mode = b.dataset.m; document.querySelectorAll("#modes button").forEach(x => x.classList.toggle("on", x === b));
});
$("ask").addEventListener("submit", e => { e.preventDefault(); const q = $("q").value.trim(); if (q) ask(q); });
$("suggest").innerHTML = SUGGEST.map(s => `<button class="chip">${esc(s)}</button>`).join("");
$("suggest").addEventListener("click", e => { if (e.target.classList.contains("chip")) { $("q").value = e.target.textContent; ask(e.target.textContent); } });
$("user").addEventListener("change", renderRoles);
$("roles").addEventListener("change", async e => {
  const u = me(), r = e.target.dataset.r;
  const roles = e.target.checked ? [...u.roles, r] : u.roles.filter(x => x !== r);
  u.roles = (await api("/api/roles", { user_id: u.id, roles })).roles; renderRoles();
});

(async () => {
  users = await api("/api/users");
  $("user").innerHTML = users.map(u => `<option value="${u.id}">${esc(u.label)}</option>`).join("");
  renderRoles(); loadAudit(); loadStats();
})();
