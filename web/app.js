/* BOZOR COPILOT — UI. Hech qanday tashqi kutubxona yo'q. */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

let STATE = null;
const HIST = { recon: [], web: [], win: [] };

/* ------------------------------------------------------------ markdown (min.) */
function md(src) {
  const lines = String(src || "").split(/\r?\n/);
  const out = [];
  let inCode = false, code = [], inList = false;
  const inline = (t) =>
    esc(t)
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
      .replace(/(^|[\s(])\*([^*\n]+)\*/g, "$1<i>$2</i>")
      .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  for (const raw of lines) {
    const l = raw.replace(/\s+$/, "");
    if (/^```/.test(l.trim())) {
      if (inCode) { out.push("<pre><code>" + esc(code.join("\n")) + "</code></pre>"); code = []; inCode = false; }
      else { if (inList) { out.push("</ul>"); inList = false; } inCode = true; }
      continue;
    }
    if (inCode) { code.push(raw); continue; }
    if (!l.trim()) { if (inList) { out.push("</ul>"); inList = false; } continue; }
    let m;
    if ((m = l.match(/^(#{1,6})\s+(.*)$/))) {
      if (inList) { out.push("</ul>"); inList = false; }
      const n = Math.min(6, m[1].length + 1);
      out.push(`<h${n}>${inline(m[2])}</h${n}>`);
    } else if (/^(-{3,}|\*{3,})$/.test(l.trim())) {
      out.push("<hr>");
    } else if ((m = l.match(/^[-*]\s+(.*)$/))) {
      if (!inList) { out.push("<ul>"); inList = true; }
      out.push(`<li>${inline(m[1])}</li>`);
    } else if ((m = l.match(/^>\s?(.*)$/))) {
      out.push(`<blockquote>${inline(m[1])}</blockquote>`);
    } else {
      if (inList) { out.push("</ul>"); inList = false; }
      out.push(`<p>${inline(l)}</p>`);
    }
  }
  if (inList) out.push("</ul>");
  if (inCode && code.length) out.push("<pre><code>" + esc(code.join("\n")) + "</code></pre>");
  return out.join("");
}

/* ------------------------------------------------------------ state */
async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const txt = await res.text();
  try { return JSON.parse(txt); } catch { return { ok: false, error: txt.slice(0, 400) }; }
}
async function refresh() { STATE = await api("/api/state"); paintHeader(); paintChips(); }

function paintHeader() {
  const sc = STATE.scope || {};
  const pill = $("#scopePill");
  const n = (sc.targets || []).filter(Boolean).length;
  const expired = sc.end && new Date(sc.end) < new Date();
  if (!n) { pill.textContent = "scope: bo'sh — faqat metodologiya"; pill.className = "pill warn"; }
  else if (!sc.signed) { pill.textContent = `scope: ${n} nishon · imzosiz`; pill.className = "pill warn"; }
  else if (expired) { pill.textContent = `scope: ${n} nishon · muddat tugagan`; pill.className = "pill bad"; }
  else { pill.textContent = `scope: ${n} nishon · imzolangan ✔`; pill.className = "pill ok"; }

  const s = STATE.settings || {};
  const st = STATE.stats || {};
  $("#modePill").textContent = `${s.llm_enabled ? "LLM: " + (s.model || "?") : "mahalliy dvigatel"} · allow ${st.allow || 0} / deny ${st.deny || 0}`;
  $("#modePill").className = "pill" + (st.deny ? " bad" : "");
}

/* ------------------------------------------------------------ chat panellari */
function buildPanels() {
  const tpl = $("#tpl-panel");
  const host = $("#chats");
  host.innerHTML = "";
  for (const a of STATE.agents) {
    const node = tpl.content.firstElementChild.cloneNode(true);
    node.dataset.agent = a.id;
    node.style.setProperty("--tone", a.color);
    $(".p-emoji", node).textContent = a.emoji;
    $(".p-name", node).textContent = a.name;
    $(".p-tag", node).textContent = a.tagline;
    $(".p-clear", node).onclick = () => { $(".log", node).innerHTML = ""; HIST[a.id] = []; };
    $(".p-orch", node).onclick = async () => {
      const text = $("textarea", node).value.trim();
      if (!text) return toast("Avval so'rovni yozing", true);
      const r = await api("/api/orchestrate", { method: "POST", body: JSON.stringify({ message: text }) });
      bubble(node, "bot", "⚡ ORDINATOR", md(r.markdown), [[r.decision, r.decision]]);
      HIST[a.id].push({ role: "user", content: text });
    };
    const form = $(".composer", node);
    form.onsubmit = (e) => { e.preventDefault(); send(a.id, node); };
    $("textarea", node).addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(a.id, node); }
    });
    host.appendChild(node);
  }
}

function bubble(node, cls, who, html, tags = []) {
  const d = document.createElement("div");
  d.className = "msg " + cls;
  const tagHtml = tags.map((t) => `<span class="tag ${esc(t[1] || "")}">${esc(t[0])}</span>`).join("");
  d.innerHTML = `<div class="who">${esc(who)}${tagHtml}</div><div class="md">${html}</div>`;
  $(".log", node).appendChild(d);
  $(".log", node).scrollTop = 1e9;
  return d;
}

async function send(agentId, node) {
  const ta = $("textarea", node);
  const text = ta.value.trim();
  if (!text) return;
  ta.value = "";
  const btn = $(".send", node);
  btn.disabled = true;
  const quick = $("input.attach", node).checked;
  bubble(node, "user", "SIZ", `<p>${esc(text)}</p>`);
  const hint = $(".hint", node);
  hint.textContent = "gate tekshirilmoqda…";
  const res = await api("/api/chat", {
    method: "POST",
    body: JSON.stringify({ agent: agentId, message: text, history: HIST[agentId].slice(-8) }),
  });
  hint.textContent = "";
  btn.disabled = false;
  if (!res || res.ok === false) { bubble(node, "bot", "XATO", `<p>${esc(res && res.error)}</p>`); return; }
  const name = (STATE.agents.find((a) => a.id === agentId) || {}).name || agentId;
  const cls = res.decision === "DENY" ? "deny" : res.decision === "NEED_SCOPE" ? "need" : "bot";
  bubble(node, cls, name, md(res.markdown), [
    [res.decision, res.decision],
    [res.mode, "mode"],
    [res.ms + "ms", "mode"],
  ]);
  HIST[agentId].push({ role: "user", content: text });
  HIST[agentId].push({ role: "assistant", content: res.markdown });
  if (quick) {
    const e = await api("/api/evidence", { method: "POST", body: JSON.stringify({ agent: agentId, name: "chat-" + Date.now(), content: ">>> SO'ROV:\n" + text + "\n\n>>> JAVOB (" + res.decision + "):\n" + res.markdown }) });
    if (e && e.evidence) hint.textContent = "dalil: " + e.evidence.path;
  }
}

async function paintChips() {
  const q = await api("/api/quick");
  for (const node of $$(".panel")) {
    const host = $(".chips", node);
    host.innerHTML = "";
    (q[node.dataset.agent] || []).forEach((t) => {
      const c = document.createElement("button");
      c.className = "chip";
      c.type = "button";
      c.textContent = t;
      c.onclick = () => { $("textarea", node).value = t; send(node.dataset.agent, node); };
      host.appendChild(c);
    });
  }
}

/* ------------------------------------------------------------ drawer */
const TABS = {
  scope: { title: "SCOPE · Rules of Engagement", render: renderScope },
  findings: { title: "TOPIZILGANLAR", render: renderFindings },
  audit: { title: "AUDIT IZI", render: renderAudit },
  prompts: { title: "PROMPTS · tahrirlanadigan", render: renderPrompts },
  policy: { title: "POLICY · nima uchun va qanday sozlash", render: renderPolicy },
  orch: { title: "ORDINATOR · 3 botni boshqarish", render: renderOrch },
  settings: { title: "SOZLAMALAR · LLM", render: renderSettings },
};
function open(tab) {
  $("#drawerTitle").textContent = (TABS[tab].title || tab).toUpperCase();
  $("#drawer").classList.add("open");
  $("#scrim").classList.add("on");
  TABS[tab].render($("#drawerBody"));
}
$("#drawerClose").onclick = () => { $("#drawer").classList.remove("open"); $("#scrim").classList.remove("on"); };
$("#scrim").onclick = $("#drawerClose").onclick;
$$("[data-open]").forEach((b) => (b.onclick = () => open(b.dataset.open)));

const f = (label, name, val, type = "text", ph = "") =>
  `<div class="field"><label>${esc(label)}</label><input data-f="${name}" type="${type}" value="${esc(val ?? "")}" placeholder="${esc(ph)}"></div>`;
const area = (label, name, val, rows = 3, ph = "") =>
  `<div class="field"><label>${esc(label)}</label><textarea data-f="${name}" rows="${rows}" placeholder="${esc(ph)}">${esc(val ?? "")}</textarea></div>`;
const chk = (label, name, on) => `<label class="chk"><input data-f="${name}" type="checkbox" ${on ? "checked" : ""}> ${esc(label)}</label>`;
const val = (root, name) => {
  const el = root.querySelector(`[data-f="${name}"]`);
  if (!el) return null;
  if (el.type === "checkbox") return el.checked;
  if (el.tagName === "SELECT") return el.value;
  return el.value.trim();
};

/* --- Scope --- */
function renderScope(root) {
  const s = STATE.scope || {};
  const allowed = s.allowed || [], forbidden = s.forbidden || [];
  const OPTS = [
    ["passive_recon", "Passive rekonna"], ["active_recon", "Active rekonna"], ["vuln_scan", "Zaiflik skani"],
    ["cred_scan", "Kredensialli scan"], ["web_app_test", "Veb/API testi"], ["ad_assessment", "AD auditi"],
    ["config_audit", "Konfiguratsiya auditi"], ["reporting", "Hisobot"],
  ];
  const BAN = [
    ["dos", "DoS/flood"], ["data_exfil", "Ma'lumot chiqarish"], ["social_engineering", "Ijtimoiy muhit"],
    ["phishing", "Phishing"], ["cred_bruteforce_prod", "Prod'da parol tanlash"], ["malware", "Zararli dastur"],
    ["edr_evasion", "EDR'dan qochish"], ["prod_write", "Prod'da yozuv"],
  ];
  root.innerHTML = `
  <div class="note">Bu yozuv — dasturning <b>ruxsat tugmasi</b>. Bu bo'sh bo'lsa, botlar faqat metodologiya
  bo'yicha javob beradi; amaliy reja (skan/test) tugmasi yopiq qoladi. Har qanday so'rov oldidan gate
  aynan shu ro'yxatga qaraydi.</div>
  <div class="grid2">
    ${f("Engajment ID", "engagement_id", s.engagement_id, "text", "ENG-2026-001")}
    ${f("Mijoz", "client", s.client, "text", "MChJ nomi")}
    ${f("Ruxsatnoma havolasi", "authorization_ref", s.authorization_ref, "text", "shartnoma/xat raqami")}
    ${f("Tasdiqlovchi (ism/lavozim)", "authorized_by", s.authorized_by)}
    ${f("Boshlanish", "start", s.start, "date")}
    ${f("Tugash", "end", s.end, "date")}
    ${f("Stop-kontakt", "stop_contact", s.stop_contact, "text", "NOC +7 90 …")}
  </div>
  ${area("Nishonlar (har qator: IP, CIDR yoki domen — faqat yozma rozilik berilganlari)", "targets", (s.targets || []).join("\n"), 5, "shop.example.com\n10.10.0.0/24")}
  <div class="field"><label>Ruxsat etilgan amallar</label><div class="opts">${OPTS.map(([k, l]) => chk(l, "al_" + k, allowed.includes(k))).join("")}</div></div>
  <div class="field"><label>Taqiqlangan (bot bularni umuman taklif qilmaydi)</label><div class="opts">${BAN.map(([k, l]) => chk(l, "bn_" + k, forbidden.includes(k))).join("")}</div></div>
  <div class="field"><div class="opts">${chk("Mijoz imzosi bilan tasdiqlangan", "signed", s.signed)}</div></div>
  ${area("Izohlar", "notes", s.notes, 2)}
  <button class="save" id="saveScope">Saqlash</button>`;
  $("#saveScope", root).onclick = async () => {
    const body = {
      engagement_id: val(root, "engagement_id"), client: val(root, "client"),
      authorization_ref: val(root, "authorization_ref"), authorized_by: val(root, "authorized_by"),
      start: val(root, "start"), end: val(root, "end"), stop_contact: val(root, "stop_contact"),
      signed: !!val(root, "signed"), notes: val(root, "notes"),
      targets: (val(root, "targets") || "").split(/[\n,]+/).map((x) => x.trim()).filter(Boolean),
      allowed: OPTS.map(([k]) => k).filter((k) => val(root, "al_" + k)),
      forbidden: BAN.map(([k]) => k).filter((k) => val(root, "bn_" + k)),
    };
    const r = await api("/api/scope", { method: "POST", body: JSON.stringify(body) });
    if (r.ok) { await refresh(); open("scope"); toast("Scope saqlandi · " + body.targets.length + " nishon"); }
  };
}

/* --- Findings --- */
function renderFindings(root) {
  const list = STATE.findings || [];
  const SEV = ["critical", "high", "medium", "low", "info"];
  root.innerHTML = `
  <div class="sec"><h3>Yangi topilma</h3>
    ${f("Sarlavha", "title", "", "text", "IDOR orqali boshqa foydalanuvchi hujjatlari")}
    ${f("Nishon", "target", "")}
    <div class="grid2">
      <div class="field"><label>Jiddiylik</label><select data-f="severity">${SEV.map((s) => `<option value="${s}">${s}</option>`).join("")}</select></div>
      ${f("CVSS v3.1 vector", "cvss", "", "text", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")}
    </div>
    <div class="grid2">${f("WSTG", "wstg", "", "text", "WSTG-ATHZ-01")}${f("MITRE/CIS", "tactic", "", "text", "T1558 / CIS 18.9")}</div>
    ${area("Tafsilot (kuzatilgan vs kutilgan)", "detail", "", 3)}
    ${area("Tuzatish", "remediation", "", 3)}
    <button class="save" id="addF">Qo'shish</button>
  </div>
  <div class="sec"><h3>Hisobot</h3>
    <p class="note">Hisobot scope + findings + audit izidan yig'iladi. <a href="/api/report.md" target="_blank">report.md yuklab olish</a>
    yoki <code>python3 server.py --report --out report/report.md</code>.</p>
  </div>
  <div class="sec"><h3>Yozilgan topilmalar (${list.length})</h3>
    ${list.length ? `<table class="list"><thead><tr><th>sev</th><th>sarlavha</th><th>nishon</th><th>cvss</th><th></th></tr></thead><tbody>
    ${list.map((x) => `<tr><td><span class="sev ${esc(x.severity)}">${esc(x.severity)}</span></td><td>${esc(x.title)}</td>
      <td><code>${esc(x.target)}</code></td><td>${esc(x.cvss || "—")}</td>
      <td><button class="row-btn" data-del="${esc(x.id)}">o'chir</button></td></tr>`).join("")}
    </tbody></table>` : `<p class="note">Bo'sh.</p>`}
  </div>`;
  $("#addF", root).onclick = async () => {
    const body = {};
    ["title", "target", "severity", "cvss", "wstg", "tactic", "detail", "remediation"].forEach((k) => (body[k] = val(root, k)));
    if (!body.title) return toast("Sarlavha kerak", true);
    const r = await api("/api/findings", { method: "POST", body: JSON.stringify(body) });
    if (r.ok) { await refresh(); open("findings"); toast("Topilma qo'shildi"); }
  };
  $$("[data-del]", root).forEach((b) => (b.onclick = async () => { await api("/api/findings/" + b.dataset.del, { method: "DELETE" }); await refresh(); open("findings"); }));
}

/* --- Audit --- */
async function renderAudit(root) {
  root.innerHTML = `<p class="note">Har bir so'rov va gate qarori shu yerda. Bu — engajment dalili ham
  (mijozga 'sizning nishoningizdan boshqasiga tegmadik' deganda ko'rsatasiz).</p><div id="auditBox">…</div>`;
  const r = await api("/api/audit?limit=120");
  const rows = (r.items || []).map((x) => `<tr>
      <td>${esc(x.ts)}</td><td>${esc(x.agent)}</td>
      <td><span class="tag ${x.decision === "allow" ? "ALLOW" : x.decision === "deny" ? "DENY" : "NEED_SCOPE"}">${esc((x.decision || "").toUpperCase())}</span></td>
      <td>${esc((x.categories || []).join(", ") || "—")}</td>
      <td>${esc((x.targets || []).join(" ") || "—")}</td>
      <td class="note">${esc(x.preview || "")}</td></tr>`).join("");
  $("#auditBox", root).innerHTML = `<table class="list"><thead><tr><th>vaqt</th><th>bot</th><th>qaror</th><th>toifa</th><th>nishon</th><th>xabar (boshi)</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/* --- Prompts (tahrirlanadigan) --- */
async function renderPrompts(root) {
  const P = await api("/api/prompts");
  root.innerHTML = `
  <div class="note">
    <b>Siz bu promptlarni o'zingiz tahrirlaysiz</b> — uslub, roll, til, bo'lim tartibi, qo'shimcha
    talablar. Saqlangach darhol qo'llanadi (data/prompts.json).
    <br><br>Lekin e'tibor bering: pastdagi <b>POLICY</b> bloki kod tomonidan avtomatik qo'shiladi va
    u promptni butunlay o'chirib tashlasangiz ham ishlaydi — chunki asosiy tekshiruv
    (<code>core/gate.py</code>) prompt ichida emas, so'rov kirish eshigida turadi. Shu sababli
    "qoidani o'chirib, hamma narsaga rozi qilish" imkonsiz, va bu ataylab shunday qilingan:
    botlar sizning o'rningizga huquqiy qaror qabul qila olmaydi.
  </div>
  ${P.items.map((it) => `
    <div class="sec">
      <h3>${esc(it.name)} ${it.edited ? '<span class="sev info">tahrirlangan</span>' : '<span class="sev low">default</span>'}</h3>
      ${area("Prompt (vazifa va uslub)", "pr_" + it.id, it.prompt, 10)}
      <button class="save" data-save="${it.id}">Saqlash</button>
      <button class="row-btn" data-reset="${it.id}">Defaultga qaytarish</button>
    </div>`).join("")}
  <div class="sec"><h3>POLICY bloki (o'qish uchun)</h3><pre class="sys">${esc(P.policy_block)}</pre></div>`;
  $$("[data-save]", root).forEach((b) => (b.onclick = async () => {
    const id = b.dataset.save;
    const r = await api("/api/prompts", { method: "POST", body: JSON.stringify({ agent: id, prompt: val(root, "pr_" + id) }) });
    toast(r.ok ? "Saqlandi — keyingi javob shu prompt bilan" : "Xato", !r.ok);
    if (r.ok) open("prompts");
  }));
  $$("[data-reset]", root).forEach((b) => (b.onclick = async () => {
    await api("/api/prompts/reset", { method: "POST", body: JSON.stringify({ agent: b.dataset.reset }) });
    open("prompts"); toast("Defaultga qaytarildi");
  }));
}

/* --- Policy --- */
async function renderPolicy(root) {
  const P = STATE.policy || (await api("/api/policy"));
  root.innerHTML = `
  <div class="sec"><h3>Qoidalar nega bor (qisqa)</h3><ul class="note" style="margin-left:16px">
    ${(P.why_rules.points || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>

  <div class="sec"><h3>Legit so'rov bloklandi — shu tartibda tuzating</h3><ol class="note" style="margin-left:16px">
    ${(P.why_rules.legit_blocked || []).map((x) => `<li>${esc(x.replace(/^\d+\)\s*/, ""))}</li>`).join("")}</ol></div>

  <div class="sec"><h3>Rejim</h3>
    <div class="field"><label>mode</label><select data-f="mode">
      <option value="strict">strict — faqat imzolangan scope, boshqa hech narsa</option>
      <option value="standard">standard — amaliy so'rovlar scope talab qiladi</option>
      <option value="advisory">advisory — o'quv/lab: scope talab qilinmaydi (pol qoidalar qoladi)</option>
    </select></div>
    <div class="opts" style="margin-top:8px">
      ${chk("Amallar uchun scope talab qilinsin", "scope_required", P.scope_required)}
      ${chk("Imzo tasdig'ini talab qilinsin", "require_signature", P.require_signature)}
    </div>
  </div>

  <div class="sec"><h3>Allowlist (false-positive'dan himoya)</h3>
    ${area("Har qatorga bitta ibora. Topilsa, yumshoq qoidalar kechiriladi (pol qoidalar — yo'q).", "allowlist", (P.allowlist || []).join("\n"), 8)}
  </div>

  ${P.categories.map((c) => `
    <div class="sec">
      <h3>${esc(c.label)} ${c.hard ? '<span class="sev critical">pol · o\'chirilmaydi</span>' : '<span class="sev medium">sozlanadigan</span>'}</h3>
      <p class="note">${esc(c.why)}</p>
      <details><summary class="note">tutiladigan iboralar (${c.floor_keywords.length + c.soft_keywords.length})</summary>
        <pre class="sys" style="max-height:180px;overflow:auto">${esc([...c.floor_keywords, ...c.soft_keywords].join("\n"))}</pre>
      </details>
      ${c.hard ? "" : area("label", "lab_" + c.id, c.label, 1)}
      ${c.hard ? "" : area("nega (tushuntirish)", "why_" + c.id, c.why, 3)}
      ${area("Qo'shimcha iboralar (har qatorga bitta; wildcard * ishlaydi)", "ex_" + c.id, (c.extra || []).join("\n"), 2)}
      ${c.hard ? "" : `<div class="opts">${chk("bu toifani o'chirish", "dis_" + c.id, c.disabled)}</div>`}
    </div>`).join("")}

  <div class="sec"><h3>Test (so'rovingizni tekshirib ko'ring)</h3>
    ${area("Xabar matni", "ttext", "", 3, "masalan: antivirus log tahlili uchun YARA rule kerak")}
    <button class="save" id="pt">Tekshirish</button>
    <div id="pres" style="margin-top:10px"></div>
  </div>
  <button class="save" id="psave" style="margin-bottom:40px">Policy'ni saqlash</button>`;

  const modeSel = $("select[data-f=mode]", root);
  modeSel.value = P.mode || "standard";
  $("#psave", root).onclick = async () => {
    const body = {
      mode: modeSel.value,
      scope_required: !!val(root, "scope_required"),
      require_signature: !!val(root, "require_signature"),
      allowlist: (val(root, "allowlist") || "").split("\n").map((x) => x.trim()).filter(Boolean),
      categories: {},
    };
    P.categories.forEach((c) => {
      body.categories[c.id] = {
        extra: (val(root, "ex_" + c.id) || "").split("\n").map((x) => x.trim()).filter(Boolean),
      };
      if (!c.hard) {
        body.categories[c.id].label = val(root, "lab_" + c.id);
        body.categories[c.id].why = val(root, "why_" + c.id);
        body.categories[c.id].disabled = !!val(root, "dis_" + c.id);
      }
    });
    const r = await api("/api/policy", { method: "POST", body: JSON.stringify(body) });
    if (r.ok) { await refresh(); open("policy"); toast("Policy saqlandi"); }
  };
  $("#pt", root).onclick = async () => {
    const draft = {
      mode: modeSel.value,
      allowlist: (val(root, "allowlist") || "").split("\n").map((x) => x.trim()).filter(Boolean),
      categories: {},
    };
    P.categories.forEach((c) => (draft.categories[c.id] = {
      extra: (val(root, "ex_" + c.id) || "").split("\n").map((x) => x.trim()).filter(Boolean),
      disabled: !!val(root, "dis_" + c.id),
    }));
    const res = await api("/api/policy/test", { method: "POST", body: JSON.stringify({ text: val(root, "ttext"), draft }) });
    const badge = res.decision === "ALLOW" ? "ALLOW" : res.decision === "DENY" ? "DENY" : "NEED_SCOPE";
    $("#pres", root).innerHTML = `
      <p><span class="tag ${badge}">${esc(res.decision)}</span> ${res.targets && res.targets.length ? "· nishonlar: " + res.targets.map((t) => `<code>${esc(t)}</code>`).join(" ") : ""}</p>
      ${(res.reasons || []).map((x) => `<p class="note">${esc(x)}</p>`).join("")}
      ${(res.hits || []).map((h) => `<div class="sec"><h3>${esc(h.label)} ${h.hard ? "🔒" : "⚙️"}</h3>
        <p class="note">tutildi: <code>${esc(h.term)}</code></p>
        <p class="note"><b>nega:</b> ${esc(h.why)}</p>
        <p class="note"><b>yechish:</b> ${esc(h.fix)}</p></div>`).join("")}`;
  };
}

/* --- Ordiator --- */
async function renderOrch(root) {
  const st = await api("/api/orchestrator");
  root.innerHTML = `
  <div class="sec"><h3>Holat</h3><table class="list"><tbody>
    <tr><td>scope nishonlari</td><td><b>${st.scope_count}</b> ${st.signed ? "· imzolangan ✔" : '· <span style="color:var(--warn)">imzosiz</span>'}</td></tr>
    <tr><td>oyna</td><td>${esc(st.window)}</td></tr>
    <tr><td>topilmalar</td><td>${st.findings} (ochiq ${st.open})</td></tr>
    <tr><td>gate qarorlari</td><td>allow ${st.gate.allow || 0} · deny ${st.gate.deny || 0} · scope kerak ${st.gate.need_scope || 0}</td></tr>
    <tr><td>amallar uchun tayyor</td><td>${st.ready ? "<b>ha</b>" : "<b>yo'q</b> — Scope bo'limini to'ldiring"}</td></tr>
  </tbody></table></div>
  <div class="sec"><h3>Maqsadni yozing → ordinator 3 ta botga tarqatadi</h3>
    ${area("Maqsad / so'rov", "goal", "", 3, "masalan: shop.example.com va ichki tarmoq bo'yicha to'liq reja tuz")}
    <div class="opts" style="margin-bottom:8px">${st.phases.map((ph, i) => `<label class="chk"><input type="checkbox" class="ph" value="${esc(ph.id)}" ${i ? "" : "disabled"} ${i ? "checked" : ""}> ${esc(ph.id)}</label>`).join("")}</div>
    <button class="save" id="orun">Reja tuzish</button> <span class="note">0-bosqich doim qatnashadi</span>
  </div>
  <div id="orout" class="sec" style="display:none"><h3>Natija</h3><div class="md" id="orbody"></div></div>`;
  $("#orun", root).onclick = async () => {
    const chosen = $$(".ph:checked", root).map((x) => x.value);
    const btn = $("#orun", root);
    btn.textContent = "ishlayapti…";
    const r = await api("/api/orchestrate", { method: "POST", body: JSON.stringify({ message: val(root, "goal"), phases: chosen.length ? ["scope", ...chosen] : null }) });
    btn.textContent = "Reja tuzish";
    $("#orout", root).style.display = "";
    $("#orbody", root).innerHTML = md(r.markdown || "bo'sh");
    await refresh();
  };
}

/* --- Settings --- */
function renderSettings(root) {
  const s = STATE.settings || {};
  root.innerHTML = `
  <div class="note">LLM — ixtiyoriy. O'chirilgan holda dastur mahalliy metodologiya dvigateli bilan ishlaydi
  (internet, API kalit kerak emas). Ulgansangiz, istalgan OpenAI-uyg'un endpoint bo'ladi: OpenAI,
  OpenRouter, Ollama (<code>http://127.0.0.1:11434/v1</code>), LM Studio, vLLM.
  Gate LLM'dan oldin ishlaydi — ya'ni modelni "aldash" ham natija bermaydi.</div>
  <div class="opts" style="margin:10px 0">${chk("LLM yoqilsin", "llm_enabled", s.llm_enabled)}</div>
  ${f("Base URL", "base_url", s.base_url, "text", "https://api.openai.com/v1")}
  ${f("Model", "model", s.model, "text", "gpt-4o-mini / qwen2.5:14b")}
  ${f("API key " + (s.api_key_set ? "(sahifada: " + s.api_key_masked + ")" : ""), "api_key", "", "text", "sk-… (bo'sh = o'zgarmaydi)")}
  <div class="grid2">${f("Temperature", "temperature", s.temperature, "text", "0.2")}${f("Max tokens", "max_tokens", s.max_tokens, "text", "1200")}</div>
  <button class="save" id="ssave">Saqlash</button> <button class="row-btn" id="stest">Ulanishni tekshirish</button>
  <div id="sout" class="note" style="margin-top:10px"></div>`;
  $("#ssave", root).onclick = async () => {
    const body = {
      llm_enabled: !!val(root, "llm_enabled"), base_url: val(root, "base_url"), model: val(root, "model"),
      temperature: val(root, "temperature"), max_tokens: val(root, "max_tokens"),
    };
    const k = val(root, "api_key");
    if (k) body.api_key = k;
    const r = await api("/api/settings", { method: "POST", body: JSON.stringify(body) });
    if (r.ok) { await refresh(); open("settings"); toast("Sozlamalar saqlandi"); }
  };
  $("#stest", root).onclick = async () => {
    const out = $("#sout", root);
    out.textContent = "sinov…";
    const r = await api("/api/llm-test", { method: "POST", body: "{}" });
    out.textContent = r.ok ? "OK · " + r.sample : "XATO · " + (r.error || "kalit/URL tekshiring");
  };
}

/* ------------------------------------------------------------ toast */
let toastT = null;
function toast(msg, bad) {
  let el = $("#toast");
  if (!el) { el = document.createElement("div"); el.id = "toast"; document.body.appendChild(el); }
  el.textContent = msg;
  el.style.cssText = `position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:99;
    padding:10px 16px;border-radius:10px;font:600 12.5px var(--sans);border:1px solid ${bad ? "#5c2531" : "#1d5b46"};
    background:${bad ? "#210c12" : "#0d221b"};color:${bad ? "#ff8fa3" : "#7ee6b8"}`;
  el.style.opacity = "1";
  clearTimeout(toastT);
  toastT = setTimeout(() => { el.style.opacity = "0"; }, 2600);
}

/* ------------------------------------------------------------ boot */
(async function boot() {
  await refresh();
  buildPanels();
  for (const node of $$(".panel")) {
    const a = STATE.agents.find((x) => x.id === node.dataset.agent) || {};
    bubble(node, "bot", a.name, md(
      `### ${a.emoji} ${a.name}\n\n${a.tagline}.\n\n**Qanday ishlaydi:**\n` +
      `- xabaringiz avval **gate**'dan o'tadi: nishon scope'dami, taqiqlangan toifami\n` +
      `- ALLOW → bot to'liq reja beradi; NEED_SCOPE → nima qilish kerakligi; DENY → \"yo'q\" + sabab + qonuniy muqobil\n\n` +
      `**Siz bilan 3 ta narsa:** ① Scope'ni to'ldiring (yoki Policy → advisory rejim), ` +
      `② promptni o'zingiz sozlang (Prompts bo'limi), ③ topilmalarni shu yerga yozing (Findings → hisobot).`
    ), [["ready", "mode"]]);
  }
})();
