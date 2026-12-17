const API = "/api/v1";
let token = localStorage.getItem("crit_token") || "";
let prefs = { theme: "lime", refresh_rate: 15, compact_mode: false };
let view = "dash", cur = null, tab = "fstec", sp = false, tm = null;

function ap() { document.body.className = prefs.theme === "lime" ? "" : prefs.theme; }
async function api(p, o = {}) {
  const r = await fetch(API + p, { ...o, headers: { ...(o.headers || {}), Authorization: "Bearer " + token } });
  if (r.status === 401) { out(); throw 401; }
  return r.json();
}
function up(s) {
  if (!s) return "0м";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + "д " : "") + h + "ч " + m + "м";
}
function loginUI(e = "") {
  clearInterval(tm);
  document.getElementById("app").innerHTML = `<div class="login"><div class="brand" style="margin-bottom:16px"><div class="logo">C</div><div>Crit Security</div></div><form onsubmit="doIn(event)"><label>Логин</label><input id="u" value="admin" required><label>Пароль</label><input id="p" type="password" value="admin123" required><div style="color:#be123c;font-size:13px;margin-bottom:8px">${e}</div><button class="btn btn-primary" style="width:100%">Войти</button></form></div>`;
}
async function doIn(e) {
  e.preventDefault();
  const f = new URLSearchParams({ username: document.getElementById("u").value, password: document.getElementById("p").value });
  const r = await fetch(API + "/auth/login", { method: "POST", body: f });
  if (!r.ok) return loginUI("Ошибка входа");
  const d = await r.json();
  token = d.access_token; localStorage.setItem("crit_token", token); init();
}
function out() { token = ""; localStorage.removeItem("crit_token"); loginUI(); }
async function spref(p) {
  prefs = { ...prefs, ...p }; ap();
  await api("/users/me/preferences", { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(prefs) });
  loop(); render();
}
async function resAl(id) { await api("/alerts/" + id + "/resolve", { method: "POST" }); render(); }
async function cveScan(id) { const b = document.getElementById("cb"); if (b) b.innerText = "..."; await api("/assets/" + id + "/scan-cve", { method: "POST" }); render(); }
async function fSync() { const b = document.getElementById("fb"); if (b) b.innerText = "..."; await api("/fstec/sync", { method: "POST" }); render(); }
async function dlRep(u, csv) {
  const r = await fetch(API + u, { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) return;
  const b = await r.blob(), l = URL.createObjectURL(b);
  if (csv) { const a = document.createElement("a"); a.href = l; a.download = "crit_report.csv"; a.click(); }
  else window.open(l, "_blank");
}
function openA(id, t = "fstec") { view = "asset"; cur = id; tab = t; render(); }
function dash() { view = "dash"; cur = null; render(); }

async function render() {
  if (!token) return loginUI();
  const hdr = `<header><div class="brand" onclick="dash()"><div class="logo">C</div>Crit • Контроль КИИ и БДУ ФСТЭК РФ</div><div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" onclick="dlRep('/reports/executive/html',false)">📄 Отчёт (PDF)</button><button class="btn" onclick="dlRep('/reports/executive/csv',true)">📊 CSV</button><button class="btn" onclick="view='npa';render()">⚖ Законодательство РФ / НПА</button><button id="fb" class="btn" onclick="fSync()">🇷🇺 Обновить БДУ ФСТЭК</button><button class="btn" onclick="sp=!sp;render()">⚙ Вид</button><button class="btn" onclick="out()">Выйти</button></div></header><div class="sbar ${sp ? 'show' : ''}">Тема: <select style="width:auto;margin:0" onchange="spref({theme:this.value})"><option value="lime" ${prefs.theme==='lime'?'selected':''}>Лимонно-салатовая</option><option value="slate" ${prefs.theme==='slate'?'selected':''}>Сланцевая</option><option value="light" ${prefs.theme==='light'?'selected':''}>Светлая</option></select></div>`;

  if (view === "dash") {
    const s = await api("/dashboard/summary");
    s.assets.sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
    const ca = s.assets.filter(x => x.threat_level === "CRITICAL");
    const al = ca.length ? `<div class="alarm"><span>🚨 КРИТИЧЕСКИЙ РИСК: ${ca.map(x => x.hostname).join(", ")}</span><button class="btn" onclick="openA('${ca[0].id}')">Открыть</button></div>` : "";
    const rows = s.assets.map(a => `<tr class="click" onclick="openA('${a.id}')"><td><span class="badge ${a.threat_level||'SAFE'}">${a.threat_level||'SAFE'} (${a.risk_score||0}/100)</span></td><td>${a.fstec_threats_count>0?'<span class="badge HIGH">🇷🇺 '+a.fstec_threats_count+'</span>':'0'}</td><td><span class="badge ${a.status==='ONLINE'?'on':'off'}">${a.status}</span></td><td><b>${a.hostname}</b></td><td>${a.os_version}</td><td>${(a.ip_addresses||new Array()).join(", ")||"127.0.0.1"}</td><td>${a.firewall_enabled?'Вкл':'Откл'}</td><td onclick="event.stopPropagation()"><button class="btn" onclick="openA('${a.id}','tm')">🛡 Модель угроз</button></td></tr>`).join("");
    const alHtml = s.recent_alerts.length ? s.recent_alerts.map(x => `<div style="padding:10px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center"><div><span class="badge ${x.severity}">${x.severity}</span> <b>${x.title}</b><div style="font-size:13px;color:var(--sub)">${x.description}</div></div><button class="btn" onclick="resAl('${x.id}')">Закрыть</button></div>`).join("") : '<div style="color:var(--sub)">Активных инцидентов нет.</div>';
    document.getElementById("app").innerHTML = `${hdr}${al}<div class="wrap"><div class="grid"><div class="card"><div class="kpi-title">Активов</div><div class="kpi-val">${s.total_assets}</div></div><div class="card"><div class="kpi-title">В сети</div><div class="kpi-val" style="color:#15803d">${s.online_assets}</div></div><div class="card"><div class="kpi-title">Угроз БДУ ФСТЭК</div><div class="kpi-val" style="color:#d97706">${s.total_fstec_threats}</div></div><div class="card"><div class="kpi-title">Инцидентов</div><div class="kpi-val">${s.open_alerts_count}</div></div><div class="card"><div class="kpi-title">Критических</div><div class="kpi-val" style="color:#e11d48">${s.critical_alerts_count}</div></div></div><div class="card"><h3 style="margin-bottom:12px">Управляемые IT-активы и объекты защиты</h3><table><thead><tr><th>Опасность (ИИ)</th><th>БДУ ФСТЭК</th><th>Статус</th><th>Хост</th><th>ОС</th><th>IP</th><th>Фаервол</th><th>Документы</th></tr></thead><tbody>${rows}</tbody></table></div><div class="card"><h3 style="margin-bottom:12px">Сигналы и отклонения</h3>${alHtml}</div></div>`;
  } else if (view === "npa") {
    document.getElementById("app").innerHTML = `${hdr}<div class="wrap">${await renderNPATab()}</div>`;
  } else {
    const d = await api("/assets/" + cur), a = d.asset, ex = d.executive_summary;
    let body = "";
    if (tab === "tm") {
      body = await renderTMTab(a.id);
    } else if (tab === "mitre") {
      body = await renderMitreTab(a.id); } else if (tab === 'comp') { body = await renderComplianceTab(a.id);
    } else if (tab === "fstec") {
      const ft = (d.fstec_threats || new Array()).map(f => `<tr><td><b>${f.bdu_id}</b></td><td><span class="badge ${f.severity}">${f.severity}</span></td><td><b>${f.software_name}</b></td><td>${f.title}</td><td style="color:#15803d">${f.remediation}</td></tr>`).join("");
      body = `<div class="card"><div style="display:flex;justify-content:space-between;margin-bottom:12px"><h3>Угрозы БДУ ФСТЭК РФ</h3><button id="cb" class="btn btn-primary" onclick="cveScan('${a.id}')">🔍 Перепроверить угрозы и CVE</button></div>${ft ? '<table><thead><tr><th>БДУ ID</th><th>Уровень</th><th>ПО</th><th>Угроза</th><th>Рекомендации</th></tr></thead><tbody>'+ft+'</tbody></table>' : 'Актуальных угроз БДУ ФСТЭК не выявлено.'}</div>`;
    } else if (tab === "history") {
      const hs = (d.history_15d || new Array()).map(h => `<tr><td>${new Date(h.recorded_at).toLocaleString()}</td><td><b>${h.event_type}</b></td><td>${h.summary}</td></tr>`).join("");
      body = `<div class="card"><h3 style="margin-bottom:12px">История изменений за 15 дней</h3>${hs ? '<table><thead><tr><th>Время</th><th>Событие</th><th>Описание</th></tr></thead><tbody>'+hs+'</tbody></table>' : 'Изменений нет.'}</div>`;
    } else if (tab === "net") {
      const ps = (d.network?.open_ports || new Array()).map(p => `<tr><td><b>${p.port}/${p.proto}</b></td><td>${p.ip}</td><td>${p.process}</td></tr>`).join("");
      body = `<div class="card"><h4 style="margin-bottom:10px">Открытые порты</h4><table><thead><tr><th>Порт</th><th>IP</th><th>Процесс</th></tr></thead><tbody>${ps}</tbody></table></div>`;
    } else if (tab === "auth") {
      const lg = (d.auth_logs || new Array()).map(l => `<tr><td>${new Date(l.event_time).toLocaleString()}</td><td><b>${l.username}</b></td><td>${l.logon_type}</td><td>${l.status}</td><td>${l.ai_anomaly_score}</td></tr>`).join("");
      body = `<div class="card"><table><thead><tr><th>Время</th><th>Пользователь</th><th>Тип</th><th>Статус</th><th>ИИ</th></tr></thead><tbody>${lg}</tbody></table></div>`;
    } else {
      const sw = (d.software || new Array()).map(s => `<tr><td><b>${s.name}</b></td><td>${s.version || '—'}</td></tr>`).join("");
      body = `<div class="card"><table><thead><tr><th>Программа</th><th>Версия</th></tr></thead><tbody>${sw}</tbody></table></div>`;
    }
    document.getElementById("app").innerHTML = `${hdr}<div class="wrap"><div style="display:flex;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:8px"><button class="btn" onclick="dash()">← Назад</button><div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-primary" onclick="printTM('${a.id}')">🛡 Печать Модели угроз (ФСТЭК)</button><button class="btn" onclick="dlRep('/reports/asset/${a.id}/html',false)">📋 Паспорт объекта (PDF)</button><button class="btn" onclick="dlRep('/reports/asset/${a.id}/csv',true)">📊 CSV</button></div></div><div class="card"><h2>${a.hostname} <span class="badge ${a.status==='ONLINE'?'on':'off'}">${a.status}</span> <span class="badge ${a.threat_level||'SAFE'}">${a.threat_level||'SAFE'} (${a.risk_score||0}/100)</span></h2><div style="margin-top:8px;color:var(--sub)">🤖 ${a.ai_verdict}</div></div><div class="sgrid"><div class="sbox"><h4>1. Состояние сейчас</h4><div style="margin-top:6px">${ex.current_state}</div></div><div class="sbox"><h4>2. Что угрожает активу</h4><ul style="padding-left:18px;margin-top:6px">${ex.threats_now.map(t=>'<li>'+t+'</li>').join("")}</ul></div><div class="sbox"><h4>3. Рекомендации по защите</h4><ul style="padding-left:18px;margin-top:6px">${ex.recommendations.map(r=>'<li>'+r+'</li>').join("")}</ul></div></div><div class="tabs"><button class="btn ${tab==='fstec'?'btn-primary':''}" onclick="tab='fstec';render()">🇷🇺 БДУ ФСТЭК (${d.fstec_threats?.length||0})</button><button class="btn ${tab==='tm'?'btn-primary':''}" onclick="tab='tm';render()">🛡 Модель угроз и нарушителя</button><button class="btn ${tab==='mitre'?'btn-primary':''}" onclick="tab='mitre';render()">🎯 MITRE ATT&CK</button><button class="btn ${tab==='comp'?'btn-primary':''}" onclick="tab='comp';render()">✅ Комплаенс ФСТЭК</button><button class="btn ${tab==='history'?'btn-primary':''}" onclick="tab='history';render()">📜 История 15д (${d.history_15d?.length||0})</button><button class="btn ${tab==='net'?'btn-primary':''}" onclick="tab='net';render()">Сеть (${d.network?.open_ports?.length||0})</button><button class="btn ${tab==='auth'?'btn-primary':''}" onclick="tab='auth';render()">Входы 15д (${d.auth_logs?.length||0})</button><button class="btn ${tab==='sw'?'btn-primary':''}" onclick="tab='sw';render()">ПО (${d.software?.length||0})</button></div>${body}</div>`;
  }
}
function loop() { clearInterval(tm); tm = setInterval(render, (prefs.refresh_rate || 15) * 1000); }
async function init() {
  if (!token) return loginUI();
  try {
    const m = await api("/users/me");
    if (m.ui_preferences) { prefs = m.ui_preferences; if (prefs.theme === "dark") prefs.theme = "lime"; }
    ap(); render(); loop();
  } catch (e) {}
}
init();
