window.tmCfg = {
  system_type: "KII",
  system_class: "1 категория значимости / 1 класс защищённости",
  org_name: "Субъект КИИ / Оператор ИС",
  approver_title: "Руководитель организации"
};
window.tmQuery = () => new URLSearchParams(window.tmCfg).toString();
window.printTM = (id) => dlRep("/reports/asset/" + id + "/threat-model/html?" + window.tmQuery(), false);
window.renderTMTab = async (assetId) => {
  const tm = await api("/assets/" + assetId + "/threat-model?" + window.tmQuery());
  const intRows = (tm.intruders || []).map(i => `<tr><td><b>${i.category}</b></td><td>${i.type}</td><td>${i.level}</td><td>${i.vectors}</td><td><b>${i.relevant}</b></td></tr>`).join("");
  const scRows = (tm.attack_scenarios || []).map(s => `<tr><td><b>${s.tactic}</b></td><td>${s.mechanism}</td><td style="color:#15803d">${s.measure}</td></tr>`).join("");
  const bduRows = (tm.bdu_threats || []).map(b => `<tr><td><b>${b.bdu_id}</b></td><td>${b.title}</td><td>${b.object}</td><td><span class="badge ${b.severity}">${b.severity}</span></td><td style="color:#15803d">${b.remediation}</td></tr>`).join("");
  return `<div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px">
      <div><h3>🛡 Модель угроз безопасности информации и нарушителя</h3><div style="font-size:13px;color:var(--sub)">Шаблон Методики ФСТЭК России от 05.02.2021 (Приложение 3)</div></div>
      <button class="btn btn-primary" onclick="printTM('${assetId}')">🖨 Распечатать / Сохранить в PDF</button>
    </div>
    <div class="sgrid">
      <div class="sbox"><label style="font-size:12px;color:var(--sub)">Тип объекта (регулятор)</label>
        <select onchange="tmCfg.system_type=this.value;render()">
          <option value="KII" ${tmCfg.system_type==='KII'?'selected':''}>ОКИИ (187-ФЗ / Приказ ФСТЭК № 239)</option>
          <option value="GIS" ${tmCfg.system_type==='GIS'?'selected':''}>ГИС / ИС (Приказ ФСТЭК № 117 от 2026 г.)</option>
          <option value="ISPDN" ${tmCfg.system_type==='ISPDN'?'selected':''}>ИСПДн (152-ФЗ / Приказ ФСТЭК № 21)</option>
          <option value="ASUTP" ${tmCfg.system_type==='ASUTP'?'selected':''}>АСУ ТП (Приказ ФСТЭК № 31)</option>
        </select>
        <label style="font-size:12px;color:var(--sub)">Категория / УЗ / Класс</label>
        <input value="${tmCfg.system_class.replace(/"/g,'&quot;')}" onchange="tmCfg.system_class=this.value;render()">
      </div>
      <div class="sbox"><label style="font-size:12px;color:var(--sub)">Организация (в шапку документа)</label>
        <input value="${tmCfg.org_name.replace(/"/g,'&quot;')}" onchange="tmCfg.org_name=this.value;render()">
        <label style="font-size:12px;color:var(--sub)">Должность утверждающего лица</label>
        <input value="${tmCfg.approver_title.replace(/"/g,'&quot;')}" onchange="tmCfg.approver_title=this.value;render()">
      </div>
    </div>
    <h4 style="margin:12px 0 6px">1. Применимая нормативно-правовая база РФ</h4>
    <ul style="padding-left:20px;margin-bottom:14px;font-size:14px">${tm.laws.map(l => `<li>${l}</li>`).join("")}</ul>
    <h4 style="margin:12px 0 6px">2. Модель нарушителя (потенциал: ${tm.intruder_level})</h4>
    <table><thead><tr><th>Категория</th><th>Вид</th><th>Потенциал</th><th>Векторы</th><th>Статус</th></tr></thead><tbody>${intRows}</tbody></table>
    <h4 style="margin:16px 0 6px">3. Сценарии реализации угроз и применимые меры</h4>
    <table><thead><tr><th>Тактика</th><th>Механизм на объекте</th><th>Меры нейтрализации</th></tr></thead><tbody>${scRows}</tbody></table>
    <h4 style="margin:16px 0 6px">4. Актуальные угрозы БДУ ФСТЭК РФ</h4>
    ${bduRows ? `<table><thead><tr><th>БДУ ID</th><th>Угроза</th><th>Объект</th><th>Уровень</th><th>Рекомендации</th></tr></thead><tbody>${bduRows}</tbody></table>` : '<div style="color:var(--sub)">Актуальных уязвимостей БДУ ФСТЭК по ПО не выявлено.</div>'}
  </div>`;
};
