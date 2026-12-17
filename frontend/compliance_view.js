window.compOrder = "117";
window.renderComplianceTab = async (assetId) => {
  const c = await api("/assets/" + assetId + "/compliance?order_code=" + window.compOrder);
  const badgeCls = c.compliance_pct >= 85 ? "SAFE" : (c.compliance_pct >= 60 ? "HIGH" : "CRITICAL");
  const barColor = c.compliance_pct >= 85 ? "#15803d" : (c.compliance_pct >= 60 ? "#d97706" : "#e11d48");

  const rows = (c.checks || []).map(x => `<tr>
    <td><b>${x.code}</b><div style="font-size:12px;color:var(--sub)">${x.group} (вес: ${x.weight})</div></td>
    <td>${x.requirement}</td>
    <td>${x.passed ? '<span class="badge on">✔ Выполнено</span>' : '<span class="badge off">✘ Не выполнено</span>'}</td>
    <td>${x.evidence}</td>
    <td style="color:${x.passed ? 'var(--sub)' : '#15803d'}">${x.remediation}</td>
  </tr>`).join("");

  return `<div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:14px">
      <div>
        <h3>✅ Оценка защищённости (КЗИ / УЗИ) и соответствие мерам ФСТЭК России</h3>
        <div style="font-size:13px;color:var(--sub)">${c.order_title}</div>
      </div>
      <div>
        <select style="width:auto;margin:0" onchange="window.compOrder=this.value;render()">
          <option value="117" ${window.compOrder==='117'?'selected':''}>Приказ ФСТЭК № 117 от 2026 г. (ГИС / ИС)</option>
          <option value="239" ${window.compOrder==='239'?'selected':''}>Приказ ФСТЭК № 239 (ОКИИ / 187-ФЗ)</option>
          <option value="21" ${window.compOrder==='21'?'selected':''}>Приказ ФСТЭК № 21 (ИСПДн / 152-ФЗ)</option>
        </select>
      </div>
    </div>

    <div class="grid">
      <div class="sbox">
        <div class="kpi-title">Коэффициент защищённости (КЗИ)</div>
        <div class="kpi-val" style="color:${barColor}">${c.kzi.toFixed(2)} <span style="font-size:15px">(${c.compliance_pct}%)</span></div>
        <div style="font-size:12px;color:var(--sub);margin-top:4px">Выполнено мер: ${c.passed_count} из ${c.total_count}</div>
      </div>
      <div class="sbox">
        <div class="kpi-title">Уровень защищённости (УЗИ)</div>
        <div class="kpi-val" style="color:${barColor}">${c.uzi_code}</div>
        <div style="font-size:12px;color:var(--sub);margin-top:4px">${c.uzi_desc}</div>
      </div>
      <div class="sbox">
        <div class="kpi-title">Итоговый статус комплаенса</div>
        <div style="margin-top:8px"><span class="badge ${badgeCls}">${c.status_label}</span></div>
        <div style="width:100%;height:8px;background:var(--border);border-radius:99px;overflow:hidden;margin-top:12px">
          <div style="width:${c.compliance_pct}%;height:100%;background:${barColor}"></div>
        </div>
      </div>
    </div>

    <table>
      <thead><tr><th>Код меры</th><th>Требование регулятора</th><th>Статус</th><th>Фактическое состояние (данные агента)</th><th>Рекомендации по устранению</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>`;
};
