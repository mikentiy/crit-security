window.renderMitreTab = async (assetId) => {
  const m = await api("/assets/" + assetId + "/mitre");
  const cards = (m.matrix_summary || []).map(t => {
    const active = t.count > 0;
    return `<div class="sbox" style="border-width:${active ? '2px' : '1px'};opacity:${active ? '1' : '0.65'}">
      <div style="font-size:11px;color:var(--sub);font-weight:700">${t.tactic_id}</div>
      <div style="font-weight:600;margin:4px 0">${t.tactic_name}</div>
      <div>${active ? `<span class="badge HIGH">Техник: ${t.count}</span>` : '<span class="badge SAFE">0</span>'}</div>
    </div>`;
  }).join("");

  const rows = (m.techniques || []).map(x => `<tr>
    <td><b>${x.technique_id}</b><div style="font-size:12px;color:var(--sub)">${x.tactic}</div></td>
    <td><span class="badge ${x.severity}">${x.severity}</span></td>
    <td><b>${x.name}</b></td>
    <td>${x.evidence}</td>
    <td style="color:#15803d">${x.mitigation}</td>
  </tr>`).join("");

  return `<div class="card">
    <div style="margin-bottom:14px">
      <h3>🎯 Покрытие тактик и техник MITRE ATT&CK (маппинг на меры ФСТЭК)</h3>
      <div style="font-size:13px;color:var(--sub)">Автоматическая оценка векторов атак на основе открытых портов, уязвимостей БДУ/CVE, политик ОС и поведенческой аналитики.</div>
    </div>
    <div class="grid">${cards}</div>
    <h4 style="margin:14px 0 8px">Применимые техники атак и компенсирующие меры (${m.total_techniques})</h4>
    <table><thead><tr><th>Код ATT&CK</th><th>Риск</th><th>Техника</th><th>Основание на объекте</th><th>Меры нейтрализации (ФСТЭК / D3FEND)</th></tr></thead><tbody>${rows}</tbody></table>
  </div>`;
};
