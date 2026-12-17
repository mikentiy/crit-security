window.npaResult = null;
window.renderNPATab = async () => {
  const list = await api("/npa/list");
  const rows = list.map(x => `<tr>
    <td><b>${x.act_number}</b><div style="font-size:12px;color:var(--sub)">${x.effective_date || ''}</div></td>
    <td><span class="badge ${x.impact_level || 'HIGH'}">${x.impact_level || 'HIGH'}</span></td>
    <td><b>${x.title}</b><div style="font-size:13px;color:var(--sub);margin-top:4px">${x.summary}</div></td>
    <td style="color:#15803d;font-size:13px">${x.required_actions}</td>
  </tr>`).join("");

  let resHtml = "";
  if (window.npaResult) {
    const r = window.npaResult;
    const aff = (r.affected_assets || []).map(a => `<tr><td><b>${a.hostname}</b></td><td>${a.os_version}</td><td><span class="badge HIGH">${a.relevance_pct}%</span></td><td>${a.triggers.join("; ")}</td></tr>`).join("");
    resHtml = `<div class="card" style="border-width:2px">
      <h3>📊 Результат ML-оценки применимости НПА (Затронуто объектов: ${r.affected_count})</h3>
      <div style="margin:8px 0;font-size:13px;color:var(--sub)">Затронутые профили: <b>${r.detected_domains.join(", ")}</b></div>
      <h4 style="margin:10px 0 6px">Обязательные меры приведения в соответствие:</h4>
      <ul style="padding-left:20px;margin-bottom:14px;color:#15803d">${r.recommended_actions.map(m => `<li><b>${m}</b></li>`).join("")}</ul>
      <table><thead><tr><th>Объект защиты</th><th>ОС</th><th>Применимость</th><th>Основание (триггеры)</th></tr></thead><tbody>${aff || '<tr><td colspan="4">Критически затронутых объектов не выявлено.</td></tr>'}</tbody></table>
    </div>`;
  }

  return `<div class="card">
    <h3>⚖ ML-оценка влияния изменений законодательства РФ и приказов регуляторов</h3>
    <div style="font-size:13px;color:var(--sub);margin-bottom:12px">Введите реквизиты и текст поправки в ФЗ (187-ФЗ, 152-ФЗ) или приказ ФСТЭК/ФСБ — модель оценит применимость к вашим объектам и сформирует план мер.</div>
    <div class="sgrid">
      <div class="sbox">
        <label style="font-size:12px;color:var(--sub)">Номер и дата НПА</label>
        <input id="npa_num" placeholder="Например: Проект поправок к 187-ФЗ или Приказ ФСТЭК № ...">
        <label style="font-size:12px;color:var(--sub)">Наименование документа</label>
        <input id="npa_title" placeholder="Например: О требованиях по устранению уязвимостей КИИ">
      </div>
      <div class="sbox">
        <label style="font-size:12px;color:var(--sub)">Текст новой нормы / поправки для анализа</label>
        <input id="npa_text" placeholder="Вставьте текст требований (например: обязательное межсетевое экранирование, закрытие RDP, сроки патчинга БДУ ФСТЭК...)">
        <button class="btn btn-primary" onclick="runNpaAnalyze()">🤖 Оценить влияние на наши объекты</button>
      </div>
    </div>
  </div>
  ${resHtml}
  <div class="card"><h3 style="margin-bottom:12px">Реестр применимых требований законодательства РФ и ФСТЭК</h3>
  <table><thead><tr><th>НПА / Срок</th><th>Влияние</th><th>Суть требований</th><th>Применимые меры на объектах</th></tr></thead><tbody>${rows}</tbody></table></div>`;
};

window.runNpaAnalyze = async () => {
  const body = {
    act_number: document.getElementById("npa_num").value || "Новый НПА РФ",
    title: document.getElementById("npa_title").value || "Изменение требований ИБ",
    doc_text: document.getElementById("npa_text").value || "Требования по защите объектов КИИ и устранению уязвимостей БДУ ФСТЭК",
    save_to_registry: true
  };
  window.npaResult = await api("/npa/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  render();
};
