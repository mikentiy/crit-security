from typing import Any

def render_threat_model_print_html(tm: dict[str, Any]) -> str:
    a = tm["asset"]
    laws_li = "".join(f"<li>{x}</li>" for x in tm["laws"])
    terms_tr = "".join(f"<tr><td><b>{t[0]}</b></td><td>{t[1]}</td></tr>" for t in tm["terms"])
    cons_tr = "".join(f"<tr><td><b>{c[0]}</b></td><td>{c[1]}</td></tr>" for c in tm["consequences"])
    int_tr = "".join(f"<tr><td style='text-align:center'>{i['no']}</td><td>{i['kind']}</td><td>{i['type']}</td><td>{i['pot']}</td></tr>" for i in tm["intruders"])
    tac_tr = "".join(f"<tr><td style='text-align:center'><b>{t[0]}</b></td><td>{t[1]}</td><td>{t[2]}</td><td>{t[3]}</td></tr>" for t in tm["tactics"])
    ubi_tr = "".join(f"<tr><td style='text-align:center'><b>{u['code']}</b></td><td>{u['category']}</td><td>{u['title']}</td></tr>" for u in tm["ubi_list"])
    sc_tr = "".join(f"<tr><td style='text-align:center'><b>{u['code']}</b></td><td>{u['title']}</td><td>{u['scenarios']}<br><i>Меры: {u['remediation']}</i></td></tr>" for u in tm["ubi_list"])

    ports_s = ", ".join(f"{p.get('port')}/{p.get('proto')} ({p.get('process', '—')})" for p in a["open_ports"]) or "Открытые порты не зафиксированы"
    sw_s = ", ".join(a["software_sample"]) or "Не зафиксировано"

    return f"""<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><title>Модель угроз — {a['hostname']}</title>
<style>
@page{{size:A4;margin:16mm 14mm 16mm 18mm;@top-left{{content:"Модель угроз безопасности информации";font-size:9pt;border:1px solid #000;padding:2px 6px}}@top-right{{content:"Стр. " counter(page) " из " counter(pages);font-size:9pt;border:1px solid #000;padding:2px 6px}}}}
body{{font-family:'Times New Roman',Times,serif;font-size:12.5pt;color:#000;line-height:1.35;max-width:210mm;margin:0 auto;padding:8mm}}
.np{{font-family:system-ui,sans-serif;font-size:13px;background:#dcf4b4;border:1px solid #9fd356;padding:10px 14px;border-radius:8px;margin-bottom:16px;display:flex;justify-content:space-between;align-items:center}}
.btn{{background:#3d8c14;color:#fff;border:none;padding:7px 14px;border-radius:6px;font-weight:600;cursor:pointer}}
.tp{{min-height:245mm;display:flex;flex-direction:column;justify-content:space-between;page-break-after:always}}
.dt{{text-align:center;margin:auto 0}}.dt h1{{font-size:17pt;font-weight:normal;text-transform:uppercase;margin-bottom:16px}}
.dt .sub{{font-size:14pt;line-height:1.4}}
h2{{font-size:14pt;font-weight:normal;margin:20px 0 8px;page-break-after:avoid}}
h3{{font-size:13pt;font-weight:normal;margin:14px 0 6px;page-break-after:avoid}}
p,li{{text-align:justify;margin-bottom:6px}}
table{{width:100%;border-collapse:collapse;font-size:10.5pt;margin:8px 0 14px}}
th,td{{border:1px solid #000;padding:5px 7px;vertical-align:top}}
th{{background:#f8fafc;font-weight:bold;text-align:center}}
.toc td{{border:none;padding:3px 4px;border-bottom:1px dotted #666}}
@media print{{.np{{display:none!important}}body{{padding:0;max-width:none}}}}
</style></head><body>
<div class="np"><span>Сформировано по образцу <b>Методики оценки угроз безопасности информации ФСТЭК России</b> (Приказ № 117 от 2026 г.).</span><button class="btn" onclick="window.print()">🖨 Распечатать / Сохранить в PDF</button></div>

<div class="tp">
  <div style="text-align:right;font-size:11pt"><b>УТВЕРЖДАЮ</b><br>{tm['approver_title']}<br>_____________ / _______________ /<br>«___» ______________ {tm['year']} г.</div>
  <div class="dt">
    <h1>МОДЕЛЬ УГРОЗ<br>БЕЗОПАСНОСТИ ИНФОРМАЦИИ</h1>
    <div class="sub">{tm['org_name']}<br>Узел защиты: <b>{a['hostname']}</b> ({', '.join(a['ip_addresses'])})</div>
  </div>
  <div style="text-align:right;font-size:11.5pt"><b>Дата составления:</b> {tm['generated_at']}</div>
</div>

<div style="page-break-after:always">
  <h2>Оглавление</h2>
  <table class="toc">
    <tr><td><b>1. Общие положения</b></td><td style="text-align:right">Раздел 1</td></tr>
    <tr><td style="padding-left:18px">1.1. Термины и определения</td><td style="text-align:right">Подраздел 1.1</td></tr>
    <tr><td><b>2. Описание систем и сетей и их характеристика как объектов защиты</b></td><td style="text-align:right">Раздел 2</td></tr>
    <tr><td style="padding-left:18px">2.1. Область модели угроз • 2.2. Нормативно-правовые акты • 2.3. Состав и архитектура • 2.4. Атрибуты безопасности</td><td style="text-align:right">Подразделы 2.1–2.4</td></tr>
    <tr><td><b>3. Возможные негативные последствия от реализации (возникновения) угроз безопасности информации</b></td><td style="text-align:right">Раздел 3</td></tr>
    <tr><td><b>4. Модель нарушителя безопасности информации</b></td><td style="text-align:right">Раздел 4</td></tr>
    <tr><td style="padding-left:18px">4.1. Типы и виды нарушителей • 4.2. Возможные цели и потенциал нарушителей</td><td style="text-align:right">Подразделы 4.1–4.2</td></tr>
    <tr><td><b>5. Способы реализации (возникновения) угроз безопасности информации</b></td><td style="text-align:right">Раздел 5</td></tr>
    <tr><td><b>6. Актуальные угрозы безопасности информации</b></td><td style="text-align:right">Раздел 6</td></tr>
    <tr><td style="padding-left:18px">6.1. Перечень актуальных угроз • 6.2. Возможные сценарии реализации</td><td style="text-align:right">Подразделы 6.1–6.2</td></tr>
    <tr><td><b>7. Составили • 8. Согласовано</b></td><td style="text-align:right">Разделы 7–8</td></tr>
  </table>
</div>

<h2>1. Общие положения</h2>
<p>Настоящая модель угроз безопасности информации (Далее — Модель угроз) определяет актуальные угрозы безопасности информации и должна использоваться при задании требований к системе защиты информации «{tm['org_name']}» (узел <b>{a['hostname']}</b>).</p>
<p>Настоящая Модель угроз выполнена в соответствии с требованиями законодательства Российской Федерации и положениями руководящих и нормативно-методических документов:</p>
<ul>{laws_li}</ul>
<p>Плановый пересмотр проводится не реже одного раза в год. Внеплановый пересмотр осуществляется при изменении законодательства РФ (в том числе Приказа ФСТЭК № 117 от 2026 г.), условий размещения компонентов или состава элементов ИС.</p>

<h3>1.1. Термины и определения</h3>
<table><thead><tr><th style="width:32%">Термин</th><th>Определение</th></tr></thead><tbody>{terms_tr}</tbody></table>

<h2>2. Описание систем и сетей и их характеристика как объектов защиты</h2>
<h3>2.1. Область модели угроз</h3>
<table><thead><tr><th>Наименование системы</th><th>Тип системы</th><th>Назначение</th></tr></thead>
<tbody><tr><td>{tm['org_name']} (узел {a['hostname']})</td><td>{tm['system_type_name']}</td><td>{tm['system_purpose']}</td></tr></tbody></table>

<h3>2.2. Нормативно-правовые акты и описание технологии обработки информации</h3>
<p>Категория защищаемой информации: <b>{tm['data_category']}</b>. Категория / уровень объекта: <b>{tm['system_class']}</b>.</p>

<h3>2.3. Состав и архитектура систем и сетей (данные мониторинга Crit)</h3>
<table>
  <tr><th style="width:34%">Характеристика объекта</th><th>Фактическое значение</th></tr>
  <tr><td>Операционная система</td><td>{a['os_version']}</td></tr>
  <tr><td>Сетевые адреса / Межсетевой экран</td><td>{', '.join(a['ip_addresses'])} / {'Включён' if a['firewall_enabled'] else 'ОТКЛЮЧЁН'}</td></tr>
  <tr><td>Внутренние и пользовательские интерфейсы (порты)</td><td>{ports_s}</td></tr>
  <tr><td>Коэффициент защищённости информации (КЗИ)</td><td><b>{tm['kzi']:.2f} ({tm['compliance_pct']}%)</b></td></tr>
  <tr><td>Уровень защищённости информации (УЗИ)</td><td><b>{tm['uzi_code']}</b> — {tm['uzi_desc']}</td></tr>
  <tr><td>Программные средства ({a['software_count']} шт.)</td><td>{sw_s}</td></tr>
</table>

<h3>2.4. Атрибуты безопасности</h3>
<ul><li>Конфиденциальность</li><li>Целостность</li><li>Доступность</li></ul>

<h2>3. Возможные негативные последствия от реализации (возникновения) угроз безопасности информации</h2>
<table><thead><tr><th style="width:28%">Вид риска (ущерба)</th><th>Возможные негативные последствия</th></tr></thead><tbody>{cons_tr}</tbody></table>

<h2>4. Модель нарушителя безопасности информации</h2>
<h3>4.1. Типы и виды нарушителей • 4.2. Возможные цели и потенциал нарушителей</h3>
<p>Актуальными являются внешние нарушители (не имеющие прав доступа в контролируемую зону) и внутренние нарушители. Требуемый потенциал нарушителя: <b>{tm['intruder_level']}</b>.</p>
<table><thead><tr><th style="width:6%">№</th><th style="width:38%">Вид нарушителя</th><th style="width:20%">Тип нарушителя</th><th>Потенциал</th></tr></thead><tbody>{int_tr}</tbody></table>

<h2>5. Способы реализации (возникновения) угроз безопасности информации</h2>
<table><thead><tr><th style="width:9%">№</th><th style="width:41%">Способ реализации</th><th style="width:26%">Вид нарушителя</th><th style="width:24%">Доступные интерфейсы</th></tr></thead><tbody>{tac_tr}</tbody></table>

<h2>6. Актуальные угрозы безопасности информации</h2>
<h3>6.1. Перечень актуальных угроз безопасности информации</h3>
<table><thead><tr><th style="width:14%">№</th><th style="width:36%">Категория</th><th>Угроза</th></tr></thead><tbody>{ubi_tr}</tbody></table>

<h3>6.2. Возможные сценарии реализации</h3>
<table><thead><tr><th style="width:14%">№</th><th style="width:32%">Угроза</th><th>Сценарий реализации и меры нейтрализации</th></tr></thead><tbody>{sc_tr}</tbody></table>

<h2>7. Составили</h2>
<table><thead><tr><th>Должность исполнителя</th><th>Фамилия, имя, отчество</th><th>Контакты</th><th>Подпись</th><th>Дата</th></tr></thead>
<tbody><tr><td style="height:28px"></td><td></td><td></td><td></td><td></td></tr></tbody></table>

<h2>8. Согласовано</h2>
<table><thead><tr><th>Должность исполнителя</th><th>Фамилия, имя, отчество</th><th>Контакты</th><th>Подпись</th><th>Дата</th></tr></thead>
<tbody><tr><td style="height:28px"></td><td></td><td></td><td></td><td></td></tr></tbody></table>
</body></html>"""
