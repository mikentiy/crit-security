import csv
import io
from datetime import datetime, timezone

def build_csv_report(assets_data: list[dict]) -> bytes:
    """Формирует CSV-выгрузку в UTF-8-SIG (корректно открывается в Excel)"""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow([
        "Имя хоста", "ОС", "IP-адреса", "Статус связи", "Фаервол",
        "Уровень опасности (ИИ)", "Индекс риска (0-100)",
        "Кол-во угроз БДУ ФСТЭК", "Идентификаторы БДУ ФСТЭК",
        "ИИ-вердикт и рекомендации"
    ])
    for item in assets_data:
        writer.writerow([
            item.get("hostname", ""),
            item.get("os_version", ""),
            ", ".join(item.get("ip_addresses") or []),
            item.get("status", ""),
            "Включен" if item.get("firewall_enabled") else "Отключен",
            item.get("threat_level", "SAFE"),
            item.get("risk_score", 0),
            item.get("fstec_count", 0),
            ", ".join(item.get("bdu_ids") or []),
            item.get("ai_verdict", "")
        ])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")

def build_html_print_report(title: str, subtitle: str, summary_blocks: list[dict], tables: list[dict]) -> str:
    """Формирует строгий официальный отчёт для руководства / SOC с автовызовом печати в PDF"""
    now_str = datetime.now(timezone.utc).astimezone().strftime("%d.%m.%Y %H:%M:%S")
    cards_html = "".join(
        f'<div class="kpi"><div class="kl">{b["label"]}</div><div class="kv">{b["value"]}</div></div>'
        for b in summary_blocks
    )
    tables_html = ""
    for tbl in tables:
        ths = "".join(f"<th>{h}</th>" for h in tbl["headers"])
        rows = ""
        for r in tbl["rows"]:
            tds = "".join(f"<td>{c}</td>" for c in r)
            rows += f"<tr>{tds}</tr>"
        if not rows:
            rows = f'<tr><td colspan="{len(tbl["headers"])}" style="color:#64748b;text-align:center">Данные отсутствуют</td></tr>'
        tables_html += f"<h2>{tbl['title']}</h2><table><thead><tr>{ths}</tr></thead><tbody>{rows}</tbody></table>"

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>{title}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; color: #0f172a; margin: 32px; line-height: 1.45; }}
  .hdr {{ border-bottom: 2px solid #1e293b; padding-bottom: 14px; margin-bottom: 22px; display: flex; justify-content: space-between; align-items: flex-end; }}
  .hdr h1 {{ margin: 0; font-size: 20px; }}
  .meta {{ font-size: 12px; color: #475569; text-align: right; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }}
  .kl {{ font-size: 11px; text-transform: uppercase; color: #64748b; }}
  .kv {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  h2 {{ font-size: 15px; margin: 24px 0 10px; color: #1e293b; border-left: 4px solid #3d8c14; padding-left: 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 18px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .no-print {{ margin-bottom: 18px; padding: 10px 16px; background: #dcf4b4; border: 1px solid #9fd356; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; }}
  .btn {{ padding: 7px 14px; background: #3d8c14; color: #fff; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; }}
  @media print {{ .no-print {{ display: none; }} body {{ margin: 12mm; }} }}
</style>
</head>
<body>
  <div class="no-print">
    <span>Отчёт сформирован платформой <b>Crit Security</b>. Нажмите кнопку справа для сохранения в <b>PDF</b> или печати.</span>
    <button class="btn" onclick="window.print()">🖨 Сохранить в PDF / Печать</button>
  </div>
  <div class="hdr">
    <div><h1>{title}</h1><div style="font-size:13px;color:#475569;margin-top:4px">{subtitle}</div></div>
    <div class="meta">Дата формирования: <b>{now_str}</b><br>Система мониторинга ИБ: <b>Crit</b></div>
  </div>
  <div class="kpis">{cards_html}</div>
  {tables_html}
</body>
</html>"""
