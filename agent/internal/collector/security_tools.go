package collector

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

var knownSecurityMarkers = []struct {
	Marker string
	Label  string
}{
	{"cryptopro", "[СКЗИ] КриптоПро CSP"},
	{"vipnet", "[СЗИ/СКЗИ] ИнфоТеКС ViPNet"},
	{"secret net", "[СЗИ от НСД] Код Безопасности Secret Net"},
	{"kaspersky", "[Антивирус/EDR] Лаборатория Касперского"},
	{"kesl", "[Антивирус/EDR] Kaspersky Endpoint Security Linux"},
	{"kuma", "[SIEM-агент] Kaspersky KUMA"},
	{"drweb", "[Антивирус] Доктор Веб Dr.Web"},
	{"continent", "[МЭ/VPN] Код Безопасности Континент"},
	{"rutoken", "[СКЗИ/Токен] Актив Рутокен"},
	{"jacarta", "[СКЗИ/Токен] Аладдин JaCarta"},
	{"astra-secmode", "[СЗИ ОС] Astra Linux МРД/ЗПС"},
}

// GetSecurityInventory формирует срез установленных СЗИ/СКЗИ и базовых политик ИБ (Read-Only, без конфликтов с СЗИ)
func GetSecurityInventory(existingSW []SoftwareItem) []SoftwareItem {
	var secItems []SoftwareItem
	seen := map[string]bool{}

	for _, sw := range existingSW {
		low := strings.ToLower(sw.Name)
		for _, m := range knownSecurityMarkers {
			if strings.Contains(low, m.Marker) && !seen[m.Label] {
				seen[m.Label] = true
				secItems = append(secItems, SoftwareItem{
					Name:      m.Label + " (" + sw.Name + ")",
					Version:   sw.Version,
					Publisher: sw.Publisher,
				})
			}
		}
	}

	if runtime.GOOS == "linux" {
		// Проверка активности auditd (требование РСБ по Приказам ФСТЭК № 239/17/21)
		if out, err := exec.Command("systemctl", "is-active", "auditd").Output(); err == nil {
			st := strings.TrimSpace(string(out))
			secItems = append(secItems, SoftwareItem{
				Name:      "[Политика ИБ] Подсистема аудита Linux (auditd)",
				Version:   st,
				Publisher: "OS Security Policy",
			})
		}
		// Проверка SSH root login
		if data, err := os.ReadFile("/etc/ssh/sshd_config"); err == nil {
			cfg := strings.ToLower(string(data))
			rootAllowed := strings.Contains(cfg, "\npermitrootlogin yes")
			val := "Запрещён (соответствует требованиям ФСТЭК)"
			if rootAllowed {
				val = "РАЗРЕШЁН (требуется отключить PermitRootLogin)"
			}
			secItems = append(secItems, SoftwareItem{
				Name:      "[Политика ИБ] Удалённый вход root по SSH",
				Version:   val,
				Publisher: "OS Security Policy",
			})
		}
	} else if runtime.GOOS == "windows" {
		// Проверка службы аудита событий Windows (EventLog)
		if out, err := exec.Command("sc", "query", "EventLog").Output(); err == nil {
			st := "STOPPED"
			if strings.Contains(strings.ToUpper(string(out)), "RUNNING") {
				st = "RUNNING"
			}
			secItems = append(secItems, SoftwareItem{
				Name:      "[Политика ИБ] Журналирование событий безопасности (Windows EventLog)",
				Version:   st,
				Publisher: "OS Security Policy",
			})
		}
	}

	return secItems
}
