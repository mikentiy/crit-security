package collector
import (
	"bufio"; "bytes"; "encoding/base64"; "encoding/json"; "fmt"; "os"; "os/exec"; "runtime"; "strings"; "time"
	g_host "github.com/shirou/gopsutil/v3/host"
	g_net "github.com/shirou/gopsutil/v3/net"
	g_proc "github.com/shirou/gopsutil/v3/process"
)
type PortItem struct { Port uint32 `json:"port"`; IP string `json:"ip"`; Proto string `json:"proto"`; PID int32 `json:"pid"`; Process string `json:"process"` }
type ConnectionItem struct { Local string `json:"local"`; Remote string `json:"remote"`; Status string `json:"status"`; PID int32 `json:"pid"`; Process string `json:"process"` }
type AuthLogItem struct { Username string `json:"username"`; SourceIP string `json:"source_ip"`; LogonType string `json:"logon_type"`; Status string `json:"status"`; EventTime time.Time `json:"event_time"` }
type SoftwareItem struct { Name string `json:"name"`; Version string `json:"version"`; Publisher string `json:"publisher"` }
type SystemInfo struct { MachineID, Hostname, OSType, OSVersion, KernelVersion string }

func GetSystemInfo() (*SystemInfo, error) {
	h, err := g_host.Info(); if err != nil { return nil, err }
	id := h.HostID; if id == "" { id = h.Hostname + "-" + runtime.GOOS }
	return &SystemInfo{id, h.Hostname, runtime.GOOS, fmt.Sprintf("%s %s", h.Platform, h.PlatformVersion), h.KernelVersion}, nil
}
func GetUptime() uint64 { u, _ := g_host.Uptime(); return u }
func GetNetworkInterfaces() ([]string, []string) {
	var ips, macs []string
	ifaces, _ := g_net.Interfaces()
	for _, i := range ifaces {
		if i.HardwareAddr != "" { macs = append(macs, i.HardwareAddr) }
		for _, a := range i.Addrs {
			ip := strings.Split(a.Addr, "/")[0]
			if ip != "" && ip != "127.0.0.1" && ip != "::1" { ips = append(ips, ip) }
		}
	}
	return ips, macs
}
func CheckFirewall() bool {
	if runtime.GOOS == "windows" {
		out, _ := exec.Command("netsh", "advfirewall", "show", "allprofiles", "state").Output()
		return strings.Contains(strings.ToUpper(string(out)), "ON")
	}
	if out, err := exec.Command("ufw", "status").Output(); err == nil && strings.Contains(strings.ToLower(string(out)), "status: active") { return true }
	if out, err := exec.Command("iptables", "-L", "-n").Output(); err == nil && len(strings.Split(strings.TrimSpace(string(out)), "\n")) > 8 { return true }
	return false
}
func GetNetworkActivity() ([]PortItem, []ConnectionItem) {
	var ports []PortItem; var conns []ConnectionItem
	pNames := map[int32]string{}
	if procs, err := g_proc.Processes(); err == nil {
		for _, p := range procs { if n, err := p.Name(); err == nil { pNames[p.Pid] = n } }
	}
	list, _ := g_net.Connections("inet")
	for _, c := range list {
		pn := pNames[c.Pid]; if pn == "" { pn = "unknown" }
		pr := "tcp"; if c.Type == 2 { pr = "udp" }
		if c.Status == "LISTEN" { ports = append(ports, PortItem{c.Laddr.Port, c.Laddr.IP, pr, c.Pid, pn}) }
		if c.Status == "ESTABLISHED" { conns = append(conns, ConnectionItem{fmt.Sprintf("%s:%d", c.Laddr.IP, c.Laddr.Port), fmt.Sprintf("%s:%d", c.Raddr.IP, c.Raddr.Port), c.Status, c.Pid, pn}) }
	}
	return ports, conns
}
func runPSBase64(script string) []byte {
	full := fmt.Sprintf("$j = (%s); if ($j) { [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($j)) }", script)
	out, err := exec.Command("powershell", "-NoProfile", "-Command", full).Output()
	if err != nil { return nil }
	b64 := strings.TrimSpace(string(out))
	if b64 == "" { return nil }
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil { return nil }
	return decoded
}
func GetInstalledSoftware() []SoftwareItem {
	var list []SoftwareItem
	if runtime.GOOS == "windows" {
		cmd := "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -EA SilentlyContinue | Where-Object {$_.DisplayName -ne $null} | Select-Object DisplayName, DisplayVersion, Publisher | ConvertTo-Json -Compress"
		if out := runPSBase64(cmd); len(out) > 0 {
			var raw []struct { DisplayName, DisplayVersion, Publisher string }
			if json.Unmarshal(out, &raw) == nil { for _, r := range raw { list = append(list, SoftwareItem{r.DisplayName, r.DisplayVersion, r.Publisher}) } }
		}
		return list
	}
	if out, err := exec.Command("dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n").Output(); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			p := strings.Split(sc.Text(), "\t")
			if len(p) >= 2 { pub := ""; if len(p) >= 3 { pub = p[2] }; list = append(list, SoftwareItem{p[0], p[1], pub}) }
		}
	}
	return list
}
func GetAuthLogs(since time.Time) ([]AuthLogItem, time.Time) {
	var logs []AuthLogItem; latest := since
	if runtime.GOOS == "windows" {
		cmd := fmt.Sprintf("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=[DateTime]::Parse('%s')} -MaxEvents 200 -EA SilentlyContinue | ForEach-Object { [PSCustomObject]@{ Id=$_.Id; Time=$_.TimeCreated.ToUniversalTime().ToString('o'); User=$_.Properties[5].Value; IP=$_.Properties[18].Value; Type=$_.Properties[8].Value } } | ConvertTo-Json -Compress", since.UTC().Format("2006-01-02T15:04:05Z"))
		if out := runPSBase64(cmd); len(out) > 0 {
			if bytes.HasPrefix(bytes.TrimSpace(out), []byte("{")) { out = append([]byte("["), append(out, ']')...) }
			var evs []struct { Id int; Time, User, IP string; Type int }
			if json.Unmarshal(out, &evs) == nil {
				for _, e := range evs {
					t, err := time.Parse(time.RFC3339, e.Time)
					uUp := strings.ToUpper(strings.TrimSpace(e.User))
					if err != nil || !t.After(since) || uUp == "" || strings.HasSuffix(uUp, "$") ||
					   uUp == "SYSTEM" || uUp == "СИСТЕМА" || uUp == "LOCAL SERVICE" || uUp == "ЛОКАЛЬНАЯ СЛУЖБА" ||
					   uUp == "NETWORK SERVICE" || uUp == "СЕТЕВАЯ СЛУЖБА" || strings.HasPrefix(uUp, "DWM-") || strings.HasPrefix(uUp, "UMFD-") { continue }
					st := "SUCCESS"; if e.Id == 4625 { st = "FAILED" }
					lt := "Interactive"; if e.Type == 10 { lt = "RDP" } else if e.Type == 3 { lt = "Network" }
					logs = append(logs, AuthLogItem{e.User, e.IP, lt, st, t})
					if t.After(latest) { latest = t }
				}
			}
		}
		return logs, latest
	}
	for _, path := range []string{"/var/log/auth.log", "/var/log/secure"} {
		f, err := os.Open(path); if err != nil { continue }
		defer f.Close(); sc := bufio.NewScanner(f); yr := time.Now().Year()
		for sc.Scan() {
			l := sc.Text()
			ok := strings.Contains(l, "Accepted password") || strings.Contains(l, "Accepted publickey")
			fail := strings.Contains(l, "Failed password")
			if !ok && !fail { continue }
			fld := strings.Fields(l); if len(fld) < 4 { continue }
			var t time.Time
			if pt, err := time.Parse(time.RFC3339, fld[0]); err == nil { t = pt } else if pt, err := time.Parse("Jan _2 15:04:05", strings.Join(fld[0:3], " ")); err == nil { t = pt.AddDate(yr, 0, 0) } else { continue }
			if !t.After(since) { continue }
			u, ip := "unknown", ""
			for i, w := range fld {
				if w == "for" && i+1 < len(fld) { if fld[i+1] == "invalid" && i+3 < len(fld) { u = fld[i+3] } else { u = fld[i+1] } }
				if w == "from" && i+1 < len(fld) { ip = fld[i+1] }
			}
			st := "SUCCESS"; if fail { st = "FAILED" }
			logs = append(logs, AuthLogItem{u, ip, "SSH", st, t})
			if t.After(latest) { latest = t }
		}
		break
	}
	return logs, latest
}