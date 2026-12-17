package main

import (
	"bytes"; "encoding/json"; "flag"; "fmt"; "net/http"; "os"; "path/filepath"; "time"
	"crit-agent/internal/collector"
)

type AgentConfig struct {
	ServerURL string `json:"server_url"`; EnrollmentToken string `json:"enrollment_token"`
	AssetID string `json:"asset_id"`; APIKey string `json:"api_key"`; LastLogTime time.Time `json:"last_log_time"`
}
type RegisterReq struct {
	EnrollmentToken string `json:"enrollment_token"`; MachineID string `json:"machine_id"`; Hostname string `json:"hostname"`
	OSType string `json:"os_type"`; OSVersion string `json:"os_version"`; KernelVersion string `json:"kernel_version"`
}
type TelemetryPayload struct {
	UptimeSeconds uint64 `json:"uptime_seconds"`; IPAddresses []string `json:"ip_addresses"`; MACAddresses []string `json:"mac_addresses"`
	FirewallEnabled bool `json:"firewall_enabled"`; OpenPorts []collector.PortItem `json:"open_ports"`
	ActiveConnections []collector.ConnectionItem `json:"active_connections"`; AuthLogs []collector.AuthLogItem `json:"auth_logs"`
	InstalledSoftware []collector.SoftwareItem `json:"installed_software,omitempty"`
}

func cfgPath() string {
	exe, err := os.Executable()
	if err != nil { return "crit-agent.json" }
	return filepath.Join(filepath.Dir(exe), "crit-agent.json")
}
func loadCfg(srv, tok string) AgentConfig {
	c := AgentConfig{ServerURL: srv, EnrollmentToken: tok, LastLogTime: time.Now().UTC().Add(-15 * 24 * time.Hour)}
	if d, err := os.ReadFile(cfgPath()); err == nil { _ = json.Unmarshal(d, &c) }
	if srv != "" { c.ServerURL = srv }
	if tok != "" { c.EnrollmentToken = tok }
	return c
}
func saveCfg(c AgentConfig) { d, _ := json.MarshalIndent(c, "", "  "); _ = os.WriteFile(cfgPath(), d, 0600) }

func reg(c *AgentConfig, s *collector.SystemInfo) error {
	b, _ := json.Marshal(RegisterReq{c.EnrollmentToken, s.MachineID, s.Hostname, s.OSType, s.OSVersion, s.KernelVersion})
	r, err := http.Post(c.ServerURL+"/api/v1/agents/register", "application/json", bytes.NewBuffer(b))
	if err != nil { return err }
	defer r.Body.Close()
	if r.StatusCode != 200 { return fmt.Errorf("status %d", r.StatusCode) }
	var res struct { AssetID string `json:"asset_id"`; APIKey string `json:"api_key"` }
	if err := json.NewDecoder(r.Body).Decode(&res); err != nil { return err }
	c.AssetID, c.APIKey = res.AssetID, res.APIKey; saveCfg(*c)
	return nil
}

func main() {
	act := "run"
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "install" || args[0] == "uninstall") {
		act = args[0]; args = args[1:]
	}
	fs := flag.NewFlagSet("crit", flag.ExitOnError)
	srv := fs.String("server", "http://127.0.0.1:8000", "")
	tok := fs.String("token", "crit-secret-enroll-2026", "")
	_ = fs.Parse(args)

	if act == "install" {
		if err := installService(*srv, *tok); err != nil { fmt.Println("[ERR]", err); os.Exit(1) }
		return
	}
	if act == "uninstall" {
		if err := uninstallService(); err != nil { fmt.Println("[ERR]", err); os.Exit(1) }
		return
	}

	runPlatformService(func(stopCh <-chan struct{}) {
		cfg := loadCfg(*srv, *tok)
		sys, err := collector.GetSystemInfo()
		if err != nil { os.Exit(1) }
		for cfg.APIKey == "" {
			if err := reg(&cfg, sys); err != nil {
				select { case <-stopCh: return; case <-time.After(15 * time.Second): }
			}
		}
		cl := &http.Client{Timeout: 60 * time.Second}
		cyc := 0
		for {
			ips, macs := collector.GetNetworkInterfaces()
			ports, conns := collector.GetNetworkActivity()
			var logs []collector.AuthLogItem
			lt := cfg.LastLogTime
			if cyc%60 == 0 { logs, lt = collector.GetAuthLogs(cfg.LastLogTime) }
			p := TelemetryPayload{collector.GetUptime(), ips, macs, collector.CheckFirewall(), ports, conns, logs, nil}
			if cyc%60 == 0 {
				sw := collector.GetInstalledSoftware()
				sec := collector.GetSecurityInventory(sw)
				p.InstalledSoftware = append(sec, sw...)
			}
			b, _ := json.Marshal(p)
			req, _ := http.NewRequest("POST", cfg.ServerURL+"/api/v1/agents/telemetry", bytes.NewBuffer(b))
			req.Header.Set("Content-Type", "application/json"); req.Header.Set("X-Agent-Key", cfg.APIKey)
			if resp, err := cl.Do(req); err == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 {
					if lt.After(cfg.LastLogTime) { cfg.LastLogTime = lt; saveCfg(cfg) }
					fmt.Printf("[%s] OK (портов: %d, соединений: %d, логов: %d)\n", time.Now().Format("15:04:05"), len(ports), len(conns), len(logs))
				} else if resp.StatusCode == 401 { cfg.APIKey = ""; _ = reg(&cfg, sys) }
			} else { fmt.Println("Send err:", err) }
			cyc++
			select { case <-stopCh: return; case <-time.After(61 * time.Second): }
		}
	})
}
