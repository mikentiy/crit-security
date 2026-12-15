//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const unitPath = "/etc/systemd/system/crit-agent.service"

func runPlatformService(runFunc func(stopCh <-chan struct{})) {
	stopCh := make(chan struct{})
	runFunc(stopCh)
}

func installService(serverURL, token string) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, _ = filepath.Abs(exePath)
	workDir := filepath.Dir(exePath)

	unit := fmt.Sprintf(`[Unit]
Description=Crit Asset Inventory & Security Telemetry Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s -server %s -token %s
Restart=always
RestartSec=15

[Install]
WantedBy=multi-user.target
`, workDir, exePath, serverURL, token)

	if err := os.WriteFile(unitPath, []byte(unit), 0644); err != nil {
		return fmt.Errorf("требуются права root (sudo): %v", err)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if out, err := exec.Command("systemctl", "enable", "--now", "crit-agent").CombinedOutput(); err != nil {
		return fmt.Errorf("ошибка запуска systemd: %v (%s)", err, string(out))
	}
	fmt.Println("[OK] Служба crit-agent.service установлена в systemd, включен автозапуск и запущена в фоне!")
	return nil
}

func uninstallService() error {
	_ = exec.Command("systemctl", "disable", "--now", "crit-agent").Run()
	_ = os.Remove(unitPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	fmt.Println("[OK] Служба crit-agent.service остановлена и удалена.")
	return nil
}
