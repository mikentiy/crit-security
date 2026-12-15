//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const svcName = "CritSecurityAgent"
const svcDesc = "Crit Asset Inventory & Telemetry Agent"

type critWinService struct {
	runFunc func(stopCh <-chan struct{})
}

func (m *critWinService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	stopCh := make(chan struct{})
	go m.runFunc(stopCh)
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

loop:
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			close(stopCh)
			break loop
		}
	}
	return false, 0
}

func runPlatformService(runFunc func(stopCh <-chan struct{})) {
	isService, err := svc.IsWindowsService()
	if err == nil && isService {
		_ = svc.Run(svcName, &critWinService{runFunc: runFunc})
		return
	}
	stopCh := make(chan struct{})
	runFunc(stopCh)
}

func installService(serverURL, token string) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, _ = filepath.Abs(exePath)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("запустите от имени Администратора: %v", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(svcName); err == nil {
		s.Close()
		return fmt.Errorf("служба %s уже установлена", svcName)
	}

	s, err := m.CreateService(svcName, exePath, mgr.Config{
		DisplayName:      "Crit Security Agent",
		Description:      svcDesc,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
	}, "-server", serverURL, "-token", token)
	if err != nil {
		return err
	}
	defer s.Close()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		Type:  mgr.ServiceRestart,
		Delay: 15 * time.Second,
	}, 86400)

	if err := s.Start(); err != nil {
		return fmt.Errorf("служба создана, но не удалось запустить: %v", err)
	}
	fmt.Printf("[OK] Служба %s установлена, настроена на автозапуск и запущена в фоне!\n", svcName)
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("запустите от имени Администратора: %v", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("служба %s не найдена", svcName)
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	time.Sleep(1 * time.Second)
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Printf("[OK] Служба %s остановлена и удалена.\n", svcName)
	return nil
}
