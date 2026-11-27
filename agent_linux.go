//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const unitName = "sss"

func unitDir() string { return filepath.Join(homeDir(), ".config", "systemd", "user") }

// unitQuote quotes a path for ExecStart=. % starts a specifier in unit files.
func unitQuote(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(s)
	return `"` + s + `"`
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl --user %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installAgent(interval int) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	exe = stableBrewPath(exe)
	service := fmt.Sprintf(`[Unit]
Description=sss: keep MFA STS session tokens fresh

[Service]
Type=oneshot
ExecStart=%s refresh -notify
`, unitQuote(exe))
	timer := fmt.Sprintf(`[Unit]
Description=Run sss every %ds

[Timer]
OnStartupSec=30s
OnUnitActiveSec=%ds
AccuracySec=10s

[Install]
WantedBy=timers.target
`, interval, interval)
	if err := os.MkdirAll(unitDir(), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(unitDir(), unitName+".service"), []byte(service), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(unitDir(), unitName+".timer"), []byte(timer), 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", "--now", unitName+".timer"); err != nil {
		return err
	}
	// A changed interval needs the running timer restarted.
	_ = systemctl("restart", unitName+".timer")
	fmt.Printf("installed %s/%s.{service,timer} (every %ds, log: journalctl --user -u %s)\n", unitDir(), unitName, interval, unitName)
	if out, err := exec.Command("loginctl", "show-user", fmt.Sprint(os.Getuid()), "-p", "Linger", "--value").Output(); err == nil && strings.TrimSpace(string(out)) != "yes" {
		fmt.Println("note: lingering is off, so the timer stops when you log out and does not start at boot.")
		fmt.Println("      run: sudo loginctl enable-linger", os.Getenv("USER"))
	}
	return nil
}

func uninstallAgent() error {
	_ = systemctl("disable", "--now", unitName+".timer")
	for _, ext := range []string{".timer", ".service"} {
		if err := os.Remove(filepath.Join(unitDir(), unitName+ext)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_ = systemctl("daemon-reload")
	fmt.Println("uninstalled", unitName)
	return nil
}
