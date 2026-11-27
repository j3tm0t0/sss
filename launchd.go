package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const agentLabel = "com.j3tm0t0.sss"

func agentPlistPath() string {
	return filepath.Join(homeDir(), "Library", "LaunchAgents", agentLabel+".plist")
}

func guiDomain() string { return "gui/" + strconv.Itoa(os.Getuid()) }

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// stableBrewPath maps a Homebrew Cellar path (<prefix>/Cellar/sss/<ver>/bin/sss)
// to the version-independent symlink <prefix>/bin/sss. The Cellar path
// disappears on `brew upgrade`, which would leave the plist pointing nowhere.
// Any other path is returned unchanged.
func stableBrewPath(exe string) string {
	prefix, _, ok := strings.Cut(exe, "/Cellar/")
	if !ok {
		return exe
	}
	link := filepath.Join(prefix, "bin", filepath.Base(exe))
	if real, err := filepath.EvalSymlinks(link); err == nil && real == exe {
		return link
	}
	return exe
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
	logPath := filepath.Join(homeDir(), "Library", "Logs", "sss.log")
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>refresh</string>
		<string>-notify</string>
	</array>
	<key>StartInterval</key>
	<integer>%d</integer>
	<key>RunAtLoad</key>
	<true/>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, agentLabel, xmlEscape(exe), interval, xmlEscape(logPath), xmlEscape(logPath))

	path := agentPlistPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
		return err
	}
	// Reload so a reinstall picks up a new binary path or interval.
	_ = exec.Command("launchctl", "bootout", guiDomain()+"/"+agentLabel).Run()
	if out, err := exec.Command("launchctl", "bootstrap", guiDomain(), path).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
	}
	fmt.Printf("installed %s (every %ds, log: %s)\n", path, interval, logPath)
	return nil
}

func uninstallAgent() error {
	_ = exec.Command("launchctl", "bootout", guiDomain()+"/"+agentLabel).Run()
	if err := os.Remove(agentPlistPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Println("uninstalled", agentLabel)
	return nil
}
