//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
)

// notify uses notify-send when there is one. On a headless host there is
// usually none; the message then goes to stderr, which systemd keeps in the
// journal (journalctl --user -u sss).
func notify(msg string) {
	if p, err := exec.LookPath("notify-send"); err == nil && os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
		if exec.Command(p, "sss", msg).Run() == nil {
			return
		}
	}
	fmt.Fprintln(os.Stderr, "sss: "+msg)
}
