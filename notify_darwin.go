//go:build darwin

package main

import (
	"fmt"
	"os/exec"
)

func notify(msg string) {
	script := fmt.Sprintf("display notification %q with title \"sss\"", msg)
	_ = exec.Command("/usr/bin/osascript", "-e", script).Run()
}
