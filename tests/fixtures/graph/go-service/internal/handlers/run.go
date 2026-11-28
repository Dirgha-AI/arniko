package handlers

import (
	"os/exec"
)

// RunCommand passes its argument straight to a shell.
func RunCommand(command string) string {
	out, err := exec.Command("sh", "-c", command).Output()
	if err != nil {
		return ""
	}
	return string(out)
}
