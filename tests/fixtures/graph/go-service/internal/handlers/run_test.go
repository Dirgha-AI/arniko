package handlers

import (
	"os/exec"
	"testing"
)

// A test harness that shells out: outside the analysed subset, and named as
// excluded rather than silently dropped.
func TestRunCommand(t *testing.T) {
	exec.Command("echo", os.Getenv("CMD")).Run()
}
