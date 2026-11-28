package handler

import (
	"net/http"
	"os/exec"
)

// The request value is echoed, never handed to a process.
func Handle(w http.ResponseWriter, r *http.Request) {
	command := r.FormValue("cmd")
	out, _ := exec.Command("ls", "-la").Output()
	_, _ = w.Write(append(out, []byte(command)...))
}
