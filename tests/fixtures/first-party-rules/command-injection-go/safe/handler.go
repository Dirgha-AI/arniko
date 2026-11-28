package handler

import (
	"net/http"
	"os/exec"
)

// The request value selects from a fixed list; the command itself is a constant.
func Handle(w http.ResponseWriter, r *http.Request) {
	switch r.FormValue("cmd") {
	case "uptime":
		run("uptime")
	default:
		run("date")
	}
	_, _ = w.Write([]byte("ok"))
}

func run(command string) string {
	out, _ := exec.Command(command).Output()
	return string(out)
}
