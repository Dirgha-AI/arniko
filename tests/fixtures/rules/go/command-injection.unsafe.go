package handlers

import (
	"net/http"
	"os/exec"
)

func Convert(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	exec.Command("sh", "-c", "convert "+name+" out.png").Run()
	w.WriteHeader(http.StatusAccepted)
}
