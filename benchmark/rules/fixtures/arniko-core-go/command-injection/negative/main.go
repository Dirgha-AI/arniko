package main

import (
	"net/http"
	"os/exec"
	"strconv"
)

// scripts are the diagnostics an operator may run. The request picks one.
var scripts = []string{"uptime", "df -h", "free -m"}

// Diagnose runs the diagnostic the operator asked for by number.
func Diagnose(w http.ResponseWriter, r *http.Request) {
	index, err := strconv.Atoi(r.FormValue("id"))
	if err != nil || index < 0 || index >= len(scripts) {
		http.Error(w, "unknown diagnostic", http.StatusBadRequest)
		return
	}
	cmd := scripts[index]
	out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(out)
}
