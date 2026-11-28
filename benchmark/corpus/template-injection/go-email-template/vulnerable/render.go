package mail

import (
	"net/http"
	"text/template"
)

// Render fills the email template the operator supplies.
func Render(w http.ResponseWriter, r *http.Request) {
	tmpl, err := template.New("mail").Parse(r.FormValue("body"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tmpl.Execute(w, map[string]string{"Name": r.FormValue("name")})
}
