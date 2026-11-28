package mail

import (
	"net/http"
	"text/template"
)

var body = template.Must(template.New("mail").Parse("Hello {{.Name}}, your report is ready."))

// Render fills the fixed email template with the name from the form.
func Render(w http.ResponseWriter, r *http.Request) {
	body.Execute(w, map[string]string{"Name": r.FormValue("name")})
}
