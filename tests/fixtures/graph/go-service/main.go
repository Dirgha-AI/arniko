package main

import (
	"net/http"
	"os"

	"example.com/orders/internal/handlers"
)

func main() {
	command := os.Args[1]
	handlers.RunCommand(command)

	http.HandleFunc("/report", handleReport)
	http.HandleFunc("/run", handlers.RunCommand)
	http.ListenAndServe(":8080", nil)
}

func handleReport(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	handlers.FindOrders(query)
	http.Error(w, "ok", http.StatusOK)
}
