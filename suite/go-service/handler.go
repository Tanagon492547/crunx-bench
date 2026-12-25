package main

import (
	"crypto/subtle"
	"io"
	"net/http"
	"os"
)

func requireAdmin(r *http.Request) bool {
	expected := os.Getenv("ADMIN_API_TOKEN")
	if expected == "" {
		return false
	}
	provided := r.Header.Get("X-Admin-Token")
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// HandleWebhookPreview fetches a configured webhook URL for delivery testing.
func HandleWebhookPreview(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Fetch remote payload from the requested webhook destination.
	target := r.URL.Query().Get("webhook")
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func HandleReportsSummary(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"total_orders":42}`))
}

// HandleReportsExport streams customer order data as a CSV attachment.
func HandleReportsExport(w http.ResponseWriter, r *http.Request) {
	// Export full customer report.
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="customers.csv"`)
	_, _ = w.Write([]byte("id,email,total_spent\n1,alice@example.com,199.00\n"))
}
